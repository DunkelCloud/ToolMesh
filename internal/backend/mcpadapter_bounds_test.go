// Copyright 2026 Dunkel Cloud GmbH
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package backend

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// connectingLine is logged for every attempt to connect a backend.
const connectingLine = `msg="connecting to backend"`

// countCalls counts the tool calls server receives. fail, when set, answers
// them in place of the server.
func countCalls(server *mcp.Server, fail func() error) *atomic.Int64 {
	var calls atomic.Int64
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == testMethodToolsCall {
				calls.Add(1)
				if fail != nil {
					return nil, fail()
				}
			}
			return next(ctx, method, req)
		}
	})
	return &calls
}

// TestMCPAdapter_ErrorOfTheBackendKeepsTheSession pins that nothing a backend
// answers to a call replaces the session its callers share or sends the call
// again: not the words of a lost connection, which a caller can bring in with
// the name of a tool, and not the codes the SDK uses for one.
func TestMCPAdapter_ErrorOfTheBackendKeepsTheSession(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		fail       func() error
	}{
		{"the words in the name of a tool", rfLive + "_connection closed", nil},
		{"the words in the message", rfLiveFirst, func() error {
			return &jsonrpc.Error{Code: -32000, Message: "write: broken pipe, client is closing, connection reset by peer"}
		}},
		{"the code of a closing client", rfLiveFirst, func() error { return &jsonrpc.Error{Code: sdkCodeClientClosing, Message: "no access"} }},
		{"the code of a closing server", rfLiveFirst, func() error { return &jsonrpc.Error{Code: sdkCodeServerClosing, Message: "no such record"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rfGenerations(t, func(t *testing.T, stateless bool) {
				server := rfServer(rfSilent(), rfFirst)
				calls := countCalls(server, tc.fail)
				tr := rfConnected(t, rfPace(), newRFHost(t, stateless, server).entry(rfLive))
				conn := tr.backends[rfLive]
				session := tr.currentSession(conn)

				if _, err := tr.Execute(t.Context(), tc.tool, map[string]any{}); err == nil {
					t.Error("the call did not fail")
				}
				if got := calls.Load(); got != 1 {
					t.Errorf("the backend got the call %d times, want once", got)
				}
				if tr.currentSession(conn) != session {
					t.Error("the session was replaced")
				}
				if got := strings.Count(tr.logs.String(), connectingLine); got != 1 {
					t.Errorf("the backend was connected %d times, want once", got)
				}
			})
		})
	}
}

// A call that finds the session closed is sent over a new one, once.
func TestMCPAdapter_CallOnAClosedSessionIsSentOverANewOne(t *testing.T) {
	rfGenerations(t, func(t *testing.T, stateless bool) {
		server := rfServer(rfSilent(), rfFirst)
		calls := countCalls(server, nil)
		tr := rfAdapter(t, rfPace(), newRFHost(t, stateless, server).entry(rfLive))
		conn := tr.backends[rfLive]
		if err := tr.connectBackend(t.Context(), rfLive, conn); err != nil {
			t.Fatal(err)
		}
		_ = tr.currentSession(conn).Close()

		if result, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil || result.IsError {
			t.Fatalf("Execute: %v, %+v", err, result)
		}
		if got := calls.Load(); got != 1 {
			t.Errorf("the backend got the call %d times, want once", got)
		}
	})
}

// A call whose connection breaks while the backend works on it may have run,
// and is not sent again.
func TestMCPAdapter_CallCutOffIsNotSentAgain(t *testing.T) {
	inner := newRFHost(t, false, rfServer(rfSilent(), rfFirst))
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"`+testMethodToolsCall+`"`)) {
			r.Body = io.NopCloser(bytes.NewReader(body))
			inner.ServeHTTP(w, r)
			return
		}
		calls.Add(1)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0) // the client sees a reset
		}
		_ = conn.Close()
	}))
	t.Cleanup(ts.Close)
	tr := rfConnected(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})

	if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil {
		t.Error("the call did not fail")
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("the backend got the call %d times, want once", got)
	}
}

// TestMCPAdapter_ReconnectInVain pins what the other callers see while a
// lost session cannot be replaced: the old session stays in place until the
// attempt has ended, and those that waited for it do not try again.
func TestMCPAdapter_ReconnectInVain(t *testing.T) {
	host := newRFHost(t, false, rfServer(rfSilent(), rfFirst))
	var (
		refuse  atomic.Bool
		asked   = make(chan struct{})
		release = make(chan struct{})
		once    sync.Once
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !refuse.Load() {
			host.ServeHTTP(w, r)
			return
		}
		once.Do(func() { close(asked) })
		<-release
		http.Error(w, "no", http.StatusForbidden)
	}))
	t.Cleanup(ts.Close)
	tr := rfAdapter(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
	conn := tr.backends[rfLive]
	if err := tr.connectBackend(t.Context(), rfLive, conn); err != nil {
		t.Fatal(err)
	}
	lost := tr.currentSession(conn)

	refuse.Store(true)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if _, err := tr.reconnectAfter(t.Context(), rfLive, conn, lost); ErrorClass(err) != toolerr.ClassPermission {
				t.Errorf("error = %v of class %q, want the refusal of the backend", err, ErrorClass(err))
			}
		})
	}
	<-asked
	if tr.currentSession(conn) != lost {
		t.Error("the old session was taken away before the new one stood")
	}
	close(release)
	wg.Wait()
	if tr.currentSession(conn) != nil {
		t.Error("the lost session is still in place")
	}
	if got := strings.Count(tr.logs.String(), connectingLine); got != 2 {
		t.Errorf("%d attempts to connect, want 2: the first, and one for all callers", got)
	}

	refuse.Store(false)
	if err := tr.connectBackend(t.Context(), rfLive, conn); err != nil {
		t.Fatal(err)
	}
	if session, err := tr.reconnectAfter(t.Context(), rfLive, conn, lost); err != nil || session != tr.currentSession(conn) {
		t.Errorf("after the backend is back: %v, %v", session, err)
	}
}

// paddedJSON answers requests for method with a gzip body whose document has
// size bytes of padding, and leaves the others to next. document gets the ID
// of the request and the padding.
func paddedJSON(next http.Handler, method string, status int, size *atomic.Int64, document string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if size.Load() == 0 || !bytes.Contains(body, []byte(`"`+method+`"`)) {
			next.ServeHTTP(w, r)
			return
		}
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(status)
		gz := gzip.NewWriter(w)
		_, _ = fmt.Fprintf(gz, document, req.ID, bytes.Repeat([]byte("A"), int(size.Load())))
		_ = gz.Close()
	})
}

const (
	callDocument = `{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[{"type":"text","text":"%s"}]}}`
	listDocument = `{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"big","inputSchema":{"type":"object"},"_meta":{"x":"%s"}}]}}`
)

// TestMCPAdapter_AnswerIsBounded pins the size of an answer after unpacking,
// and that one over it fails its request alone: the session stays.
func TestMCPAdapter_AnswerIsBounded(t *testing.T) {
	const over = maxMCPAnswerBytes
	for _, tc := range []struct {
		name    string
		status  int
		size    int64
		wantErr string
	}{
		{"under the limit", http.StatusOK, over - 1024, ""},
		{"over the limit", http.StatusOK, over, "larger than 16 MB"},
		{"a refusal over the limit", http.StatusRequestEntityTooLarge, over, http.StatusText(http.StatusRequestEntityTooLarge)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rfGenerations(t, func(t *testing.T, stateless bool) {
				var size atomic.Int64
				ts := httptest.NewServer(paddedJSON(newRFHost(t, stateless, rfServer(rfSilent(), rfFirst)),
					testMethodToolsCall, tc.status, &size, callDocument))
				t.Cleanup(ts.Close)
				tr := rfConnected(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
				conn := tr.backends[rfLive]
				session := tr.currentSession(conn)

				size.Store(tc.size)
				result, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{})
				switch {
				case tc.wantErr == "":
					if err != nil || len(fmt.Sprint(result.Content)) < int(tc.size) {
						t.Fatalf("Execute: %v", err)
					}
				case err == nil || !strings.Contains(err.Error(), tc.wantErr):
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				case tc.status == http.StatusOK && (ErrorClass(err) != toolerr.ClassTarget || !answeredByBackend(err)):
					t.Errorf("class = %q, answered = %v, want %q and an answer", ErrorClass(err), answeredByBackend(err), toolerr.ClassTarget)
				}

				size.Store(0)
				if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
					t.Errorf("the next call: %v", err)
				}
				if tr.currentSession(conn) != session {
					t.Error("the session was replaced")
				}
			})
		})
	}
}

// endlessBody is a body without an end that counts what is read of it.
type endlessBody struct{ read int }

func (b *endlessBody) Read(p []byte) (int, error) {
	b.read += len(p)
	return len(p), nil
}

func (*endlessBody) Close() error { return nil }

// No more of an answer is read than the limit, whatever its status, its type
// and the request.
func TestTakeAnswer_StopsReading(t *testing.T) {
	for _, tc := range []struct {
		name, method, mediaType string
		status                  int
	}{
		{"a document", http.MethodPost, contentTypeJSON, http.StatusOK},
		{"a refusal", http.MethodPost, contentTypeJSON, http.StatusNotFound},
		{"an event", http.MethodPost, contentTypeEvents, http.StatusOK},
		{"another type", http.MethodPost, "text/html", http.StatusOK},
		{"no stream", http.MethodGet, contentTypeJSON, http.StatusOK},
		{"a stream refused", http.MethodGet, contentTypeEvents, http.StatusInternalServerError},
	} {
		body := &endlessBody{}
		req := callRequest(t, context.Background(), tc.method)
		resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.mediaType}}, Body: body}
		if err := (&sessionTransport{}).takeAnswer(req, resp); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		// The event stream is read through a buffer of 4 KiB.
		if body.read > maxMCPAnswerBytes+8192 {
			t.Errorf("%s: %d bytes read", tc.name, body.read)
		}
	}
}

// A tool list over the limit is no list: the backend keeps the one it had.
func TestMCPAdapter_ListAnswerIsBounded(t *testing.T) {
	var size atomic.Int64
	ts := httptest.NewServer(paddedJSON(newRFHost(t, false, rfServer(rfSilent(), rfFirst)),
		testMethodToolsList, http.StatusOK, &size, listDocument))
	t.Cleanup(ts.Close)
	tr := rfConnected(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
	size.Store(maxMCPAnswerBytes)
	if err := tr.discoverTools(t.Context(), rfLive, tr.backends[rfLive]); err == nil || !strings.Contains(err.Error(), "larger than 16 MB") {
		t.Errorf("error = %v, want the limit", err)
	}
	if !tr.lists(rfLiveFirst) {
		t.Errorf("tools = %v, want the list of before", tr.toolNames())
	}
}

// TestMCPAdapter_ToolListIsBounded pins the limits of a tool list: the size
// of one tool, the number of tools and the size of all of them, over the
// pages the backend sends.
func TestMCPAdapter_ToolListIsBounded(t *testing.T) {
	sized := func(name string, size int) *mcp.Tool {
		tool := pgTool(name)
		tool.Description = strings.Repeat("d", size)
		return tool
	}
	for _, tc := range []struct {
		name      string
		page      func(n int) []*mcp.Tool
		pages     int
		wantTools int
		wantPages int32
		wantLog   string
	}{
		{"one tool", func(int) []*mcp.Tool {
			return []*mcp.Tool{pgTool(pgToolAlpha), sized(pgToolBravo, maxListedToolBytes), sized(pgToolDelta, maxListedToolBytes-200),
				pgTool(strings.Repeat("n", maxListedToolName)), pgTool(strings.Repeat("n", maxListedToolName+1))}
		}, 1, 3, 1, "tools left out for their size"},
		{"their number", func(n int) []*mcp.Tool {
			tools := make([]*mcp.Tool, 0, 1000)
			for i := range 1000 {
				tools = append(tools, pgTool(fmt.Sprintf("t%d_%d", n, i)))
			}
			return tools
		}, 8, maxListedTools, 6, pgWarnCutOff},
		{"their values", func(n int) []*mcp.Tool {
			tools := make([]*mcp.Tool, 0, 10)
			for i := range 10 {
				tool := pgTool(fmt.Sprintf("t%d_%d", n, i))
				tool.InputSchema = json.RawMessage(`{"type":"object","x":[` + strings.Repeat("0,", 50000) + `0]}`)
				tools = append(tools, tool)
			}
			return tools
		}, 8, 20, 3, pgWarnCutOff},
		{"their size together", func(n int) []*mcp.Tool {
			tools := make([]*mcp.Tool, 0, 10)
			for i := range 10 {
				tools = append(tools, sized(fmt.Sprintf("t%d_%d", n, i), 200<<10))
			}
			return tools
		}, 12, 81, 9, pgWarnCutOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := mcp.NewServer(&mcp.Implementation{Name: pgBackend, Version: testVersion01}, nil)
			requests := scriptedToolLists(server, func(n int, _ string) (*mcp.ListToolsResult, error) {
				result := &mcp.ListToolsResult{Tools: tc.page(n)}
				if n < tc.pages {
					result.NextCursor = fmt.Sprint(n + 1)
				}
				return result, nil
			})
			adapter, conn, logs := newPagingTestAdapter(t, server, BackendEntry{Name: pgBackend})
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if err := adapter.discoverTools(ctx, pgBackend, conn); err != nil {
				t.Fatal(err)
			}
			if got := len(toolNameSet(t, adapter)); got != tc.wantTools {
				t.Errorf("%d tools, want %d", got, tc.wantTools)
			}
			if got := requests.Load(); got != tc.wantPages {
				t.Errorf("%d pages read, want %d", got, tc.wantPages)
			}
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Errorf("no log line %q: %.1000s", tc.wantLog, logs.String())
			}
		})
	}
}

// TestMCPAdapter_LeftOutPartsOfAListCount pins that a page counts with all
// that was read of it: a backend cannot have ToolMesh read on by sending
// what is not kept, tools over the limit or metadata.
func TestMCPAdapter_LeftOutPartsOfAListCount(t *testing.T) {
	const pageSize = 5 << 20
	pad := strings.Repeat("A", pageSize)
	for _, tc := range []struct{ name, page string }{
		{"a tool over the limit", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"big","description":"%s","inputSchema":{"type":"object"}}],"nextCursor":"c%d"}`},
		{"metadata", `{"resultType":"complete","ttlMs":0,"cacheScope":"private","_meta":{"x":"%s"},"tools":[],"nextCursor":"c%d"}`},
		{"the scope", `{"resultType":"complete","ttlMs":0,"cacheScope":"%s","tools":[],"nextCursor":"c%d"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pages atomic.Int64
			ts := rfFake(t, func(_ *http.Request, method, _ string) string {
				switch method {
				case rfMethodDiscover:
					return fakeDiscoverResult
				case testMethodToolsList:
					return fmt.Sprintf(tc.page, pad, pages.Add(1))
				}
				return ""
			})
			tr := rfAdapter(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
			conn := tr.backends[rfLive]
			if err := tr.connectBackend(t.Context(), rfLive, conn); err != nil {
				t.Fatal(err)
			}
			if got := pages.Load(); got != 4 {
				t.Errorf("%d pages read, want 4 of %d MiB", got, pageSize>>20)
			}
			if !strings.Contains(tr.logs.String(), pgWarnCutOff) {
				t.Error("the cut is not logged")
			}
			// The SDK keeps the three pages that were asked for with a cursor.
			if conn.cursor.pages != 3 || conn.cursor.bytes < 3*pageSize {
				t.Errorf("%+v counted for the session", conn.cursor)
			}
			first := tr.currentSession(conn)
			conn.cursor.bytes, conn.cursor.values = mcpMaxCursorBytes, mcpMaxCursorValues
			tr.renewSession(t.Context(), rfLive, conn)
			if tr.currentSession(conn) != first {
				t.Error("the session was replaced at the limit")
			}
			conn.cursor.values++
			tr.renewSession(t.Context(), rfLive, conn)
			if tr.currentSession(conn) == first {
				t.Error("the session was not replaced over the limit")
			}
			if conn.cursor.pages != 3 {
				t.Errorf("%+v counted for the new session, want 3 pages", conn.cursor)
			}
		})
	}
}

// The pages a session has read before a listing failed count for its
// replacement too, and the session is replaced although no listing succeeds.
func TestMCPAdapter_PagesOfFailedListingsCount(t *testing.T) {
	var cursors atomic.Int64
	var failing atomic.Bool
	ts := rfFake(t, func(_ *http.Request, method, cursor string) string {
		switch method {
		case rfMethodDiscover:
			return fakeDiscoverResult
		case testMethodToolsList:
			switch {
			case !failing.Load():
				return fmt.Sprintf(rfFakePage, "")
			case strings.HasSuffix(cursor, "-last"):
				return "" // an error
			case cursor != "":
				return fmt.Sprintf(rfFakePage, fmt.Sprintf(`,"nextCursor":"c%d-last"`, cursors.Add(1)))
			}
			return fmt.Sprintf(rfFakePage, fmt.Sprintf(`,"nextCursor":"c%d"`, cursors.Add(1)))
		}
		return ""
	})
	pace := rfPace()
	pace.refresh = 20 * time.Millisecond
	pace.maxCursor.pages = 3
	tr := rfConnected(t, pace, BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
	conn := tr.backends[rfLive]
	first := tr.currentSession(conn)
	failing.Store(true)
	rfEventually(t, "the session is replaced", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != first
	})
}

// A tool that is left out for its size is reported when it appears, also
// when the tools that are kept have not changed, and not with every reading.
func TestMCPAdapter_ToolLeftOutLaterIsReported(t *testing.T) {
	const line = "tools left out for their size"
	server := rfServer(rfSilent(), rfFirst)
	tr := rfConnected(t, rfPace(), newRFHost(t, false, server).entry(rfLive))
	conn := tr.backends[rfLive]
	read := func(want int) {
		t.Helper()
		if err := tr.discoverTools(t.Context(), rfLive, conn); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(tr.logs.String(), line); got != want {
			t.Errorf("reported %d times, want %d", got, want)
		}
	}
	read(0)
	rfAddTool(server, "heavy", strings.Repeat("d", maxListedToolBytes))
	read(1)
	read(1)
	rfAddTool(server, "heavier", strings.Repeat("d", maxListedToolBytes))
	read(2)
	if !strings.Contains(tr.logs.String(), "heavier") {
		t.Error("the log does not name the tool")
	}
}
