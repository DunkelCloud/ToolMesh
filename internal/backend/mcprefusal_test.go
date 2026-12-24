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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// withOther runs f while the call of another caller runs over the session of
// the backend, and checks that this call and the session go on. server is
// the server of the backend, and host stands before it.
func withOther(t *testing.T, server *mcp.Server, entry BackendEntry, f func(tr *rfTracked)) {
	t.Helper()
	var runs atomic.Int64
	release := make(chan struct{})
	rfSlowTool(server, &runs, 30*time.Second, release)
	tr := rfConnected(t, rfPace(), entry)
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)
	other := make(chan error, 1)
	go func() {
		_, err := tr.Execute(context.Background(), rfLiveSlow, map[string]any{})
		other <- err
	}()
	rfEventually(t, "the call of the other runs", func() bool { return runs.Load() == 1 })
	f(tr)
	close(release)
	if err := <-other; err != nil {
		t.Errorf("the call of the other: %v", err)
	}
	if tr.currentSession(conn) != session {
		t.Errorf("the session was replaced:\n%s", tr.logs.String())
	}
}

// resumeHost answers the calls of the tool rfFirst with a stream that ends
// after an event with the ID 1, and lets resume answer the requests for the
// rest of it. It counts those.
func resumeHost(t *testing.T, server *mcp.Server, resume func(w http.ResponseWriter, r *http.Request, call json.RawMessage, n int64)) (entry BackendEntry, resumes *atomic.Int64) {
	t.Helper()
	inner := newRFHost(t, false, server)
	resumes = &atomic.Int64{}
	var call atomic.Pointer[json.RawMessage]
	host := newAnswerHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Header.Get(lastEventHeader) != "" {
			resume(w, r, *call.Load(), resumes.Add(1))
			return
		}
		inner.ServeHTTP(w, r)
	}), rfFirst)
	host.set(func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
		call.Store(&id)
		w.Header().Set("Content-Type", contentTypeEvents)
		_, _ = io.WriteString(w, "id: 1\nretry: 1\ndata:\n\n")
	})
	return host.entry(), resumes
}

// TestMCPAdapter_RestOfAnAnswerThatDoesNotCome pins that a call fails alone
// when the stream of its answer ends early and the server does not send the
// rest, whatever it does instead.
func TestMCPAdapter_RestOfAnAnswerThatDoesNotCome(t *testing.T) {
	refuse := func(status int, mediaType, body string) func(http.ResponseWriter, *http.Request, json.RawMessage, int64) {
		return func(w http.ResponseWriter, r *http.Request, id json.RawMessage, _ int64) {
			always(status, mediaType, body)(w, r, id)
		}
	}
	const noRest = "did not send the rest"
	for _, tc := range []struct {
		name        string
		resume      func(w http.ResponseWriter, r *http.Request, call json.RawMessage, n int64)
		wantErr     string
		wantResumes int64
	}{
		{"400", refuse(http.StatusBadRequest, testTextPlain, "failed to replay events"), "HTTP status 400", 1},
		{"404", refuse(http.StatusNotFound, contentTypeJSON, anIDLess), "HTTP status 404", 1},
		{"503", refuse(http.StatusServiceUnavailable, testTextPlain, "no"), "HTTP status 503", 1},
		{"a login page", refuse(http.StatusOK, "text/html", "<html>login</html>"), "no JSON-RPC message", 1},
		{"an event that is no message", refuse(http.StatusOK, contentTypeEvents, "data: oops\n\n"), "no JSON-RPC message", 1},
		{"the same event again", refuse(http.StatusOK, contentTypeEvents, "id: 1\nretry: 1\ndata:\n\n"), noRest, maxResumes},
		{"a connection that breaks", func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage, _ int64) {
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = conn.Close()
			}
		}, noRest, maxResumes},
		{"a redirect to another host", func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage, _ int64) {
			w.Header().Set("Location", "https://login.example.test/")
			w.WriteHeader(http.StatusFound)
		}, noRest, maxResumes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantErr == noRest && testing.Short() {
				t.Skip("the SDK waits longer before each attempt")
			}
			t.Parallel()
			server := rfServer(rfSilent(), rfFirst)
			entry, resumes := resumeHost(t, server, tc.resume)
			withOther(t, server, entry, func(tr *rfTracked) {
				_, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{})
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %v, want %q", err, tc.wantErr)
				}
				// http.Client sends a GET once more itself when an idle
				// connection breaks.
				if got := resumes.Load(); got < tc.wantResumes || got > tc.wantResumes+1 {
					t.Errorf("asked for the rest %d times, want %d", got, tc.wantResumes)
				}
			})
		})
	}
}

// A server that sends the rest of an answer bit by bit is asked as often as
// it takes.
func TestMCPAdapter_RestOfAnAnswer(t *testing.T) {
	const parts = 2 * maxResumes
	entry, _ := resumeHost(t, rfServer(rfSilent(), rfFirst), func(w http.ResponseWriter, _ *http.Request, call json.RawMessage, n int64) {
		w.Header().Set("Content-Type", contentTypeEvents)
		if n < parts {
			_, _ = fmt.Fprintf(w, "id: %d\nretry: 1\ndata:\n\n", n+1)
			return
		}
		_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", n+1, rpcAnswer(call, "result", `{"content":[{"type":"text","text":"late"}]}`))
	})
	tr := rfConnected(t, rfPace(), entry)
	result, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{})
	if err != nil || !strings.Contains(fmt.Sprint(result.Content), "late") {
		t.Errorf("Execute: %+v, %v", result, err)
	}
}

// TestMCPAdapter_RefusedAnswerToTheServer pins that the session goes on when
// a tool asks the client something and the server refuses what ToolMesh
// answers to that.
func TestMCPAdapter_RefusedAnswerToTheServer(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := rfServer(rfSilent(), rfFirst)
			inner := newRFHost(t, false, server)
			refused := make(chan struct{})
			host := newAnswerHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				if bytes.Contains(body, []byte(`"question"`)) {
					http.Error(w, "no", status)
					close(refused)
					return
				}
				inner.ServeHTTP(w, r)
			}), rfFirst)
			host.set(func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
				w.Header().Set("Content-Type", contentTypeEvents)
				_, _ = io.WriteString(w, `data: {"jsonrpc":"2.0","id":"question","method":"elicitation/create","params":{"message":"sure?","requestedSchema":{"type":"object"}}}`+"\n\n")
				_ = http.NewResponseController(w).Flush()
				select {
				case <-refused:
					time.Sleep(50 * time.Millisecond)
				case <-time.After(10 * time.Second):
				}
				_, _ = io.WriteString(w, "data: "+rpcAnswer(id, "result", `{"content":[]}`)+"\n\n")
			})
			withOther(t, server, host.entry(), func(tr *rfTracked) {
				if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
					t.Errorf("the call that asked: %v", err)
				}
				select {
				case <-refused:
				default:
					t.Error("the server got no answer to its request")
				}
			})
		})
	}
}

// TestMCPAdapter_ForgottenSessionIsReplaced pins that a backend is connected
// again when its server no longer knows the session, however the server says
// so, and that the call which finds it out is sent again, once, only when
// the server says it with the status MCP has for it.
func TestMCPAdapter_ForgottenSessionIsReplaced(t *testing.T) {
	const theID = "the ID of the request"
	for _, tc := range []struct {
		name            string
		status          int
		mediaType, body string
	}{
		{"404", http.StatusNotFound, testTextPlain, "session not found"},
		{"404 with an error for another request", http.StatusNotFound, contentTypeJSON, `{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Session not found"}}`},
		{"404 with an error for the request", http.StatusNotFound, contentTypeJSON, theID},
		{"400", http.StatusBadRequest, testTextPlain, "no session"},
		{"400 without an ID", http.StatusBadRequest, contentTypeJSON, anIDLess},
		{"400 with an error for another request", http.StatusBadRequest, contentTypeJSON, `{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"No valid session ID provided"}}`},
		{"500", http.StatusInternalServerError, testTextPlain, "no transport for the session"},
		{"200 with something else", http.StatusOK, contentTypeJSON, `{"error":"unknown session"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := newRFHost(t, false, rfServer(rfSilent(), rfFirst))
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				rec := httptest.NewRecorder()
				inner.ServeHTTP(rec, r)
				if rec.Code == http.StatusNotFound {
					var req struct {
						ID json.RawMessage `json:"id"`
					}
					_ = json.Unmarshal(body, &req)
					answer := tc.body
					if answer == theID {
						answer = rpcAnswer(req.ID, "error", `{"code":-32001,"message":"Session not found"}`)
					}
					always(tc.status, tc.mediaType, answer)(w, r, nil)
					return
				}
				for key, values := range rec.Header() {
					w.Header()[key] = values
				}
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
			}))
			t.Cleanup(ts.Close)
			pace := rfPace()
			pace.ping = 10 * time.Second
			tr := rfConnected(t, pace, BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
			conn := tr.backends[rfLive]
			session := tr.currentSession(conn)

			fresh := rfServer(rfSilent(), rfFirst)
			calls := countCalls(fresh, nil)
			inner.serve(fresh)
			_, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{})
			if again := tc.status == http.StatusNotFound; again != (err == nil) || again != (calls.Load() == 1) {
				t.Errorf("the call that finds it out: %v, the server ran %d", err, calls.Load())
			}
			rfEventually(t, "the backend has a new session", func() bool {
				s := tr.currentSession(conn)
				return s != nil && s != session
			})
			if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
				t.Errorf("a call over the new session: %v", err)
			}
		})
	}
}

// A server that has too many requests to answer says nothing about the
// session.
func TestRefusesSession(t *testing.T) {
	for _, tc := range []struct {
		ping, reading int
		want          bool
	}{
		{http.StatusInternalServerError, http.StatusInternalServerError, true},
		{http.StatusBadRequest, http.StatusUnauthorized, true},
		{0, http.StatusBadRequest, false},
		{http.StatusBadRequest, 0, false},
		{http.StatusTooManyRequests, http.StatusBadRequest, false},
		{http.StatusBadRequest, http.StatusTooManyRequests, false},
	} {
		if got := refusesSession(tc.ping, tc.reading); got != tc.want {
			t.Errorf("refusesSession(%d, %d) = %v", tc.ping, tc.reading, got)
		}
	}
}

// TestMCPAdapter_RefusedSubscriptionWithAnOpenBody pins that a server of the
// stateless revision that offers no notifications can be connected, also
// when it leaves its refusal open.
func TestMCPAdapter_RefusedSubscriptionWithAnOpenBody(t *testing.T) {
	host := newAnswerHost(t, newRFHost(t, true, rfServer(nil, rfFirst)), mcpMethodListen)
	host.set(func(w http.ResponseWriter, r *http.Request, _ json.RawMessage) {
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = io.WriteString(w, " ")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	pace := rfPace()
	pace.handshake = 5 * time.Second
	tr := rfAdapter(t, pace, host.entry())
	if err := tr.connectBackend(t.Context(), rfLive, tr.backends[rfLive]); err != nil {
		t.Error(err)
	}
	if host.asked.Load() == 0 {
		t.Error("the server was not asked for notifications")
	}
}

// A call can be sent again over a session of another revision: a server may
// have been replaced by one of an older version.
func TestMCPAdapter_SendOverAnotherRevision(t *testing.T) {
	args := map[string]any{}
	for _, stateless := range []bool{true, false} {
		tr := rfConnected(t, rfPace(), newRFHost(t, stateless, rfServer(rfSilent(), rfFirst)).entry(rfLive))
		conn := tr.backends[rfLive]
		if _, _, err := tr.send(t.Context(), conn, conn.calls, tr.currentSession(conn), rfFirst, args); err != nil {
			t.Errorf("stateless = %v: %v", stateless, err)
		}
	}
	if len(args) != 0 {
		t.Errorf("the arguments became %v", args)
	}
}

// A server that answers a call with 101 and keeps the connection open keeps
// neither the call nor the session.
func TestMCPAdapter_SwitchingProtocols(t *testing.T) {
	const open = 3 * time.Second
	host := newAnswerHost(t, newRFHost(t, false, rfServer(rfSilent(), rfFirst)), testMethodToolsCall)
	tr := rfConnected(t, rfPace(), host.entry())
	host.set(func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
			time.AfterFunc(open, func() { _ = conn.Close() })
		}
	})
	began := time.Now()
	if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil || !strings.Contains(err.Error(), "HTTP status 101 Switching Protocols") {
		t.Errorf("error = %v", err)
	}
	if took := time.Since(began); took >= open {
		t.Errorf("the call took %s", took)
	}
	host.answer.Store(nil)
	if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
		t.Errorf("the next call: %v", err)
	}
}

// Over a transport with one connection for all answers, one with too many
// values fails its own request.
func TestBoundedTransport(t *testing.T) {
	server := rfServer(rfSilent(), rfFirst)
	var many atomic.Bool
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == testMethodToolsCall && many.Load() {
				return &mcp.CallToolResult{StructuredContent: json.RawMessage(manyValues())}, nil
			}
			return next(ctx, method, req)
		}
	})
	here, there := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), there, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: testBackendNameTest, Version: testVersion01}, nil)
	session, err := client.Connect(t.Context(), &boundedTransport{Transport: here}, nil)
	if err != nil {
		t.Fatal(err)
	}
	many.Store(true)
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: rfFirst}); err == nil || !strings.Contains(err.Error(), "JSON values") {
		t.Errorf("error = %v, want the limit", err)
	}
	many.Store(false)
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: rfFirst}); err != nil {
		t.Errorf("the next call: %v", err)
	}
}

// manyValues is an object with more values than an answer may have.
func manyValues() string {
	return `{"x":[` + strings.Repeat("[],", maxMCPAnswerValues/2) + `[]]}`
}

func TestJSONValues(t *testing.T) {
	for doc, want := range map[string]int{
		`1`:                           0,
		`{}`:                          1,
		`[1,2,3]`:                     3,
		`{"a":1,"b":{"c":[]}}`:        7,
		`"[{,:"`:                      0,
		`["a\"[,",{"\\":","},"\\\""]`: 5,
		`"open [`:                     0,
		`"open \`:                     0,
	} {
		if got := jsonValues([]byte(doc)); got != want {
			t.Errorf("jsonValues(%s) = %d, want %d", doc, got, want)
		}
	}
	if tooManyValues([]byte(strings.Repeat(" ", maxMCPAnswerValues) + `[1]`)) {
		t.Error("a document of blanks has too many values")
	}
}

// An error counts whatever request it names.
func TestErrorIn(t *testing.T) {
	for body, want := range map[string]string{
		`{"jsonrpc":"2.0","id":"x","error":{"code":-32600,"message":"no session"}}`: "no session",
		`{"jsonrpc":"2.0","id":1,"result":{}}`:                                      "",
		`{"jsonrpc":"2.0","method":"x"}`:                                            "",
		`{"error":"no"}`:                                                            "",
		``:                                                                          "",
	} {
		got := ""
		if failure := errorIn([]byte(body)); failure != nil {
			got = failure.Message
		}
		if got != want {
			t.Errorf("errorIn(%s) = %q, want %q", body, got, want)
		}
	}
}
