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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// anIDLess is the JSON-RPC error of a server that could not read the ID of
// the request, or does not say it.
const anIDLess = `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request"}}`

// nested returns an answer whose result is nested deeper than the SDK reads.
func nested(id json.RawMessage) string {
	return rpcAnswer(id, "result", `{"content":[],"structuredContent":{"a":`+strings.Repeat("[", 1001)+strings.Repeat("]", 1001)+`}}`)
}

// answerHost serves next and answers the requests for one method itself
// while answer is set. It counts those requests.
type answerHost struct {
	*httptest.Server
	answer atomic.Pointer[func(w http.ResponseWriter, r *http.Request, id json.RawMessage)]
	asked  atomic.Int64
}

func newAnswerHost(t *testing.T, next http.Handler, method string) *answerHost {
	t.Helper()
	h := &answerHost{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !bytes.Contains(body, []byte(`"`+method+`"`)) {
			next.ServeHTTP(w, r)
			return
		}
		h.asked.Add(1)
		answer := h.answer.Load()
		if answer == nil {
			next.ServeHTTP(w, r)
			return
		}
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &req)
		(*answer)(w, r, req.ID)
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *answerHost) set(answer func(w http.ResponseWriter, r *http.Request, id json.RawMessage)) {
	h.answer.Store(&answer)
}

func (h *answerHost) entry() BackendEntry {
	return BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: h.URL}
}

// always answers with the same status, media type and body.
func always(status int, mediaType, body string) func(http.ResponseWriter, *http.Request, json.RawMessage) {
	return func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
		if mediaType != "" {
			w.Header().Set("Content-Type", mediaType)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// TestMCPAdapter_AnswerFailsItsCallAlone pins that no answer to a call ends
// the session all callers share, whatever the answer is.
func TestMCPAdapter_AnswerFailsItsCallAlone(t *testing.T) {
	type answer = func(http.ResponseWriter, *http.Request, json.RawMessage)
	events := func(event func(id json.RawMessage) string) answer {
		return func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
			w.Header().Set("Content-Type", contentTypeEvents)
			_, _ = io.WriteString(w, event(id)+"\n\n")
		}
	}
	const unusable = "something that is no JSON-RPC message"
	for _, tc := range []struct {
		name      string
		answer    answer
		wantErr   string
		wantClass toolerr.Class
	}{
		{"401", always(http.StatusUnauthorized, testTextPlain, "no"), "HTTP status 401 Unauthorized", toolerr.ClassAuth},
		{"403 from a firewall", always(http.StatusForbidden, "text/html", "<html>blocked</html>"), "HTTP status 403 Forbidden", toolerr.ClassPermission},
		{"400 without an ID", always(http.StatusBadRequest, contentTypeJSON, anIDLess), "HTTP status 400 Bad Request", toolerr.ClassSchema},
		{"413", always(http.StatusRequestEntityTooLarge, contentTypeJSON, `{"error":"too large"}`), "HTTP status 413 Request Entity Too Large", toolerr.ClassTarget},
		{"501", always(http.StatusNotImplemented, testTextPlain, "no"), "HTTP status 501 Not Implemented", toolerr.ClassTarget},
		{"503", always(http.StatusServiceUnavailable, testTextPlain, "no"), "HTTP status 503 Service Unavailable", toolerr.ClassTarget},
		{"404 for a record", always(http.StatusNotFound, testTextPlain, "record not found"), "HTTP status 404 Not Found", toolerr.ClassTarget},
		{"413 under another session", func(w http.ResponseWriter, r *http.Request, _ json.RawMessage) {
			w.Header().Set(mcpSessionHeader, "another")
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		}, "HTTP status 413 Request Entity Too Large", toolerr.ClassTarget},
		{"307 to no URL", func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
			w.Header().Set("Location", "http://[bad")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}, "HTTP status 307 Temporary Redirect", toolerr.ClassTarget},
		{"304", always(http.StatusNotModified, "", ""), "HTTP status 304 Not Modified", toolerr.ClassTarget},
		{"400 with the ID", func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, rpcAnswer(id, "error", `{"code":-32602,"message":"unknown tool"}`))
		}, "unknown tool", toolerr.ClassTarget},
		{"many values", func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
			w.Header().Set("Content-Type", contentTypeJSON)
			_, _ = io.WriteString(w, rpcAnswer(id, "result", `{"content":[],"structuredContent":`+manyValues()+`}`))
		}, "more than 1048576 JSON values", toolerr.ClassTarget},
		{"an answer with a broken media type", func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
			w.Header().Set("Content-Type", contentTypeJSON+"; charset")
			_, _ = io.WriteString(w, rpcAnswer(id, "result", `{"content":[]}`))
		}, unusable, toolerr.ClassTarget},
		{"two empty lines of data", events(func(json.RawMessage) string { return "data:\nid: 1\ndata:" }), unusable, toolerr.ClassTarget},
		{"a login page", always(http.StatusOK, "text/html", "<html>login</html>"), unusable, toolerr.ClassTarget},
		{"a redirect to a login page", func(w http.ResponseWriter, r *http.Request, _ json.RawMessage) {
			http.Redirect(w, r, "/login", http.StatusFound)
		}, unusable, toolerr.ClassTarget},
		{"no content", always(http.StatusNoContent, "", ""), unusable, toolerr.ClassTarget},
		{"JSON of another kind", always(http.StatusOK, contentTypeJSON, `{"error":"rate limited"}`), unusable, toolerr.ClassTarget},
		{"an error without an ID", always(http.StatusOK, contentTypeJSON, anIDLess), unusable, toolerr.ClassTarget},
		{"JSON nested too deep", func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
			w.Header().Set("Content-Type", contentTypeJSON)
			_, _ = io.WriteString(w, nested(id))
		}, unusable, toolerr.ClassTarget},
		{"an event nested too deep", events(func(id json.RawMessage) string { return "event: message\ndata: " + nested(id) }), unusable, toolerr.ClassTarget},
		{"an event without an ID", events(func(json.RawMessage) string { return "data: " + anIDLess }), unusable, toolerr.ClassTarget},
		{"a line that is no event", events(func(json.RawMessage) string { return "oops" }), unusable, toolerr.ClassTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rfGenerations(t, func(t *testing.T, stateless bool) {
				inner := newRFHost(t, stateless, rfServer(rfSilent(), rfFirst))
				mux := http.NewServeMux()
				mux.Handle("/", inner)
				mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = io.WriteString(w, "<html>login</html>")
				})
				host := newAnswerHost(t, mux, testMethodToolsCall)
				tr := rfConnected(t, rfPace(), host.entry())
				conn := tr.backends[rfLive]
				session := tr.currentSession(conn)

				host.set(tc.answer)
				_, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{})
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				if got := ErrorClass(err); got != tc.wantClass {
					t.Errorf("class = %q, want %q", got, tc.wantClass)
				}
				if got := host.asked.Load(); got != 1 {
					t.Errorf("the backend got the call %d times, want once", got)
				}
				host.answer.Store(nil)
				if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
					t.Errorf("the next call: %v", err)
				}
				if tr.currentSession(conn) != session {
					t.Errorf("the session was replaced:\n%s", tr.logs.String())
				}
			})
		})
	}
}

// An answer that names another session is taken all the same.
func TestMCPAdapter_AnswerUnderAnotherSession(t *testing.T) {
	host := newAnswerHost(t, newRFHost(t, false, rfServer(rfSilent(), rfFirst)), testMethodToolsCall)
	tr := rfConnected(t, rfPace(), host.entry())
	host.set(func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
		w.Header().Set(mcpSessionHeader, "another")
		w.Header().Set("Content-Type", contentTypeJSON)
		_, _ = io.WriteString(w, rpcAnswer(id, "result", `{"content":[]}`))
	})
	for range 2 {
		if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
			t.Error(err)
		}
	}
}

// A call that was refused got an answer: a session it was refused on is not
// one that says nothing.
func TestSessionCalls_RefusalIsAnAnswer(t *testing.T) {
	host := newAnswerHost(t, newRFHost(t, false, rfServer(rfSilent(), rfFirst)), testMethodToolsCall)
	tr := rfConnected(t, rfPace(), host.entry())
	conn := tr.backends[rfLive]
	for _, status := range []int{http.StatusForbidden, http.StatusNoContent} {
		host.set(always(status, "", ""))
		before := time.Now()
		if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil {
			t.Errorf("%d: the call did not fail", status)
		}
		if !conn.calls.answeredSince(before.Add(-time.Nanosecond)) {
			t.Errorf("%d counts for silence", status)
		}
	}
}

// An argument that is larger than an unmodified server takes fails its own
// call, and the calls of the others go on.
func TestMCPAdapter_TooLargeArgumentFailsItsCallAlone(t *testing.T) {
	rfGenerations(t, func(t *testing.T, stateless bool) {
		server := rfServer(rfSilent(), rfFirst)
		var runs atomic.Int64
		release := make(chan struct{})
		rfSlowTool(server, &runs, 10*time.Second, release)
		tr := rfConnected(t, rfPace(), newRFHost(t, stateless, server).entry(rfLive))
		conn := tr.backends[rfLive]
		session := tr.currentSession(conn)

		other := make(chan error, 1)
		go func() {
			_, err := tr.Execute(context.Background(), rfLiveSlow, map[string]any{})
			other <- err
		}()
		rfEventually(t, "the call of the other runs", func() bool { return runs.Load() == 1 })
		if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{"x": strings.Repeat("a", 4<<20+1)}); err == nil {
			t.Error("the server took an argument over its limit")
		}
		close(release)
		if err := <-other; err != nil {
			t.Errorf("the call of the other: %v", err)
		}
		if tr.currentSession(conn) != session {
			t.Error("the session was replaced")
		}
	})
}

// A call to a server that was restarted reaches it over a new session, once.
func TestMCPAdapter_CallOnAForgottenSessionIsSentOverANewOne(t *testing.T) {
	host := newRFHost(t, false, rfServer(rfSilent(), rfFirst))
	tr := rfConnected(t, rfPace(), host.entry(rfLive))
	fresh := rfServer(rfSilent(), rfFirst)
	calls := countCalls(fresh, nil)
	// The connections stay: a call whose connection breaks is not sent again.
	host.serve(fresh)
	if result, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil || result.IsError {
		t.Fatalf("Execute: %v, %+v", err, result)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("the server got the call %d times, want once", got)
	}
}

// TestMCPAdapter_ErrorCodesSendNoCallTwice pins that the codes the SDK uses
// for a closed connection send no call a second time when a backend sends
// them, whatever state the session is in.
func TestMCPAdapter_ErrorCodesSendNoCallTwice(t *testing.T) {
	t.Run("on every request", func(t *testing.T) {
		rfGenerations(t, func(t *testing.T, stateless bool) {
			server := rfServer(rfSilent(), rfFirst)
			var deny atomic.Bool
			server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if deny.Load() && method != testMethodInitialize && method != rfMethodDiscover {
						return nil, &jsonrpc.Error{Code: sdkCodeClientClosing, Message: "forbidden"}
					}
					return next(ctx, method, req)
				}
			})
			calls := countCalls(server, nil)
			tr := rfConnected(t, rfPace(), newRFHost(t, stateless, server).entry(rfLive))
			deny.Store(true)
			if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil {
				t.Error("the call did not fail")
			}
			if got := calls.Load(); got != 1 {
				t.Errorf("the backend got the call %d times, want once", got)
			}
		})
	})
	t.Run("while the session is replaced", func(t *testing.T) {
		rfGenerations(t, func(t *testing.T, stateless bool) {
			server := rfServer(rfSilent(), rfFirst)
			release := make(chan struct{})
			calls := countCalls(server, func() error {
				<-release
				return &jsonrpc.Error{Code: sdkCodeServerClosing, Message: "no such record"}
			})
			tr := rfConnected(t, rfPace(), newRFHost(t, stateless, server).entry(rfLive))
			conn := tr.backends[rfLive]
			before := tr.currentSession(conn)
			done := make(chan error, 1)
			go func() {
				_, err := tr.Execute(context.Background(), rfLiveFirst, map[string]any{})
				done <- err
			}()
			rfEventually(t, "the call runs", func() bool { return calls.Load() == 1 })
			conn.cursor.pages = mcpMaxCursorPages + 1
			tr.renewSession(t.Context(), rfLive, conn)
			if tr.currentSession(conn) == before {
				t.Fatal("the session was not replaced")
			}
			close(release)
			if err := <-done; err == nil {
				t.Error("the call did not fail")
			}
			if got := calls.Load(); got != 1 {
				t.Errorf("the backend got the call %d times, want once", got)
			}
		})
	})
}

// Over a transport other than HTTP, a call is marked as sent when it is
// written, and is not when the session is closed.
func TestTracedTransport(t *testing.T) {
	server := rfServer(rfSilent(), rfFirst)
	countCalls(server, func() error { return &jsonrpc.Error{Code: sdkCodeServerClosing, Message: "no"} })
	here, there := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), there, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: testBackendNameTest, Version: testVersion01}, nil)
	session, err := client.Connect(t.Context(), &tracedTransport{Transport: here}, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func() (*callTrace, error) {
		trace := &callTrace{}
		_, err := session.CallTool(context.WithValue(t.Context(), callTraceKey{}, trace), &mcp.CallToolParams{Name: rfFirst})
		return trace, err
	}
	if trace, err := call(); err == nil || trace.notTaken(err) {
		t.Errorf("error of the server: %v, taken for a call that was not sent", err)
	}
	_ = session.Close()
	if trace, err := call(); err == nil || !trace.notTaken(err) {
		t.Errorf("error on a closed session: %v, taken for a call that was sent", err)
	}
}

// Over HTTP+SSE a call that is refused fails alone, and the body of the
// answer to a POST, which nobody reads, decides nothing.
func TestMCPAdapter_RefusalOverSSEFailsItsCallAlone(t *testing.T) {
	server := rfServer(rfSilent(), rfFirst)
	handler := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return server }, nil)
	host := newAnswerHost(t, handler, testMethodToolsCall)
	tr := rfConnected(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: host.URL + "/sse"})
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)

	host.set(always(http.StatusForbidden, testTextPlain, "no"))
	_, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "HTTP status 403 Forbidden") || ErrorClass(err) != toolerr.ClassPermission {
		t.Errorf("refused: error = %v of class %q", err, ErrorClass(err))
	}
	host.set(func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = conn.Close()
		}
	})
	if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil {
		t.Error("a call whose connection broke did not fail")
	}
	host.set(func(w http.ResponseWriter, r *http.Request, _ json.RawMessage) {
		handler.ServeHTTP(httptest.NewRecorder(), r)
		w.Header().Set("Content-Type", contentTypeJSON)
		_, _ = w.Write(make([]byte, maxMCPAnswerBytes+1))
	})
	if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
		t.Errorf("a call whose POST has a large answer: %v", err)
	}
	for _, location := range []string{"https://login.example.test/", "http://[bad"} {
		host.set(func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil {
			t.Errorf("a call redirected to %s did not fail", location)
		}
	}
	host.answer.Store(nil)
	if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
		t.Errorf("the next call: %v", err)
	}
	if tr.currentSession(conn) != session {
		t.Errorf("the session was replaced:\n%s", tr.logs.String())
	}
}

// The notice that a caller gave up a call ends no session when the server
// refuses it, nor when it names another session with its answer.
func TestMCPAdapter_RefusedCancellationKeepsTheSession(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request, json.RawMessage){
		"not implemented": always(http.StatusNotImplemented, testTextPlain, "no"),
		"another session": func(w http.ResponseWriter, _ *http.Request, _ json.RawMessage) {
			w.Header().Set(mcpSessionHeader, "another")
			w.WriteHeader(http.StatusAccepted)
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := rfServer(rfSilent(), rfFirst)
			host := newAnswerHost(t, newRFHost(t, false, server), mcpMethodCancelled)
			host.set(answer)
			withOther(t, server, host.entry(), func(tr *rfTracked) {
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				if _, err := tr.Execute(ctx, rfLiveSlow, map[string]any{}); err == nil {
					t.Error("the call was not given up")
				}
				rfEventually(t, "the server got the notice", func() bool { return host.asked.Load() == 1 })
				time.Sleep(50 * time.Millisecond)
				if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
					t.Errorf("the next call: %v", err)
				}
			})
		})
	}
}

// largeEvent answers with one event of a compressed stream that carries size
// bytes of text.
func largeEvent(document string, size int) func(http.ResponseWriter, *http.Request, json.RawMessage) {
	return func(w http.ResponseWriter, _ *http.Request, id json.RawMessage) {
		w.Header().Set("Content-Type", contentTypeEvents)
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		before, after, _ := strings.Cut(strings.Replace(document, "%s", string(id), 1), "%s")
		_, _ = io.WriteString(gz, "data: "+before)
		chunk := bytes.Repeat([]byte("A"), 1<<20)
		for size > 0 {
			n := min(size, len(chunk))
			if _, err := gz.Write(chunk[:n]); err != nil {
				return
			}
			size -= n
		}
		_, _ = io.WriteString(gz, after+"\n\n")
		_ = gz.Close()
	}
}

// One event of a stream has the bound of a document, and an event over it
// fails the request it answers alone.
func TestMCPAdapter_EventIsBounded(t *testing.T) {
	const tooLarge = "larger than 16 MB"
	rfGenerations(t, func(t *testing.T, stateless bool) {
		host := newAnswerHost(t, newRFHost(t, stateless, rfServer(rfSilent(), rfFirst)), testMethodToolsCall)
		tr := rfConnected(t, rfPace(), host.entry())
		conn := tr.backends[rfLive]
		session := tr.currentSession(conn)

		host.set(largeEvent(callDocument, maxMCPAnswerBytes-1024))
		if result, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil || len(fmt.Sprint(result.Content)) < maxMCPAnswerBytes-1024 {
			t.Errorf("an event under the limit: %v", err)
		}
		host.set(largeEvent(callDocument, 128<<20))
		if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err == nil || !strings.Contains(err.Error(), tooLarge) {
			t.Errorf("an event over the limit: %v, want %q", err, tooLarge)
		}
		if tr.currentSession(conn) != session {
			t.Error("the session was replaced")
		}
	})

	t.Run("a tool list", func(t *testing.T) {
		host := newAnswerHost(t, newRFHost(t, false, rfServer(rfSilent(), rfFirst)), testMethodToolsList)
		tr := rfConnected(t, rfPace(), host.entry())
		conn := tr.backends[rfLive]
		session := tr.currentSession(conn)
		host.set(largeEvent(listDocument, maxMCPAnswerBytes))
		if err := tr.discoverTools(t.Context(), rfLive, conn); err == nil || !strings.Contains(err.Error(), tooLarge) {
			t.Errorf("error = %v, want %q", err, tooLarge)
		}
		if tr.currentSession(conn) != session || !tr.lists(rfLiveFirst) {
			t.Errorf("tools = %v, want the session and the list of before", tr.toolNames())
		}
	})
}

// An event without an end on the stream of notifications is not kept: it
// ends the session.
func TestMCPAdapter_NotificationIsBounded(t *testing.T) {
	inner := newRFHost(t, false, rfServer(rfSilent(), rfFirst))
	var streams atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			inner.ServeHTTP(w, r)
			return
		}
		if streams.Add(1) > 1 {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", contentTypeEvents)
		_, _ = io.WriteString(w, "data: ")
		chunk := bytes.Repeat([]byte("A"), 1<<20)
		for range 64 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		<-r.Context().Done()
	}))
	t.Cleanup(ts.Close)
	tr := rfConnected(t, rfPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
	rfEventually(t, "the session is over", func() bool { return strings.Contains(tr.logs.String(), rfLostLine) })
}

// A server that leaves the answer to the request for its stream open can be
// connected all the same when it offers none.
func TestMCPAdapter_OpenAnswerInPlaceOfTheStream(t *testing.T) {
	for _, tc := range []struct {
		status    int
		mediaType string
	}{
		{http.StatusOK, contentTypeJSON},
		{http.StatusOK, "text/html"},
		{http.StatusMethodNotAllowed, testTextPlain},
		{http.StatusNotFound, contentTypeJSON},
	} {
		t.Run(fmt.Sprint(tc.status, " ", tc.mediaType), func(t *testing.T) {
			inner := newRFHost(t, false, rfServer(rfSilent(), rfFirst))
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					inner.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Content-Type", tc.mediaType)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, " ")
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(ts.Close)
			pace := rfPace()
			pace.handshake = 3 * time.Second
			tr := rfAdapter(t, pace, BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL})
			if err := tr.connectBackend(t.Context(), rfLive, tr.backends[rfLive]); err != nil {
				t.Fatal(err)
			}
			if _, err := tr.Execute(t.Context(), rfLiveFirst, map[string]any{}); err != nil {
				t.Error(err)
			}
		})
	}
}

// A call that waits for another one to connect the backend waits no longer
// than its deadline.
func TestMCPAdapter_CallWaitsForAConnectUpToItsDeadline(t *testing.T) {
	tr := rfConnected(t, rfPace(), newRFHost(t, false, rfServer(rfSilent(), rfFirst)).entry(rfLive))
	conn := tr.backends[rfLive]
	if err := conn.op.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer conn.op.unlock()
	lost := tr.currentSession(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := tr.reconnectAfter(ctx, rfLive, conn, lost)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want the deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the call still waits after its deadline")
	}
}

// callRequest is a request as the SDK sends one for a call.
func callRequest(t *testing.T, ctx context.Context, method string) *http.Request { //nolint:revive // t comes first in a test helper
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, "http://backend.test/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"id":8}}`))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestMessageOf(t *testing.T) {
	for _, tc := range []struct {
		body, want, method string
		answer             bool
	}{
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{}}`, "7", testMethodToolsCall, false},
		{`{"jsonrpc":"2.0","id":"a\"b","method":"ping"}`, `"a\"b"`, mcpMethodPing, false},
		{`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"id":1}}`, "", "notifications/initialized", false},
		{`{"jsonrpc":"2.0","id":7,"result":{"method":"x"}}`, "", "", true},
		{`{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"x"}}`, "", "", true},
		{`[]`, "", "", false},
		{``, "", "", false},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://backend.test", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if got, method, answer := messageOf(req); string(got) != tc.want || method != tc.method || answer != tc.answer {
			t.Errorf("messageOf(%s) = %q, %q, %v, want %q, %q, %v", tc.body, got, method, answer, tc.want, tc.method, tc.answer)
		}
	}
}

// TestEventBody pins what of a stream reaches the SDK: every event it takes
// as it was sent, and an error for the request in place of one it does not.
func TestEventBody(t *testing.T) {
	const (
		notice = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n"
		result = "id: 4\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":7,\"result\":{}}\n\n"
		other  = ": a comment\n\nevent: ping\ndata: no JSON\n\nretry: 100\ndata:\n\n"

		ofCall     = "a call"
		ofToolMesh = "a request of ToolMesh"
		ofNobody   = "no request"
	)
	failed := func(failure *jsonrpc.Error) string {
		return fmt.Sprintf("data: {\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":%d,\"message\":%q}}\n\n", failure.Code, failure.Message)
	}
	errCut := errors.New("cut off")
	for _, tc := range []struct {
		name    string
		stream  io.Reader
		of      string
		want    string
		wantErr error
	}{
		{"events the SDK takes", strings.NewReader(notice + other + result), ofCall, notice + other + result, nil},
		{"no blank line at the end", strings.NewReader(notice + strings.TrimSpace(result)), ofCall, notice + strings.TrimSpace(result), nil},
		{"no JSON", strings.NewReader(notice + "data: oops\n\n" + result), ofCall, notice + failed(errAnswerUnusable), nil},
		{"two lines of data without any", strings.NewReader("data:\nid: 1\ndata:\n\n"), ofCall, failed(errAnswerUnusable), nil},
		{"many values", strings.NewReader(notice + "data: " + manyValues() + "\n\n"), ofToolMesh, notice + failed(errAnswerTooManyValues), nil},
		{"many values after a quote", strings.NewReader(": \"\ndata: " + manyValues() + "\n\n"), ofCall, failed(errAnswerTooManyValues), nil},
		{"many values in an event nobody reads", strings.NewReader("event: x\ndata: " + manyValues() + "\n\n"), ofCall, "event: x\ndata: " + manyValues() + "\n\n", nil},
		{"many values in a notification", strings.NewReader("id: 3\ndata: " + manyValues() + "\n\ndata: " + manyValues() + "\n\n" + notice), ofNobody, "id: 3\n\n\n" + notice, nil},
		{"many values in an answer among the notifications", strings.NewReader("id: 3\ndata: " + rpcAnswer(json.RawMessage("7"), "result", manyValues()) + "\n\n" + notice), ofNobody, "id: 3\n" + failed(errAnswerTooManyValues) + notice, nil},
		{"no JSON among the notifications", strings.NewReader("data: oops\n\n" + notice), ofNobody, "data: oops\n\n" + notice, nil},
		{"too large among the notifications", strings.NewReader(notice + "data: " + strings.Repeat("A", maxMCPAnswerBytes)), ofNobody, notice + errAnswerTooLarge.Message + "\n\n", nil},
		{"no JSON at the end", strings.NewReader("data: oops"), ofCall, failed(errAnswerUnusable), nil},
		{"no JSON for a request of ToolMesh", strings.NewReader("data: oops\n\n"), ofToolMesh, "data: oops\n\n", nil},
		{"too large", strings.NewReader(notice + "data: " + strings.Repeat("A", maxMCPAnswerBytes)), ofToolMesh, notice + failed(errAnswerTooLarge), nil},
		{"cut off", io.MultiReader(strings.NewReader(notice+"data: {"), iotest.ErrReader(errCut)), ofCall, notice, errCut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				trace *callTrace
				id    json.RawMessage
			)
			if tc.of == ofCall {
				trace = &callTrace{}
			}
			if tc.of != ofNobody {
				id = json.RawMessage("7")
			}
			got, err := io.ReadAll(iotest.HalfReader(newEventBody(io.NopCloser(tc.stream), trace, id)))
			if string(got) != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("got %.300q, %v\nwant %.300q, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// An event with a line for every few bytes takes no longer than one with a
// single line.
func TestParseEvent_ManyLines(t *testing.T) {
	event := bytes.Repeat([]byte("data:1\n"), maxMCPAnswerBytes/7)
	start := time.Now()
	if e, ok := parseEvent(event); !ok || isMessage(e.data) {
		t.Error("numbers in lines are no JSON-RPC message")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s", took)
	}
}

// What the SDK reads for a call after its stream broke is looked at like the
// beginning of the answer.
func TestTakeAnswer_RestOfAStream(t *testing.T) {
	trace := &callTrace{}
	ctx := context.WithValue(t.Context(), callTraceKey{}, trace)
	events := func(body string) *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{testHeaderContentType: {contentTypeEvents}}, Body: io.NopCloser(strings.NewReader(body))}
	}
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		resp := events("data: oops\n\n")
		if err := (&sessionTransport{}).takeAnswer(callRequest(t, ctx, method), resp); err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !bytes.Contains(got, []byte(`"id":7,"error"`)) {
			t.Errorf("%s: got %q, want an error for the call", method, got)
		}
	}
}

// The stream of notifications is looked at too, but not that of the older
// transport: the answers to the calls come over it (see boundedConnection).
func TestTakeAnswer_NotificationStream(t *testing.T) {
	event := "id: 3\ndata: " + manyValues() + "\n\n"
	for eventsOnly, want := range map[bool]string{false: "id: 3\n\n", true: event} {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{testHeaderContentType: {contentTypeEvents}}, Body: io.NopCloser(strings.NewReader(event))}
		if err := (&sessionTransport{eventsOnly: eventsOnly}).takeAnswer(callRequest(t, t.Context(), http.MethodGet), resp); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(got) != want {
			t.Errorf("eventsOnly = %v: got %.100q, %v, want %.100q", eventsOnly, got, err, want)
		}
	}
}

// So is the JSON document in place of the stream a request asked for, once it
// is read.
func TestTakeAnswer_DocumentInPlaceOfTheStream(t *testing.T) {
	for doc, want := range map[string]string{
		"{}":         "{}",
		manyValues(): string(errorDocument(json.RawMessage("7"), errAnswerTooManyValues)),
	} {
		req := callRequest(t, t.Context(), http.MethodPost)
		req.Header.Set(mcpMethodHeader, mcpMethodListen)
		body, end := io.Pipe()
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{testHeaderContentType: {contentTypeJSON}}, Body: body}
		if err := (&sessionTransport{}).takeAnswer(req, resp); err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _ = io.WriteString(end, doc)
			_ = end.Close()
		}()
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(got) != want {
			t.Errorf("got %.200q, %v, want %.200q", got, err, want)
		}
	}
}
