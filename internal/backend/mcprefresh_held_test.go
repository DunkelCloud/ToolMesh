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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// What counts as an answer of a backend, and what holds a session that says
// nothing: the tests of silentForGood and sessionCalls with real sessions.

// scRequestTimeout is the setting TOOLMESH_MCP_TIMEOUT of the tests in which
// the transport gives up on a request before its sender does.
const scRequestTimeout = "1"

// scHungHost serves an MCP server over Streamable HTTP and, from the moment
// the test sets deaf, holds every request without sending a header until
// the next session is opened, as a server or a proxy in front of it does
// that has hung. A request it holds ends when its sender gives up.
type scHungHost struct {
	ts   *httptest.Server
	deaf atomic.Bool
}

func newSCHungHost(t *testing.T, server *mcp.Server) *scHungHost {
	t.Helper()
	h := &scHungHost{}
	quit := make(chan struct{})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	h.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			switch {
			case bytes.Contains(body, []byte(`"method":"`+testMethodInitialize+`"`)):
				h.deaf.Store(false)
			case h.deaf.Load() && !bytes.Contains(body, []byte(`"method":"notifications/`)):
				select {
				case <-r.Context().Done():
				case <-quit:
				}
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(h.ts.Close)
	// Runs before the server is closed: requests held end.
	t.Cleanup(func() { close(quit) })
	return h
}

func (h *scHungHost) entry() BackendEntry {
	return BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: h.ts.URL}
}

// What counts as an answer of the backend, with the errors the SDK returns:
// a result and an error the backend sent do. The caller's deadline, the
// timeout of the request in the transport, a call on a closed session and an
// error of the transport do not, nor an error a backend sends under a code
// the SDK keeps for errors of its own. The cases of the SDK pin what
// answeredByBackend relies on, the code of a request the transport gave up
// on among it.
func TestAnsweredByBackend(t *testing.T) {
	t.Setenv("TOOLMESH_MCP_TIMEOUT", scRequestTimeout)
	var refuseWith atomic.Int64
	server := rfServer(scHandshakeOnly(), rfFirst)
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if code := refuseWith.Load(); code != 0 && method == testMethodToolsCall {
				return nil, &jsonrpc.Error{Code: code, Message: "refused"}
			}
			return next(ctx, method, req)
		}
	})
	host := newSCHungHost(t, server)
	// No ping and no periodic reading: the session stays as it is.
	tr := rfConnected(t, rfPace(), host.entry())
	session := tr.currentSession(tr.backends[rfLive])
	call := func(within time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), within)
		defer cancel()
		_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: rfFirst, Arguments: map[string]any{}})
		return err
	}
	check := func(what string, err error, want bool, code int64) {
		t.Helper()
		if got := answeredByBackend(err); got != want {
			t.Errorf("%s: answeredByBackend(%v) = %v, want %v", what, err, got, want)
		}
		if code == 0 {
			return
		}
		var sent *jsonrpc.Error
		if !errors.As(err, &sent) || sent.Code != code {
			t.Errorf("%s: error %v, want one with the code %d", what, err, code)
		}
	}

	check("a result", call(5*time.Second), true, 0)
	refuseWith.Store(4242)
	check("an error the backend sent", call(5*time.Second), true, 4242)
	refuseWith.Store(sdkCodeRejected)
	check("an error the backend sent under a code of the SDK", call(5*time.Second), false, sdkCodeRejected)
	refuseWith.Store(0)

	host.deaf.Store(true)
	err := call(200 * time.Millisecond)
	check("the caller's deadline", err, false, 0)
	err = call(5 * time.Second)
	if !strings.Contains(fmt.Sprint(err), "deadline exceeded") {
		t.Errorf("a call the backend holds: error %v, want the timeout of the transport", err)
	}
	check("the timeout of the transport", err, false, sdkCodeRejected)
	host.deaf.Store(false)

	_ = session.Close()
	err = call(5 * time.Second)
	if !errors.Is(err, mcp.ErrConnectionClosed) {
		t.Errorf("a call on a closed session: error %v, want %v", err, mcp.ErrConnectionClosed)
	}
	check("a call on a closed session", err, false, 0)
	closing := fmt.Errorf("calling: %w", &jsonrpc.Error{Code: sdkCodeClientClosing, Message: "client is closing"})
	check("a closing connection", closing, false, 0)

	refused := &url.Error{Op: "Post", URL: host.ts.URL, Err: errors.New("connection refused")}
	check("an error of the transport", fmt.Errorf("sending: %w: %w", &jsonrpc.Error{Code: 4242}, refused), false, 0)
	check("an error of this side", errors.New("calling the tool"), false, 0)
}

// A request that a backend holds without an answer fails in the transport
// once TOOLMESH_MCP_TIMEOUT is up, which can come before its sender gives
// up: before the caller's deadline, and before the time the ping is given.
// Neither failure is an answer of the backend. A session that holds every
// request is replaced, also while calls keep coming, and also when the ping
// is given longer than a request.
func TestMCPAdapter_TransportTimeoutIsNoAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ping    time.Duration
		callers int
	}{
		{"calls keep coming", 300 * time.Millisecond, 3},
		{"the ping is given longer than a request", 3 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TOOLMESH_MCP_TIMEOUT", scRequestTimeout)
			host := newSCHungHost(t, rfServer(scHandshakeOnly(), rfFirst))
			pace := scPace()
			pace.ping = tc.ping
			pace.callWait = time.Minute
			tr := rfConnected(t, pace, host.entry())
			conn := tr.backends[rfLive]
			opened := tr.currentSession(conn)
			scCall(t, tr)

			host.deaf.Store(true)
			var (
				callers sync.WaitGroup
				failed  atomic.Int64
			)
			for range tc.callers {
				callers.Go(func() {
					for tr.currentSession(conn) == opened {
						ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
						if _, err := tr.Execute(ctx, rfLiveFirst, map[string]any{}); err != nil {
							failed.Add(1)
						}
						cancel()
					}
				})
			}
			rfEventually(t, "the session that holds every request is replaced", func() bool {
				s := tr.currentSession(conn)
				return s != nil && s != opened
			})
			callers.Wait()
			if tc.callers > 0 && failed.Load() == 0 {
				t.Error("no call failed on the session that holds every request")
			}
			scCall(t, tr)
		})
	}
}

// A call that ran on a session when it fell silent holds it, and the
// session is asked again as soon as the call has returned, not at the next
// interval: here the periodic reading is off, and pace.callWait, which
// bounds only calls without a deadline, is long. The session is replaced
// after the call has given up, and not before.
func TestMCPAdapter_SessionHeldByACallIsAskedAgainWhenItReturns(t *testing.T) {
	host := newSharedConnHost(t, rfServer(scHandshakeOnly(), rfFirst), 0)
	pace := scPace()
	pace.refresh = 0
	pace.callWait = time.Minute
	tr := rfConnected(t, pace, host.entry())
	conn := tr.backends[rfLive]
	opened := tr.currentSession(conn)

	host.detach()
	const within = 1500 * time.Millisecond
	begin := time.Now()
	called := scCallAsync(tr, within)
	time.Sleep(50 * time.Millisecond)
	tr.CheckSessions()
	rfEventually(t, "the session that gets no answers is replaced", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != opened
	})
	select {
	case got := <-called:
		if got.err == nil {
			t.Error("the call on the silent session succeeded")
		}
	default:
		t.Errorf("the session was replaced after %s, while the call that held it still ran", time.Since(begin))
	}
	if got := strings.Count(tr.logs.String(), scWaitingLine); got < 1 {
		t.Errorf("the call did not hold the session:\n%s", tr.logs.String())
	}
	scCall(t, tr)
}

// A server that leaves pings unanswered and takes longer for its tool list
// than a ping is given loses its session once at most: the next session is
// given the full time of a reading after a ping without an answer, answers
// it and is kept, and the backend is named once in the log.
func TestMCPAdapter_PingIgnoringBackendWithASlowListIsKept(t *testing.T) {
	pace := scPace()
	server := rfServer(scHandshakeOnly(), rfFirst)
	quit := make(chan struct{})
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case testMethodToolsList:
				// Longer than a ping is given, shorter than a reading.
				time.Sleep(pace.ping + (pace.list-pace.ping)/2)
			case scPingMethod:
				select {
				case <-ctx.Done():
				case <-quit:
				}
				return nil, errSCGone
			}
			return next(ctx, method, req)
		}
	})
	host := newRFHost(t, false, server)
	t.Cleanup(func() { close(quit) })
	tr := rfConnected(t, pace, host.entry(rfLive))
	conn := tr.backends[rfLive]

	rfEventually(t, "the backend is named for leaving pings unanswered", func() bool {
		return strings.Contains(tr.logs.String(), scPingIgnoredLine)
	})
	session := tr.currentSession(conn)
	listed := host.lists.Load()
	rfEventually(t, "the watcher has run several rounds", func() bool {
		return host.lists.Load() >= listed+3
	})
	logs := tr.logs.String()
	if tr.currentSession(conn) != session {
		t.Errorf("the session that answers its readings was replaced:\n%s", logs)
	}
	if got := strings.Count(logs, scReplacedLine); got > 1 {
		t.Errorf("sessions replaced = %d, want one at most:\n%s", got, logs)
	}
	if got := strings.Count(logs, scPingIgnoredLine); got != 1 {
		t.Errorf("backend named %d times for leaving pings unanswered, want once:\n%s", got, logs)
	}
	scCall(t, tr)
}

// On the HTTP+SSE transport the answer to a call comes on the stream, which
// TOOLMESH_MCP_TIMEOUT does not bound: a call can take as long as its
// deadline allows. A server that handles one request at a time says nothing
// while it works on such a call; the call holds its session past
// pace.callWait, up to its deadline, and returns with its result.
func TestMCPAdapter_LongCallKeepsItsSSESession(t *testing.T) {
	server := newSCBusyServer()
	defer server.free()
	sse := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return server.Server }, nil)
	ts := httptest.NewServer(sse)
	t.Cleanup(ts.Close)
	pace := scPace()
	pace.callWait = 300 * time.Millisecond
	tr := rfConnected(t, pace, BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL + "/sse"})
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)
	if got := sessionRevision(session); got != mcpRevisionHandshake {
		t.Fatalf("revision = %q, want %q", got, mcpRevisionHandshake)
	}

	long := scCallAsync(tr, 10*time.Second)
	<-server.started
	rfEventually(t, "the watcher has found the session quiet", func() bool {
		logs := tr.logs.String()
		return strings.Contains(logs, scWaitingLine) || strings.Contains(logs, scReplacedLine)
	})
	time.Sleep(5 * pace.callWait)
	if tr.currentSession(conn) != session {
		t.Fatalf("the session was replaced while a call within its deadline ran on it:\n%s", tr.logs.String())
	}

	server.free()
	if got := <-long; got.err != nil || got.result.IsError {
		t.Fatalf("the long call: %v %+v\n%s", got.err, got.result, tr.logs.String())
	}
	time.Sleep(5 * pace.ping)
	if tr.currentSession(conn) != session || strings.Contains(tr.logs.String(), scReplacedLine) {
		t.Errorf("a busy session was taken for a silent one:\n%s", tr.logs.String())
	}
	scCall(t, tr)
}
