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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// scPingMethod is the method of a ping, and scPingBody how it looks in
	// the body of a request.
	scPingMethod = "ping"
	scPingBody   = `"method":"` + scPingMethod + `"`
	// scReplacedLine is the log line of a session that did not answer.
	scReplacedLine = "did not answer on its session"
)

// errSCGone ends a request of the fake server whose session was closed.
var errSCGone = errors.New("the session was closed")

// scPace is the timing of the tests of a session that stops answering: a
// round every few milliseconds, and short waits for the ping and the list.
func scPace() mcpPace {
	pace := rfPace()
	pace.refresh = 30 * time.Millisecond
	pace.ping = 300 * time.Millisecond
	pace.list = time.Second
	pace.drain = 5 * time.Second
	return pace
}

// scHandshakeOnly are the options of a server of the older generation of
// the protocol: every session opens with initialize, and the server keeps
// it.
func scHandshakeOnly() *mcp.ServerOptions {
	return &mcp.ServerOptions{SupportedProtocolVersions: []string{mcpRevisionHandshake}}
}

// sharedConnHost serves an MCP server over Streamable HTTP the way a server
// does that keeps one connection for all of its sessions, as a server built
// with a single server object of an MCP SDK may: every answer goes to the
// session opened last, and once any session has been closed, no session
// gets an answer until the next one is opened. A request that gets no
// answer is left open until a session is closed. The host takes the time
// deleteDelay to close a session, as a busy server may.
type sharedConnHost struct {
	ts          *httptest.Server
	deleteDelay time.Duration

	mu       sync.Mutex
	newest   string
	attached bool
	// gone is closed when a session is closed, and replaced.
	gone chan struct{}
}

func newSharedConnHost(t *testing.T, server *mcp.Server, deleteDelay time.Duration) *sharedConnHost {
	t.Helper()
	h := &sharedConnHost{deleteDelay: deleteDelay, gone: make(chan struct{})}
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			id := req.GetSession().ID()
			if method == testMethodInitialize {
				result, err := next(ctx, method, req)
				if err == nil {
					h.attach(id)
				}
				return result, err
			}
			if strings.HasPrefix(method, "notifications/") || h.answers(id) {
				return next(ctx, method, req)
			}
			return nil, h.leaveOpen(ctx)
		}
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	h.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			time.Sleep(h.deleteDelay)
			h.detach()
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(h.ts.Close)
	// Runs before the server is closed: requests left open end.
	t.Cleanup(h.detach)
	return h
}

// attach makes the session opened last the one that gets the answers.
func (h *sharedConnHost) attach(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.newest, h.attached = id, true
}

// detach is what closing a session does to the server: it lets go of its
// connection, no session gets an answer any more, and the requests left
// open end.
func (h *sharedConnHost) detach() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attached = false
	close(h.gone)
	h.gone = make(chan struct{})
}

func (h *sharedConnHost) answers(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.attached && id == h.newest
}

// leaveOpen holds a request without an answer until a session is closed.
func (h *sharedConnHost) leaveOpen(ctx context.Context) error {
	h.mu.Lock()
	gone := h.gone
	h.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-gone:
		return errSCGone
	}
}

// entry is the backends.yaml entry of the backend the host serves.
func (h *sharedConnHost) entry() BackendEntry {
	return BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: h.ts.URL}
}

// scCall calls the tool of the backend and gives up after a few seconds.
func scCall(t *testing.T, tr *rfTracked) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := tr.Execute(ctx, rfLiveFirst, map[string]any{})
	if err != nil || result.IsError {
		t.Fatalf("call: %v %+v\n%s", err, result, tr.logs.String())
	}
}

// A reload of backends.yaml connects every MCP backend anew before it closes
// the sessions it replaces. A server that keeps one connection for all of
// its sessions answers the new session until the old one is closed, and then
// no one: its handlers still run, but every answer is dropped. The adapter
// finds that the session says nothing to a ping, closes it, and only then
// connects the backend again, which the server answers. A call that waits on
// the silent session for an answer is waited for, since closing the session
// waits for it. The server takes its time to close a session as well: a
// session opened before the old one is closed would be left without answers.
func TestMCPAdapter_SessionLeftWithoutAnswersIsReplaced(t *testing.T) {
	for _, tc := range []struct {
		name string
		// callFor is how long a call waits on the silent session; 0 makes
		// none.
		callFor time.Duration
	}{
		{"no call runs", 0},
		{"a call waits for an answer", 2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newSharedConnHost(t, rfServer(scHandshakeOnly(), rfFirst), 300*time.Millisecond)

			// The adapter in use before the reload, and the one the reload
			// builds.
			replaced := rfConnected(t, rfPace(), host.entry())
			current := rfConnected(t, scPace(), host.entry())
			conn := current.backends[rfLive]
			opened := current.currentSession(conn)
			if got := sessionRevision(opened); got != mcpRevisionHandshake {
				t.Fatalf("revision = %q, want %q", got, mcpRevisionHandshake)
			}

			// The reload closes the adapter it replaced.
			replaced.Close()
			called := make(chan struct{})
			go func() {
				defer close(called)
				if tc.callFor > 0 {
					ctx, cancel := context.WithTimeout(context.Background(), tc.callFor)
					defer cancel()
					_, _ = current.Execute(ctx, rfLiveFirst, map[string]any{})
				}
			}()

			rfEventually(t, "the session that gets no answers is replaced", func() bool {
				s := current.currentSession(conn)
				return s != nil && s != opened
			})
			fresh := current.currentSession(conn)

			// The new session keeps getting answers: rounds of the watcher
			// after the call has given up it is still in place, and a call
			// reaches the backend.
			<-called
			time.Sleep(5 * scPace().ping)
			if current.currentSession(conn) != fresh {
				t.Errorf("the new session was replaced as well:\n%s", current.logs.String())
			}
			scCall(t, current)
			if got := strings.Count(current.logs.String(), scReplacedLine); got != 1 {
				t.Errorf("replacements logged = %d, want 1:\n%s", got, current.logs.String())
			}
		})
	}
}

// A session can stop answering between the ping of a round and the reading
// of the tool list. The reading then gets no answer, and the session is asked
// again at once, not only at the next round, which here never comes: the
// periodic reading is off.
func TestMCPAdapter_SessionFallingSilentDuringAReadingIsReplaced(t *testing.T) {
	server := rfServer(scHandshakeOnly(), rfFirst)
	host := newSharedConnHost(t, server, 0)
	// The listing after the one at connect is where the server stops
	// answering.
	var lists atomic.Int64
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != testMethodToolsList || lists.Add(1) != 2 {
				return next(ctx, method, req)
			}
			host.detach()
			return nil, host.leaveOpen(ctx)
		}
	})
	pace := scPace()
	pace.refresh = 0
	tr := rfConnected(t, pace, host.entry())
	conn := tr.backends[rfLive]
	opened := tr.currentSession(conn)

	tr.wakeWatcher(conn)
	rfEventually(t, "the session that fell silent is replaced", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != opened
	})
	scCall(t, tr)
}

// CheckSessions has a session asked at once whether it answers, which a
// reload does once it has closed the sessions it replaced. With the periodic
// reading off, nothing else would ask.
func TestMCPAdapter_CheckSessionsAsksAtOnce(t *testing.T) {
	host := newSharedConnHost(t, rfServer(scHandshakeOnly(), rfFirst), 0)
	pace := scPace()
	pace.refresh = 0
	tr := rfConnected(t, pace, host.entry())
	conn := tr.backends[rfLive]
	opened := tr.currentSession(conn)

	host.detach()
	tr.CheckSessions()
	rfEventually(t, "the session that gets no answers is replaced", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != opened
	})
	scCall(t, tr)
}

// A server that handles one request at a time says nothing to a ping while
// it works on a long call. The session is replaced all the same, but the
// call is not cut off: it returns with its result, and the backend is
// connected again once it has.
func TestMCPAdapter_CallOnASilentSessionIsLeftToFinish(t *testing.T) {
	server := rfServer(scHandshakeOnly(), rfFirst)
	// The first call holds the server until it is released; every other
	// request waits for it.
	var (
		busy     sync.Mutex
		calls    atomic.Int64
		started  = make(chan struct{})
		release  = make(chan struct{})
		released sync.Once
	)
	free := func() { released.Do(func() { close(release) }) }
	defer free()
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if strings.HasPrefix(method, "notifications/") {
				return next(ctx, method, req)
			}
			if method == testMethodToolsCall && calls.Add(1) == 1 {
				busy.Lock()
				close(started)
				<-release
				busy.Unlock()
				return next(ctx, method, req)
			}
			busy.Lock()
			busy.Unlock() //nolint:staticcheck // waits for the call that holds the server
			return next(ctx, method, req)
		}
	})
	host := newRFHost(t, false, server)
	tr := rfConnected(t, scPace(), host.entry(rfLive))
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)

	type outcome struct {
		result *ToolResult
		err    error
	}
	called := make(chan outcome, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		result, err := tr.Execute(ctx, rfLiveFirst, map[string]any{})
		called <- outcome{result, err}
	}()
	<-started

	rfEventually(t, "the watcher has found the session silent", func() bool {
		return strings.Contains(tr.logs.String(), scReplacedLine)
	})
	if tr.currentSession(conn) != nil {
		t.Error("the backend is connected again while the call on the silent session runs")
	}

	free()
	got := <-called
	if got.err != nil || got.result.IsError {
		t.Fatalf("the long call was cut off: %v %+v", got.err, got.result)
	}
	rfEventually(t, "the backend is connected again", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != session
	})
	scCall(t, tr)
}

// A stdio backend is a process of its own for every session. One that
// handles one request at a time says nothing while it works on a long call;
// it is not asked whether it answers, and keeps its process.
func TestMCPAdapter_BusyStdioBackendKeepsItsProcess(t *testing.T) {
	logs := &rfLogs{}
	adapter := helperStdioAdapter(t, mcpHelperBusy, logs)
	pace := scPace()
	adapter.pace = &pace
	if err := adapter.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := adapter.backends[testBackendNameTest]
	session := adapter.currentSession(conn)

	// The call takes a second, several rounds of the watcher.
	result, err := adapter.Execute(context.Background(), testBackendNameTest+"_"+testToolQuery, map[string]any{})
	if err != nil || result.IsError {
		t.Fatalf("call: %v %+v\n%s", err, result, logs.String())
	}
	if adapter.currentSession(conn) != session {
		t.Errorf("the backend was connected again while it worked on a call:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), scReplacedLine) {
		t.Errorf("a stdio backend was taken for a silent one:\n%s", logs.String())
	}
}

// A session that answers the ping keeps running, also when the answer is an
// error: only silence counts. A session of the stateless revision is not
// asked at all; that revision has no ping.
func TestMCPAdapter_AnsweringSessionIsKept(t *testing.T) {
	refusing := func() *mcp.Server {
		server := rfServer(scHandshakeOnly(), rfFirst)
		server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == scPingMethod {
					return nil, errors.New("ping refused")
				}
				return next(ctx, method, req)
			}
		})
		return server
	}
	for _, tc := range []struct {
		name      string
		stateless bool
		server    *mcp.Server
		pinged    bool
	}{
		{"answers the ping", false, rfServer(scHandshakeOnly(), rfFirst), true},
		{"answers the ping with an error", false, refusing(), true},
		{"stateless revision", true, rfServer(nil, rfFirst), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newRFHost(t, tc.stateless, tc.server)
			var pings atomic.Int64
			counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Body != nil {
					body, _ := io.ReadAll(r.Body)
					if bytes.Contains(body, []byte(scPingBody)) {
						pings.Add(1)
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				host.ServeHTTP(w, r)
			}))
			t.Cleanup(counting.Close)

			tr := rfConnected(t, scPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: counting.URL})
			conn := tr.backends[rfLive]
			session := tr.currentSession(conn)

			listed := host.lists.Load()
			rfEventually(t, "the watcher has run several rounds", func() bool {
				return host.lists.Load() >= listed+5
			})
			if got := tr.currentSession(conn); got != session {
				t.Errorf("the session was replaced:\n%s", tr.logs.String())
			}
			if tc.pinged && pings.Load() == 0 {
				t.Error("the session was not asked whether it answers")
			}
			if !tc.pinged && pings.Load() != 0 {
				t.Errorf("a session of the stateless revision got %d pings", pings.Load())
			}
			if logs := tr.logs.String(); strings.Contains(logs, scReplacedLine) {
				t.Errorf("an answering session was taken for a silent one:\n%s", logs)
			}
			scCall(t, tr)
		})
	}
}
