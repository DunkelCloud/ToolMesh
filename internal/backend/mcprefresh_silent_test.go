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
	// scWaitingLine is the log line of a session that did not answer while
	// calls run on it, and scPingIgnoredLine that of a backend that left a
	// ping unanswered and answered the reading of its tool list.
	scWaitingLine     = "while calls run on its session"
	scPingIgnoredLine = "did not answer a ping but answered the reading"
	// scNotClosedLine is the log line of a silent session whose close the
	// watcher stopped waiting for.
	scNotClosedLine = "is not closed yet"
	// scNotConnected is what a call to a backend without a session fails
	// with.
	scNotConnected = "not connected"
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
	pace.callWait = 5 * time.Second
	pace.drain = 5 * time.Second
	return pace
}

// scDeafener makes a server say nothing, from the moment the test sets deaf,
// to every request until the next session is opened, as a server does whose
// one connection now serves another session. A request left unanswered ends
// when its sender gives up, or with release.
type scDeafener struct {
	deaf atomic.Bool
	quit chan struct{}
	once sync.Once
	// heldCalls counts the tool calls left unanswered.
	heldCalls atomic.Int64
}

func newSCDeafener(server *mcp.Server) *scDeafener {
	d := &scDeafener{quit: make(chan struct{})}
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch {
			case method == testMethodInitialize:
				d.deaf.Store(false)
			case strings.HasPrefix(method, "notifications/"):
			case d.deaf.Load():
				if method == testMethodToolsCall {
					d.heldCalls.Add(1)
				}
				select {
				case <-ctx.Done():
				case <-d.quit:
				}
				return nil, errSCGone
			}
			return next(ctx, method, req)
		}
	})
	return d
}

// release ends the requests left unanswered. A test registers it after the
// host, so that it runs before the host is closed.
func (d *scDeafener) release() { d.once.Do(func() { close(d.quit) }) }

// scBusyServer is a server that handles one request at a time: the first
// tool call holds it until the test frees it, and every other request waits
// for that call.
type scBusyServer struct {
	*mcp.Server
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func newSCBusyServer() *scBusyServer {
	s := &scBusyServer{
		Server:  rfServer(scHandshakeOnly(), rfFirst),
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	var (
		busy  sync.Mutex
		calls atomic.Int64
	)
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if strings.HasPrefix(method, "notifications/") {
				return next(ctx, method, req)
			}
			if method == testMethodToolsCall && calls.Add(1) == 1 {
				busy.Lock()
				close(s.started)
				<-s.release
				busy.Unlock()
				return next(ctx, method, req)
			}
			busy.Lock()
			busy.Unlock() //nolint:staticcheck // waits for the call that holds the server
			return next(ctx, method, req)
		}
	})
	return s
}

// free lets the call that holds the server return.
func (s *scBusyServer) free() { s.once.Do(func() { close(s.release) }) }

// scOutcome is what a call returned.
type scOutcome struct {
	result *ToolResult
	err    error
}

// scCallAsync calls the tool of the backend in the background and gives up
// after within.
func scCallAsync(tr *rfTracked, within time.Duration) <-chan scOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	return scCallUnder(ctx, cancel, tr)
}

// scCallWithoutDeadline calls the tool of the backend in the background
// under a context without a deadline, which the returned function cancels.
// The test cancels it at the latest when it ends.
func scCallWithoutDeadline(t *testing.T, tr *rfTracked) (<-chan scOutcome, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return scCallUnder(ctx, cancel, tr), cancel
}

// scCallUnder calls the tool of the backend in the background under ctx,
// and calls cancel when the call has returned.
func scCallUnder(ctx context.Context, cancel context.CancelFunc, tr *rfTracked) <-chan scOutcome {
	called := make(chan scOutcome, 1)
	go func() {
		defer cancel()
		result, err := tr.Execute(ctx, rfLiveFirst, map[string]any{})
		called <- scOutcome{result, err}
	}()
	return called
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
// finds that the session says nothing to a ping nor to the reading of its
// tool list, closes it, and only then connects the backend again, which the
// server answers. A call that waits on the silent session for an answer is
// waited for: it holds the session when it ran on it before the session fell
// silent, and closing the session waits for it. The server takes its time to
// close a session as well: a session opened before the old one is closed
// would be left without answers.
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

// A call that finds its session closed connects the backend again and
// closes the old session in the background. The server takes its time to
// close it, and lets go of its one connection only after it has answered the
// new session's handshake: the new session gets no answers from then on. The
// session is asked at once when the close is done, not only at the next
// round, which here never comes: the periodic reading is off.
func TestMCPAdapter_SessionLeftWithoutAnswersByAReconnectIsReplaced(t *testing.T) {
	host := newSharedConnHost(t, rfServer(scHandshakeOnly(), rfFirst), 300*time.Millisecond)
	pace := scPace()
	pace.refresh = 0
	tr := rfConnected(t, pace, host.entry())
	conn := tr.backends[rfLive]
	lost := tr.currentSession(conn)

	reconnected, err := tr.reconnectAfter(context.Background(), rfLive, conn, lost)
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	rfEventually(t, "the session left without answers is replaced", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != lost && s != reconnected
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

// A server that handles one request at a time says nothing to a ping, nor
// to the reading of its tool list, while it works on a long call. The
// session is kept while the call runs, up to the call's deadline: the calls
// that come meanwhile wait behind the long one, as they would without the
// watcher, and all of them return with their results. A round the watcher
// is asked for meanwhile finds the session held as well.
func TestMCPAdapter_BusySessionIsKeptWhileACallRuns(t *testing.T) {
	server := newSCBusyServer()
	defer server.free()
	host := newRFHost(t, false, server.Server)
	tr := rfConnected(t, scPace(), host.entry(rfLive))
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)

	long := scCallAsync(tr, 10*time.Second)
	<-server.started
	rfEventually(t, "the watcher has found the session quiet", func() bool {
		return strings.Count(tr.logs.String(), scWaitingLine) >= 1
	})
	tr.CheckSessions()
	rfEventually(t, "the watcher has found the session quiet once more", func() bool {
		return strings.Count(tr.logs.String(), scWaitingLine) >= 2
	})
	queued := scCallAsync(tr, 10*time.Second)
	time.Sleep(3 * scPace().ping)
	if tr.currentSession(conn) != session {
		t.Fatalf("the session was replaced while a call ran on it:\n%s", tr.logs.String())
	}

	server.free()
	for _, called := range []<-chan scOutcome{long, queued} {
		got := <-called
		if got.err != nil || got.result.IsError {
			t.Fatalf("call: %v %+v\n%s", got.err, got.result, tr.logs.String())
		}
	}
	time.Sleep(5 * scPace().ping)
	if tr.currentSession(conn) != session {
		t.Errorf("the session was replaced after the call returned:\n%s", tr.logs.String())
	}
	if strings.Contains(tr.logs.String(), scReplacedLine) {
		t.Errorf("a busy session was taken for a silent one:\n%s", tr.logs.String())
	}
}

// A session with a call running on it that says nothing for longer than the
// call may take is replaced all the same: here a call without a deadline,
// for which that is pace.callWait. The call is not cut off: it returns with
// its result, and the backend is connected again once it has. Meanwhile a
// call fails at once as not connected, and so does a call that finds its
// session closing and would connect the backend itself: it does not wait for
// the close, whatever its deadline.
func TestMCPAdapter_CallOnASilentSessionIsLeftToFinish(t *testing.T) {
	server := newSCBusyServer()
	defer server.free()
	host := newRFHost(t, false, server.Server)
	pace := scPace()
	pace.callWait = 500 * time.Millisecond
	tr := rfConnected(t, pace, host.entry(rfLive))
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)

	long, _ := scCallWithoutDeadline(t, tr)
	<-server.started
	rfEventually(t, "the watcher has found the session silent", func() bool {
		return strings.Contains(tr.logs.String(), scReplacedLine)
	})
	if tr.currentSession(conn) != nil {
		t.Error("the backend is connected again while the call on the silent session runs")
	}

	begin := time.Now()
	if _, err := tr.Execute(context.Background(), rfLiveFirst, map[string]any{}); err == nil || !strings.Contains(err.Error(), scNotConnected) {
		t.Errorf("call while the silent session closes: error = %v, want one saying the backend is not connected", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := tr.reconnectAfter(ctx, rfLive, conn, session); err == nil {
		t.Error("a call connected the backend while its silent session closes")
	}
	if waited := time.Since(begin); waited > time.Second {
		t.Errorf("the calls waited %s for the silent session to close", waited)
	}

	server.free()
	got := <-long
	if got.err != nil || got.result.IsError {
		t.Fatalf("the long call was cut off: %v %+v", got.err, got.result)
	}
	rfEventually(t, "the backend is connected again", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != session
	})
	scCall(t, tr)
}

// A server may leave a ping unanswered and answer everything else. Its
// session answers the reading of the tool list that follows, and is kept:
// no call fails for the watcher, and the backend is named once in the log.
func TestMCPAdapter_SessionThatLeavesPingsUnansweredIsKept(t *testing.T) {
	server := rfServer(scHandshakeOnly(), rfFirst)
	quit := make(chan struct{})
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != scPingMethod {
				return next(ctx, method, req)
			}
			select {
			case <-ctx.Done():
			case <-quit:
			}
			return nil, errSCGone
		}
	})
	host := newRFHost(t, false, server)
	t.Cleanup(func() { close(quit) })
	tr := rfConnected(t, scPace(), host.entry(rfLive))
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)

	listed := host.lists.Load()
	for host.lists.Load() < listed+5 {
		scCall(t, tr)
		time.Sleep(20 * time.Millisecond)
	}
	if tr.currentSession(conn) != session {
		t.Errorf("the session was replaced:\n%s", tr.logs.String())
	}
	logs := tr.logs.String()
	if strings.Contains(logs, scReplacedLine) {
		t.Errorf("a session that answers its readings was taken for a silent one:\n%s", logs)
	}
	if got := strings.Count(logs, scPingIgnoredLine); got != 1 {
		t.Errorf("backend named %d times for leaving pings unanswered, want once:\n%s", got, logs)
	}
}

// The watcher waits for a silent session to be closed before it connects
// the backend again, and stops waiting after the time pace.drain gives it: a
// call that is left unanswered on the session keeps it open until the call
// gives up. The backend is connected again while that call still waits. The
// call has no deadline, and pace.callWait is zero, so it does not hold the
// session.
func TestMCPAdapter_SilentSessionNotClosedInTimeIsReplacedAllTheSame(t *testing.T) {
	server := rfServer(scHandshakeOnly(), rfFirst)
	deafener := newSCDeafener(server)
	host := newRFHost(t, false, server)
	t.Cleanup(deafener.release)
	pace := scPace()
	pace.callWait = 0
	pace.drain = 300 * time.Millisecond
	tr := rfConnected(t, pace, host.entry(rfLive))
	conn := tr.backends[rfLive]
	session := tr.currentSession(conn)

	deafener.deaf.Store(true)
	stuck, giveUp := scCallWithoutDeadline(t, tr)
	rfEventually(t, "the call is left unanswered", func() bool { return deafener.heldCalls.Load() > 0 })
	rfEventually(t, "the backend is connected again", func() bool {
		s := tr.currentSession(conn)
		return s != nil && s != session
	})
	select {
	case got := <-stuck:
		t.Fatalf("the call on the silent session returned before the backend was connected again: %v", got.err)
	default:
	}
	if !strings.Contains(tr.logs.String(), scNotClosedLine) {
		t.Errorf("the watcher did not say it stopped waiting for the close:\n%s", tr.logs.String())
	}
	scCall(t, tr)
	giveUp()
	if got := <-stuck; got.err == nil {
		t.Error("the call that got no answer succeeded")
	}
}

// Close ends the wait for a silent session to be closed: it returns within
// its grace period although a call on that session gets no answer. The call
// has no deadline, and pace.callWait is zero, so it does not hold the
// session.
func TestMCPAdapter_CloseEndsTheWaitForASilentSession(t *testing.T) {
	server := rfServer(scHandshakeOnly(), rfFirst)
	deafener := newSCDeafener(server)
	host := newRFHost(t, false, server)
	t.Cleanup(deafener.release)
	pace := scPace()
	pace.callWait = 0
	pace.drain = time.Minute
	tr := rfConnected(t, pace, host.entry(rfLive))

	deafener.deaf.Store(true)
	stuck, _ := scCallWithoutDeadline(t, tr)
	rfEventually(t, "the call is left unanswered", func() bool { return deafener.heldCalls.Load() > 0 })
	rfEventually(t, "the watcher has found the session silent", func() bool {
		return strings.Contains(tr.logs.String(), scReplacedLine)
	})
	closed := make(chan struct{})
	go func() {
		tr.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(pace.closeGrace + 3*time.Second):
		t.Fatalf("Close waited for the silent session longer than its grace period:\n%s", tr.logs.String())
	}
	select {
	case got := <-stuck:
		if got.err == nil {
			t.Error("the call that got no answer succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Error("Close did not end the call that got no answer")
	}
}

// A backend on the HTTP+SSE transport of revision 2024-11-05 keeps a
// session as well, and is asked in the same way: one that answers keeps its
// session, one that stops answering is connected again.
func TestMCPAdapter_SSESessionIsAskedWhetherItAnswers(t *testing.T) {
	for _, tc := range []struct {
		name string
		deaf bool
	}{
		{"answers", false},
		{"stops answering", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := rfServer(nil, rfFirst)
			deafener := newSCDeafener(server)
			var lists atomic.Int64
			server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method == testMethodToolsList {
						lists.Add(1)
					}
					return next(ctx, method, req)
				}
			})
			var pings atomic.Int64
			sse := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return server }, nil)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.Body != nil {
					body, _ := io.ReadAll(r.Body)
					if bytes.Contains(body, []byte(scPingBody)) {
						pings.Add(1)
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				sse.ServeHTTP(w, r)
			}))
			t.Cleanup(ts.Close)
			t.Cleanup(deafener.release)

			tr := rfConnected(t, scPace(), BackendEntry{Name: rfLive, Transport: transportTypeHTTP, URL: ts.URL + "/sse"})
			conn := tr.backends[rfLive]
			session := tr.currentSession(conn)
			if got := sessionRevision(session); got != mcpRevisionHandshake {
				t.Fatalf("revision = %q, want %q", got, mcpRevisionHandshake)
			}

			if tc.deaf {
				deafener.deaf.Store(true)
				rfEventually(t, "the session that stopped answering is replaced", func() bool {
					s := tr.currentSession(conn)
					return s != nil && s != session
				})
				scCall(t, tr)
				return
			}
			listed := lists.Load()
			rfEventually(t, "the watcher has run several rounds", func() bool { return lists.Load() >= listed+5 })
			if pings.Load() == 0 {
				t.Error("the session was not asked whether it answers")
			}
			if tr.currentSession(conn) != session || strings.Contains(tr.logs.String(), scReplacedLine) {
				t.Errorf("an answering session was replaced:\n%s", tr.logs.String())
			}
			scCall(t, tr)
		})
	}
}

// scRunning is a call that runs on a session, for TestSilentForGood: how
// long ago it began, and how long from now its deadline is, 0 for a call
// without one and less than 0 for one past its deadline.
type scRunning struct {
	ago, deadline time.Duration
}

// The verdict about a session that answered neither a ping nor the reading
// of its tool list: replaced at once when no call holds it; held by the
// calls that ran on it when it fell quiet, each until its deadline, or
// pace.callWait after it began for a call without one; not held by calls
// that began later; kept when a call got an answer since it fell quiet; and
// left alone once it is no longer the backend's session.
func TestSilentForGood(t *testing.T) {
	const callWait = time.Minute
	now := time.Now()
	for _, tc := range []struct {
		name string
		// quiet is how long ago the session fell quiet, 0 for this round.
		quiet    time.Duration
		running  []scRunning
		answered time.Duration // how long ago a call got an answer; 0 for none
		replaced bool
		want     bool
		// held is how many calls hold the session, and due how long from
		// now the last of them is due.
		held int
		due  time.Duration
		// keepQuiet says that the time the session fell quiet is kept.
		keepQuiet bool
	}{
		{name: "no call runs", want: true, keepQuiet: true},
		{
			name:    "a call that ran when it fell quiet, before its deadline",
			running: []scRunning{{ago: time.Second, deadline: callWait / 2}},
			held:    1, due: callWait / 2, keepQuiet: true,
		},
		{
			name:    "a call that ran when it fell quiet, past its deadline",
			running: []scRunning{{ago: time.Second, deadline: -time.Second}},
			want:    true, keepQuiet: true,
		},
		{
			name:    "a call with a deadline longer than a request may take",
			quiet:   2 * callWait,
			running: []scRunning{{ago: 3 * callWait, deadline: callWait}},
			held:    1, due: callWait, keepQuiet: true,
		},
		{
			name:    "a call without a deadline, quiet for less than a request may take",
			quiet:   callWait / 2,
			running: []scRunning{{ago: callWait/2 + time.Second}},
			held:    1, due: callWait/2 - time.Second, keepQuiet: true,
		},
		{
			name:    "a call without a deadline, quiet for longer than a request may take",
			quiet:   2 * callWait,
			running: []scRunning{{ago: 2*callWait + time.Second}},
			want:    true, keepQuiet: true,
		},
		{
			name:    "calls that began after it fell quiet",
			quiet:   callWait / 2,
			running: []scRunning{{ago: callWait / 4, deadline: callWait}, {ago: time.Second}},
			want:    true, keepQuiet: true,
		},
		{
			name:  "the last of several calls is due",
			quiet: time.Second,
			running: []scRunning{
				{ago: 2 * time.Second, deadline: callWait},
				{ago: 3 * time.Second, deadline: 2 * callWait},
				{ago: 4 * time.Second, deadline: -time.Second},
				{ago: 0, deadline: 3 * callWait},
			},
			held: 2, due: 2 * callWait, keepQuiet: true,
		},
		{
			name:     "a call got an answer since",
			quiet:    2 * callWait,
			running:  []scRunning{{ago: 3 * callWait, deadline: callWait}},
			answered: callWait,
		},
		{name: "a call got an answer before", quiet: callWait / 2, answered: callWait, want: true, keepQuiet: true},
		{name: "the session was replaced", replaced: true, keepQuiet: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := rfAdapter(t, scPace())
			session := &mcp.ClientSession{}
			calls := &sessionCalls{running: map[*runningCall]struct{}{}}
			for _, r := range tc.running {
				call := &runningCall{began: now.Add(-r.ago), done: make(chan struct{})}
				if r.deadline != 0 {
					call.deadline = now.Add(r.deadline)
				}
				calls.running[call] = struct{}{}
			}
			if tc.answered > 0 {
				calls.answered.Store(now.Add(-tc.answered).UnixNano())
			}
			conn := &backendConn{session: session, calls: calls}
			if tc.replaced {
				conn.session = &mcp.ClientSession{}
			}
			pace := scPace()
			pace.callWait = callWait
			probe := sessionProbe{session: session, since: now, silent: true}
			var quiet time.Time
			if tc.quiet > 0 {
				quiet = now.Add(-tc.quiet)
			}
			before := quiet
			if before.IsZero() {
				before = probe.since
			}

			got, hold := tr.silentForGood(rfLive, conn, probe, pace, &quiet)
			if got != tc.want {
				t.Errorf("silentForGood = %v, want %v", got, tc.want)
			}
			switch {
			case tc.held == 0 && hold != nil:
				t.Errorf("held by %d calls, want by none", len(hold.done))
			case tc.held > 0 && hold == nil:
				t.Errorf("held by no call, want by %d", tc.held)
			case tc.held > 0:
				if len(hold.done) != tc.held {
					t.Errorf("held by %d calls, want by %d", len(hold.done), tc.held)
				}
				if want := now.Add(tc.due); !hold.due.Equal(want) {
					t.Errorf("due in %v, want in %v", hold.due.Sub(now), tc.due)
				}
				if !hold.since.Equal(before) {
					t.Errorf("held since %v, want %v", hold.since, before)
				}
			}
			if tc.keepQuiet && !quiet.Equal(before) {
				t.Errorf("quiet = %v, want %v", quiet, before)
			}
			if !tc.keepQuiet && !quiet.IsZero() {
				t.Errorf("quiet = %v, want it cleared", quiet)
			}
		})
	}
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
