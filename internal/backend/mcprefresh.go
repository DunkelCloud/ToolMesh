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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The tools of an MCP server are not fixed for the life of a connection: a
// server adds and removes tools while it runs, and it comes back from a
// restart with another list. The adapter therefore keeps one goroutine per
// backend, its watcher, that
//
//   - connects a backend that is not connected, at growing intervals, so a
//     backend that was down when ToolMesh started is there once it is up;
//   - connects a backend again whose session has ended on its own;
//   - reads the tool list again when the backend says it has changed
//     (notifications/tools/list_changed);
//   - reads it again at an interval all the same, because not every change
//     is announced: a server may not send the notification at all, the
//     stream it would arrive on may be down, and a server of the stateless
//     revision that restarts looks, call by call, like the one before;
//   - asks the session of an HTTP backend of the older revision, before each
//     reading, whether it still answers (ping), and connects the backend
//     again when it answers neither the ping nor the reading that follows,
//     nor any call that ran on it then. A session can stop answering without
//     ending: a server that serves all of its sessions over one connection
//     sends every answer to the session opened last, and none at all once
//     any one of them has ended. A reload of backends.yaml, which opens a
//     session before it closes the one it replaces, leaves such a server
//     answering no one.
//
// Every reading goes through the checks of the first (include_tools,
// shadowed names) and is reported by name when it changed something.

const (
	// mcpRefreshEnv sets the interval of the periodic reading in seconds;
	// 0 turns it off.
	mcpRefreshEnv = "TOOLMESH_MCP_REFRESH_INTERVAL"
	// mcpRefreshInterval is the interval when mcpRefreshEnv does not say,
	// and mcpRefreshMax the longest one it can set.
	mcpRefreshInterval = 60 * time.Second
	mcpRefreshMax      = 24 * time.Hour
	// mcpRefreshMinGap is the least time between two readings that a
	// backend asks for. The backend decides how often it says its list has
	// changed; this keeps what follows on each notice, a listing of every
	// page and whatever is rebuilt from a changed list, to a rate ToolMesh
	// chooses.
	mcpRefreshMinGap = 5 * time.Second
	// mcpListTimeout bounds one reading of a tool list, all pages of it.
	mcpListTimeout = 60 * time.Second
	// mcpPingTimeout is how long a session has to answer a ping, and, when it
	// did not, the reading of its tool list that follows, before it is taken
	// for one that no longer answers. A server answers both at once; this
	// leaves room for a slow link. A backend that may leave pings unanswered
	// gets the full mcpListTimeout for the reading (see watchBackend).
	mcpPingTimeout = 10 * time.Second
	// mcpFlagPingUnanswered names, for flagOnce, a backend that left a ping
	// unanswered and answered the reading of its tool list.
	mcpFlagPingUnanswered = "ping unanswered"
	// mcpRetryMin and mcpRetryMax bound the wait before the next attempt to
	// connect a backend that is not connected. It starts at the lower value
	// and doubles with every attempt, and with every session that did not
	// last. A call that needs the backend has it tried after the lower
	// value.
	mcpRetryMin = 5 * time.Second
	mcpRetryMax = 5 * time.Minute
	// mcpStableSession is how long a session has to last to count as one
	// that worked. A backend whose session ends after that is connected
	// again at once; one whose sessions end sooner is connected at the
	// growing intervals of a backend that cannot be connected at all.
	mcpStableSession = time.Minute
	// mcpCloseGrace is how long Close waits for running calls to return and
	// for the children of stdio backends to end before it cuts them off.
	mcpCloseGrace = 5 * time.Second
	// mcpMaxCursorPages is how many pages asked for with a cursor a session
	// of the stateless revision serves before it is replaced, and
	// mcpMaxCursorBytes and mcpMaxCursorValues how large they may be
	// together, and how many JSON values they may have; see renewSession.
	mcpMaxCursorPages  = 1000
	mcpMaxCursorBytes  = 64 << 20
	mcpMaxCursorValues = 4 << 20

	// maxLoggedToolNames bounds how many names one log line about a changed
	// tool list carries per kind of change, and maxLoggedToolNameLen how
	// much of a name: 128 bytes is as long as MCP lets a tool name be.
	maxLoggedToolNames   = 20
	maxLoggedToolNameLen = 128
)

var (
	// errNotConnected is the answer to a reading of the tool list of a
	// backend that has no session.
	errNotConnected = errors.New("not connected")
	// errAdapterClosed is the answer to a connect after Close.
	errAdapterClosed = errors.New("MCP adapter is closed")
	// errSessionReplaced ends a reading of a tool list whose session was
	// replaced or closed while the backend answered.
	errSessionReplaced = errors.New("the session was replaced while the tool list was read")
)

// mcpPace is the timing of the background work for the backends.
type mcpPace struct {
	refresh    time.Duration // interval of the periodic reading; 0 turns it off
	minGap     time.Duration
	list       time.Duration
	ping       time.Duration // how long a session has to answer a ping; 0 sends none
	callWait   time.Duration // how long a call without a deadline holds a session that says nothing
	drain      time.Duration // bound of the wait for a silent session to be closed
	handshake  time.Duration // bound of one attempt to connect
	retryMin   time.Duration
	retryMax   time.Duration
	stable     time.Duration
	closeGrace time.Duration
	maxCursor  cursorLoad // what a session may read before it is replaced
}

// cursorLoad is what a session has read of tool lists with a cursor: how
// many pages, and how large they were (see renewSession).
type cursorLoad struct {
	pages, bytes, values int
}

// exceeds reports whether c is more than limit in one respect.
func (c cursorLoad) exceeds(limit cursorLoad) bool {
	return c.pages > limit.pages || c.bytes > limit.bytes || c.values > limit.values
}

// add returns the sum of both.
func (c cursorLoad) add(more cursorLoad) cursorLoad {
	return cursorLoad{pages: c.pages + more.pages, bytes: c.bytes + more.bytes, values: c.values + more.values}
}

// currentPace returns the timing in force: the defaults, with the interval
// of the periodic reading from the environment, unless a test set its own.
func (a *MCPAdapter) currentPace() mcpPace {
	if a.pace != nil {
		return *a.pace
	}
	return mcpPace{
		refresh:    refreshIntervalFromEnv(),
		minGap:     mcpRefreshMinGap,
		list:       mcpListTimeout,
		ping:       mcpPingTimeout,
		callWait:   mcpRequestTimeout(),
		drain:      mcpRequestTimeout() + mcpCloseGrace,
		handshake:  mcpHandshakeTimeout,
		retryMin:   mcpRetryMin,
		retryMax:   mcpRetryMax,
		stable:     mcpStableSession,
		closeGrace: mcpCloseGrace,
		maxCursor:  cursorLoad{pages: mcpMaxCursorPages, bytes: mcpMaxCursorBytes, values: mcpMaxCursorValues},
	}
}

// refreshIntervalFromEnv reads mcpRefreshEnv: a number of seconds, 0 for no
// periodic reading, and no more than a day. Anything that is no number, and
// a negative one, leaves the default in place.
func refreshIntervalFromEnv() time.Duration {
	v := os.Getenv(mcpRefreshEnv)
	if v == "" {
		return mcpRefreshInterval
	}
	secs, err := strconv.Atoi(v)
	if err != nil || secs < 0 {
		return mcpRefreshInterval
	}
	if secs > int(mcpRefreshMax/time.Second) {
		return mcpRefreshMax
	}
	return time.Duration(secs) * time.Second
}

// lifetime returns the context that ends when Close begins.
func (a *MCPAdapter) lifetime() context.Context {
	a.lifeOnce.Do(func() {
		a.life, a.lifeCancel = context.WithCancel(context.Background())
		a.hard, a.hardCancel = context.WithCancel(context.Background())
	})
	return a.life
}

// untilStopped returns the context that ends when Close stops waiting: the
// context of the child processes of stdio backends and of the connections
// to the others.
func (a *MCPAdapter) untilStopped() context.Context {
	a.lifetime()
	return a.hard
}

// isClosed reports whether Close has run.
func (a *MCPAdapter) isClosed() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.closed
}

// currentSession returns the session of a backend, nil while it has none.
func (a *MCPAdapter) currentSession(conn *backendConn) *mcp.ClientSession {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return conn.session
}

// sessionState returns the session of a backend and whether that session
// has ended on its own.
func (a *MCPAdapter) sessionState(conn *backendConn) (session *mcp.ClientSession, ended bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return conn.session, conn.ended
}

// sessionEnded records that a session is over and has the watcher look at
// the backend. It is called for every session, also for one that was closed
// here and is no longer the session of its backend; only the session in
// place is marked.
func (a *MCPAdapter) sessionEnded(conn *backendConn, session *mcp.ClientSession) {
	a.mu.Lock()
	if conn.session == session {
		conn.ended = true
	}
	a.mu.Unlock()
	a.wakeWatcher(conn)
}

// dropSession takes an ended session away from its backend, which is then
// without one: a call fails at once instead of running into the dead
// connection, and the watcher connects the backend again.
func (a *MCPAdapter) dropSession(conn *backendConn, session *mcp.ClientSession) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || session == nil || conn.session != session {
		return
	}
	conn.session, conn.ended = nil, false
	a.retireLocked(session)
}

// OnToolSetChange implements [ToolSetChangeNotifier]: fn is called after the
// tool list of one of the backends has changed, be it because the backend
// said so, because it was connected again or because the periodic reading
// found another list. A reading that finds the list as it was does not call
// it.
//
// fn runs while the connection of that backend is held. It may list the
// tools; it must not call a tool, and it should return at once.
func (a *MCPAdapter) OnToolSetChange(fn func()) {
	if fn == nil {
		a.onChange.Store(nil)
		return
	}
	a.onChange.Store(&fn)
}

// toolSetChanged tells whoever follows the tool set that it has changed. The
// new list is in place by then.
func (a *MCPAdapter) toolSetChanged() {
	if fn := a.onChange.Load(); fn != nil {
		(*fn)()
	}
}

// toolListChanged handles notifications/tools/list_changed of a backend: the
// watcher of the backend reads the list again. Nothing is read here, on the
// goroutine that delivers the messages of the connection, and however many
// notices arrive before the watcher gets to it, it reads once.
func (a *MCPAdapter) toolListChanged(name string) {
	conn, ok := a.backends[name]
	if !ok {
		return
	}
	a.logger.Debug("backend says its tool list has changed", "backend", name)
	a.wakeWatcher(conn)
}

// wakeWatcher tells the watcher of a backend to look at it now.
func (a *MCPAdapter) wakeWatcher(conn *backendConn) {
	signal(conn.wake)
}

// CheckSessions has the watcher of every backend ask its session now
// whether it still answers, and read the tool list, instead of at the next
// interval (see pingSession). A reload of backends.yaml calls it once it has
// closed sessions to the backends: the sessions it replaced, or those it
// opened itself and did not put in place. Closing them can leave a server
// that serves all of its sessions over one connection answering none of
// them.
func (a *MCPAdapter) CheckSessions() {
	for _, conn := range a.backends {
		a.wakeWatcher(conn)
	}
}

// signal leaves a note in a channel that holds one. It never blocks: a note
// that is already there covers this one.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// startWatchers starts the watcher of every backend, once. The adapter lock
// is held meanwhile, so that Close either finds every watcher started or
// keeps all of them from starting.
func (a *MCPAdapter) startWatchers() {
	a.watchOnce.Do(func() {
		a.mu.RLock()
		defer a.mu.RUnlock()
		if a.closed {
			return
		}
		ctx := a.lifetime()
		for name, conn := range a.backends {
			a.watchers.Go(func() { a.watchBackend(ctx, name, conn) })
		}
	})
}

// usesListCache reports whether the SDK keeps the tool lists it reads over a
// session, which it does in the stateless revision.
func usesListCache(session *mcp.ClientSession) bool {
	return sessionRevision(session) >= mcpRevisionStateless
}

// renewSession replaces the session of a backend with a new one once the
// session has served more pages of tool lists, or larger ones, than the pace
// allows.
//
// In the stateless revision the SDK keeps every page of a tool list it has
// read, under the cursor the page was asked for with, and lets go of a page
// only when the same cursor is asked again. A server whose cursors are new
// with every listing therefore makes a session grow with each reading, and
// the SDK looks through all of it on every call. A session is read for as
// long as it lives, so it is replaced before that adds up: the new session
// starts empty, and the old one ends when the calls running on it have
// returned.
func (a *MCPAdapter) renewSession(ctx context.Context, name string, conn *backendConn) {
	if conn.op.lock(ctx) != nil {
		return
	}
	defer conn.op.unlock()
	if !conn.cursor.exceeds(a.currentPace().maxCursor) {
		return
	}
	a.logger.Info("replacing the session of backend: it has read many pages of tool lists",
		"name", name, "pages", conn.cursor.pages, "bytes", conn.cursor.bytes)
	if err := a.connectLocked(ctx, name, conn); err != nil && ctx.Err() == nil {
		a.logger.Warn("replacing the session of backend failed, keeping the one it has",
			"name", name, "error", a.loggable(err))
	}
}

// watchBackend is the background work for one backend, until ctx ends. See
// the comment at the top of this file for what it does and why.
//
// It is the only place that reads a tool list unasked, and it reads for one
// backend at a time, so what a backend can make ToolMesh do by announcing
// changes is one listing per mcpRefreshMinGap, on top of the periodic one.
// A session is taken for lost only when it has ended, when the server refuses
// every request on it with an HTTP status (see refusesSession) or when it
// says nothing at all (see silentForGood), never for what an error says: a
// backend chooses the text of its errors.
func (a *MCPAdapter) watchBackend(ctx context.Context, name string, conn *backendConn) {
	pace := a.currentPace()
	var (
		// retry is the wait before the next attempt to connect.
		retry = pace.retryMin
		// lastAttempt is when the watcher last tried to connect.
		lastAttempt time.Time
		// seen is the session the watcher last found in place, since when.
		seen      *mcp.ClientSession
		seenSince time.Time
		// lastAsked is when the list was last read because the backend
		// asked.
		lastAsked time.Time
		// failing remembers that the latest reading failed, so that a
		// failure is logged when it starts and when it ends, not at every
		// interval.
		failing bool
		// quiet is when the session in place was first asked without an
		// answer, in a row of rounds it answered nothing in; zero while it
		// answers.
		quiet time.Time
		// held, when not nil, holds the next round back until the calls
		// that ran on the quiet session when it fell quiet have returned
		// (see silentForGood). That round comes then, whatever the interval
		// of the periodic reading.
		held *callHold
		// pingAnswered says that the session in place has answered a ping.
		// pingsDoubted says that a session of the backend that had answered
		// no ping was replaced as silent: the backend may leave pings
		// unanswered, and a reading after a ping without an answer gets the
		// full time of a reading until one of its sessions answers a ping.
		pingAnswered, pingsDoubted bool
	)
	// notice takes up the session in place: what the watcher knows of a
	// session starts anew with the next one.
	notice := func(session *mcp.ClientSession) {
		if session != nil && session != seen {
			seen, seenSince, failing = session, time.Now(), false
			quiet, held, pingAnswered = time.Time{}, nil, false
		}
	}
	// pinged takes up what a ping found out. The session it asked may have
	// come in since the watcher last looked, from a call that found the one
	// before closed.
	pinged := func(probe sessionProbe) {
		notice(probe.session)
		if probe.answered {
			pingAnswered, pingsDoubted = true, false
		}
	}

	for ctx.Err() == nil {
		session, ended := a.sessionState(conn)
		notice(session)
		if session != nil && ended {
			a.logger.Warn("backend connection lost", "name", name)
			a.dropSession(conn, session)
			session = nil
		}

		if session == nil {
			lasted := seen != nil && time.Since(seenSince) >= pace.stable
			seen = nil
			if lasted {
				// A connection that had worked is made again at once.
				retry = pace.retryMin
			} else {
				if !awaitRetry(ctx, conn.want, retry, pace.retryMin, lastAttempt) {
					return
				}
				retry = min(retry*2, pace.retryMax)
			}
			lastAttempt = time.Now()
			if err := a.connectBackend(ctx, name, conn); err != nil {
				if ctx.Err() != nil {
					return
				}
				a.logger.Warn("backend is not connected, trying again later",
					"name", name, "error", a.loggable(err), "retry_in", retry.String())
			}
			continue
		}

		var asked, ok bool
		if held != nil {
			asked, ok = held.await(ctx, conn.wake)
			held = nil
		} else {
			asked, ok = awaitWake(ctx, conn.wake, pace.refresh)
		}
		if !ok {
			return
		}
		if _, ended := a.sessionState(conn); ended {
			continue
		}
		if asked {
			// The first notice is acted on at once, the next ones no
			// sooner than the gap after it.
			if gap := pace.minGap - time.Since(lastAsked); gap > 0 && !sleepCtx(ctx, gap) {
				return
			}
			// One reading answers every notice that came in before it.
			select {
			case <-conn.wake:
			default:
			}
			lastAsked = time.Now()
		}

		probe := a.pingSession(ctx, conn, pace)
		pinged(probe)
		readFrom := time.Now()
		readFor := pace.ping
		if pingsDoubted && !pingAnswered {
			readFor = pace.list
		}
		var refused atomic.Int32
		err := a.readAfterPing(noteRefusal(ctx, &refused), name, conn, probe, readFor)
		if ctx.Err() != nil {
			return
		}
		if err != nil && refusesSession(probe.refused, int(refused.Load())) {
			// The SDK ends a session over some refusals and keeps it over
			// others, such as a 500 or one with a JSON-RPC error. A server
			// that was restarted says in any of these ways that it does not
			// know the session.
			a.logger.Warn("backend refuses every request on its session, connecting it again",
				"name", name, "status", refused.Load())
			a.dropSession(conn, probe.session)
			continue
		}
		if probe.session != nil {
			if !probe.silent && unanswered(err) {
				// The session may have stopped answering since the ping;
				// it is asked again now rather than at the next round.
				probe = a.pingSession(ctx, conn, pace)
				pinged(probe)
				probe.since = readFrom
			}
			switch {
			case probe.silent && unanswered(err):
				replace, hold := a.silentForGood(name, conn, probe, pace, &quiet)
				if replace {
					if !pingAnswered {
						pingsDoubted = true
					}
					a.dropSilentSession(ctx, name, conn, probe.session, time.Since(quiet), pace)
					continue
				}
				held = hold
			case probe.silent && err == nil:
				quiet = time.Time{}
				if !pingAnswered {
					// Its silence to a ping tells nothing from now on:
					// the reading is the witness, and gets its full time.
					pingsDoubted = true
				}
				if a.flagOnce(name, mcpFlagPingUnanswered) {
					a.logger.Info("backend did not answer a ping but answered the reading of its tool list, keeping its session",
						"name", name, "waited", pace.ping.String())
				}
			default:
				quiet = time.Time{}
			}
		}

		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			if failing {
				a.logger.Info("tool list of backend can be read again", "name", name)
			}
			failing = false
			a.renewSession(ctx, name, conn)
		case errors.Is(err, errNotConnected), errors.Is(err, errSessionReplaced):
			// A call found the connection lost and has connected the
			// backend again, which read the list, or has left it without a
			// session, which the next round takes up.
		default:
			// The backend keeps the list it had. If the session is gone,
			// it ends, and the next round finds it so.
			if !failing {
				a.logger.Warn("reading the tool list of backend failed, keeping the list it had",
					"name", name, "error", a.loggable(err))
			}
			failing = true
			// The pages read before the error are kept as well.
			a.renewSession(ctx, name, conn)
		}
	}
}

// awaitRetry waits before the next attempt to connect a backend: for wait,
// or until a call wants the backend, but then no sooner than floor after
// the last attempt. It reports false when ctx ended first.
func awaitRetry(ctx context.Context, want <-chan struct{}, wait, floor time.Duration, last time.Time) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	case <-want:
		if rest := floor - time.Since(last); rest > 0 {
			return sleepCtx(ctx, rest)
		}
		return true
	}
}

// awaitWake waits for a wake, for the interval to pass or for ctx to end. It
// reports whether a wake ended the wait, and ok false when ctx did. An
// interval of zero waits for a wake only.
func awaitWake(ctx context.Context, wake <-chan struct{}, interval time.Duration) (woken, ok bool) {
	var tick <-chan time.Time
	if interval > 0 {
		timer := time.NewTimer(interval)
		defer timer.Stop()
		tick = timer.C
	}
	select {
	case <-ctx.Done():
		return false, false
	case <-wake:
		return true, true
	case <-tick:
		return false, true
	}
}

// sleepCtx waits for d and reports false when ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// sessionProbe is what a ping found out about the session of a backend.
type sessionProbe struct {
	// session is the session that was asked, nil when none was.
	session *mcp.ClientSession
	// since is when the first request went out that the session left
	// unanswered: the ping, or the reading before it.
	since time.Time
	// silent says that the ping got no answer in the time the pace gives it,
	// nor in the time of a request (TOOLMESH_MCP_TIMEOUT) when that is
	// shorter.
	silent bool
	// answered says that the backend answered the ping: with a result, or
	// with an error it sent (see answeredByBackend).
	answered bool
	// refused is the HTTP status the ping was refused with, 0 when it was
	// not.
	refused int
}

// refusesSession reports whether a server that refused both a ping and the
// reading of its tool list, with these HTTP statuses, takes no request over
// the session. One that has too many requests to answer says nothing about
// the session.
func refusesSession(ping, reading int) bool {
	return ping != 0 && reading != 0 && ping != http.StatusTooManyRequests && reading != http.StatusTooManyRequests
}

// pingsSession reports whether the watcher asks a session of a backend
// whether it still answers. Only the sessions of HTTP backends of the older
// revision are asked. The stateless revision has no ping, and its server
// keeps no session that could stop answering. A stdio backend is a process
// of its own for every session, so no other session can take its answers.
func pingsSession(conn *backendConn, session *mcp.ClientSession) bool {
	return conn.entry.Transport == transportTypeHTTP && sessionRevision(session) < mcpRevisionStateless
}

// pingSession asks the session of a backend whether it still answers, with
// a ping (see pingsSession for which sessions are asked). Any answer counts,
// an error included, and so does a ping that fails before its time is up
// for another reason than a timeout, such as a refused connection: only
// silence makes the probe silent. The timeout of the request in the
// transport (TOOLMESH_MCP_TIMEOUT) is silence as well, when it is the
// shorter one.
func (a *MCPAdapter) pingSession(ctx context.Context, conn *backendConn, pace mcpPace) sessionProbe {
	session, ended := a.sessionState(conn)
	if pace.ping <= 0 || session == nil || ended || !pingsSession(conn, session) {
		return sessionProbe{}
	}
	probe := sessionProbe{session: session, since: time.Now()}
	pingCtx, cancel := context.WithTimeout(ctx, pace.ping)
	defer cancel()
	var refused atomic.Int32
	err := session.Ping(noteRefusal(pingCtx, &refused), nil)
	if ctx.Err() != nil {
		return probe
	}
	probe.refused = int(refused.Load())
	probe.silent = err != nil && (pingCtx.Err() != nil || unanswered(err))
	probe.answered = answeredByBackend(err)
	return probe
}

// readAfterPing reads the tool list of a backend. After a ping that got no
// answer the reading is the second witness: a server may leave a ping
// unanswered and still answer everything else, and is then kept. It is given
// the time within, which the watcher keeps as short as the ping's, so that a
// session that answers nothing is found soon, unless the backend may leave
// pings unanswered.
func (a *MCPAdapter) readAfterPing(ctx context.Context, name string, conn *backendConn, probe sessionProbe, within time.Duration) error {
	if !probe.silent {
		return a.discoverTools(ctx, name, conn)
	}
	readCtx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	return a.discoverTools(readCtx, name, conn)
}

// unanswered reports whether a request failed because no answer came in its
// time, its own or that of the request in the transport. The caller has
// checked that its own context is alive. A backend cannot make an error look
// so: it chooses the text of its errors, not their kind.
func unanswered(err error) bool {
	return errors.Is(err, context.DeadlineExceeded)
}

// The codes of the errors the SDK raises on this side of a connection: a
// request the transport did not deliver or got no answer to (a refused or
// reset connection, the timeout of the request), and a connection that is
// closing. The SDK gives them the type of an error a backend sends,
// jsonrpc.Error.
const (
	sdkCodeClientClosing = -32003
	sdkCodeServerClosing = -32004
	sdkCodeRejected      = -32005
)

// answeredByBackend reports whether a request got an answer from the
// backend: a result, or an error the backend sent. An error that arose on
// this side is no answer, however it is wrapped: a request that ran out of
// time, its own or that of the transport (TOOLMESH_MCP_TIMEOUT), one the
// transport could not deliver, and one on a connection that is closing. A
// backend that sends an error under one of the codes of the SDK is taken at
// its word, which can cost only its own session.
func answeredByBackend(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var transport *url.Error
	if errors.As(err, &transport) {
		return false
	}
	var sent *jsonrpc.Error
	if !errors.As(err, &sent) {
		return false
	}
	switch sent.Code {
	case sdkCodeClientClosing, sdkCodeServerClosing, sdkCodeRejected:
		return false
	}
	return true
}

// silentForGood decides about a session that answered neither a ping nor
// the reading of its tool list: whether it is to be replaced, and when it
// is not, the calls that hold it, if any. quiet is when the session was
// first asked without an answer in the rounds it answered nothing in; it is
// set here and cleared when the session turns out to answer after all.
//
// A call on the session that got an answer since then keeps it. A server
// that handles one request at a time says nothing to the watcher while it
// works on a long call, so a call that ran on the session when it fell
// quiet holds it until the call has returned, at the latest until its
// deadline (for a call without one, until pace.callWait after it began);
// the watcher asks the session again then (see callHold). Calls that began
// later do not hold it: a caller cannot keep a session that says nothing in
// place by calling it. A session that no call holds is replaced at once.
func (a *MCPAdapter) silentForGood(name string, conn *backendConn, probe sessionProbe, pace mcpPace, quiet *time.Time) (bool, *callHold) {
	if quiet.IsZero() {
		*quiet = probe.since
	}
	calls := a.callsOn(conn, probe.session)
	if calls == nil {
		// The session is no longer the backend's.
		return false, nil
	}
	if calls.answeredSince(*quiet) {
		*quiet = time.Time{}
		return false, nil
	}
	hold := calls.holdSince(*quiet, pace.callWait)
	if hold == nil {
		return true, nil
	}
	a.logger.Debug("backend gave no answer while calls run on its session, asking it again once they have returned",
		"name", name, "calls", len(hold.done), "quiet", time.Since(*quiet).Round(time.Millisecond).String(),
		"until", time.Until(hold.due).Round(time.Millisecond).String())
	return false, hold
}

// sessionCalls keeps track of the tool calls on one session of a backend:
// those that run, and when one of them last got an answer. The watcher
// reads it to tell a session that says nothing apart from one whose server
// works on a call (see silentForGood).
type sessionCalls struct {
	mu      sync.Mutex
	running map[*runningCall]struct{}
	// answered is when a call last got an answer from the backend, in Unix
	// nanoseconds; 0 while none has.
	answered atomic.Int64
}

// runningCall is a call that runs on a session.
type runningCall struct {
	began time.Time
	// deadline is the deadline of the call, zero when it has none.
	deadline time.Time
	// done is closed when the call has returned.
	done chan struct{}
}

// call sends a tool call over session and keeps track of it. A nil c sends
// it untracked.
func (c *sessionCalls) call(ctx context.Context, session *mcp.ClientSession, params *mcp.CallToolParams) (*mcp.CallToolResult, error) {
	if c == nil {
		return session.CallTool(ctx, params)
	}
	running := c.begin(ctx)
	defer c.end(running)
	result, err := session.CallTool(ctx, params)
	if trace := traceOf(ctx); answeredByBackend(err) || trace != nil && trace.badAnswer() {
		c.answered.Store(time.Now().UnixNano())
	}
	return result, err
}

// begin records a call that starts now under ctx.
func (c *sessionCalls) begin(ctx context.Context) *runningCall {
	running := &runningCall{began: time.Now(), done: make(chan struct{})}
	running.deadline, _ = ctx.Deadline()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running == nil {
		c.running = make(map[*runningCall]struct{})
	}
	c.running[running] = struct{}{}
	return running
}

// end records that a call has returned.
func (c *sessionCalls) end(running *runningCall) {
	c.mu.Lock()
	delete(c.running, running)
	c.mu.Unlock()
	close(running.done)
}

// answeredSince reports whether a call got an answer after t.
func (c *sessionCalls) answeredSince(t time.Time) bool {
	return c.answered.Load() > t.UnixNano()
}

// holdSince returns the calls that hold a session that fell quiet at t (see
// silentForGood): those that began no later than t and are not yet due.
// A call is due at its deadline, and one without a deadline wait after it
// began. It returns nil when no call holds the session.
func (c *sessionCalls) holdSince(t time.Time, wait time.Duration) *callHold {
	now := time.Now()
	hold := &callHold{calls: c, since: t}
	c.mu.Lock()
	defer c.mu.Unlock()
	for running := range c.running {
		if running.began.After(t) {
			continue
		}
		due := running.deadline
		if due.IsZero() {
			due = running.began.Add(wait)
		}
		if !due.After(now) {
			continue
		}
		hold.done = append(hold.done, running.done)
		if due.After(hold.due) {
			hold.due = due
		}
	}
	if len(hold.done) == 0 {
		return nil
	}
	return hold
}

// callHold is what holds back the replacement of a session that says
// nothing: the calls that ran on it when it fell quiet (see silentForGood).
type callHold struct {
	calls *sessionCalls
	// since is when the session fell quiet.
	since time.Time
	// done are closed as the calls return, and due is when the last of them
	// is due.
	done []<-chan struct{}
	due  time.Time
}

// await waits until the calls of the hold have returned, one of them got an
// answer or the last of them is due. A wake ends the wait as well, reported
// as woken, and so does ctx, reported as not ok.
func (h *callHold) await(ctx context.Context, wake <-chan struct{}) (woken, ok bool) {
	timer := time.NewTimer(time.Until(h.due))
	defer timer.Stop()
	for _, done := range h.done {
		select {
		case <-ctx.Done():
			return false, false
		case <-wake:
			return true, true
		case <-timer.C:
			return false, true
		case <-done:
			if h.calls.answeredSince(h.since) {
				return false, true
			}
		}
	}
	return false, true
}

// callsOn returns the record of the calls on session, nil when session is
// no longer the session of the backend.
func (a *MCPAdapter) callsOn(conn *backendConn, session *mcp.ClientSession) *sessionCalls {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if session == nil || conn.session != session {
		return nil
	}
	return conn.calls
}

// closingSession reports whether a session of the backend that said nothing
// is being closed: no session is opened to the backend until it is (see
// dropSilentSession).
func (a *MCPAdapter) closingSession(conn *backendConn) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return conn.closing
}

// dropSilentSession takes a session that said nothing (see silentForGood)
// away from its backend and closes it; the watcher then connects the backend
// again. A session that is no longer the backend's is left alone. quiet is
// how long the session has said nothing, for the log.
//
// New calls no longer reach the session, and those that run on it are left
// to finish. Closing the session waits for them, and the watcher waits for
// the close, bounded by how long a request may take plus the grace period,
// before it connects the backend again. Until then a call finds the backend
// not connected, and a call that finds its session closing does not connect
// it either (see connectLocked). The order matters for a server that serves
// all of its sessions over one connection and lets go of it when any one
// session ends: it answers the new session only if the old one has ended
// first.
//
// conn.op is held for taking the session away only, so that a connect or a
// reading in progress finishes first. It is not held while the session
// closes, which lasts as long as the slowest call on it: a call that waits
// for the lock to connect the backend again would wait that long, whatever
// its deadline.
func (a *MCPAdapter) dropSilentSession(ctx context.Context, name string, conn *backendConn, session *mcp.ClientSession, quiet time.Duration, pace mcpPace) {
	if conn.op.lock(ctx) != nil {
		return
	}
	a.mu.Lock()
	if a.closed || conn.session != session {
		a.mu.Unlock()
		conn.op.unlock()
		return
	}
	conn.session, conn.ended, conn.closing = nil, false, true
	done := make(chan struct{})
	a.watchers.Go(func() {
		defer close(done)
		_ = session.Close()
	})
	a.mu.Unlock()
	conn.op.unlock()

	a.logger.Warn("backend did not answer on its session, connecting it again once that session is closed",
		"name", name, "quiet", quiet.Round(time.Millisecond).String())
	timer := time.NewTimer(pace.drain)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		a.logger.Warn("the session of backend that did not answer is not closed yet, connecting it again all the same",
			"name", name, "waited", pace.drain.String())
	case <-ctx.Done():
	}

	a.mu.Lock()
	conn.closing = false
	a.mu.Unlock()
}

// toolListChange names what a reading of a tool list changed, each kind in
// ascending order.
type toolListChange struct {
	added   []string
	removed []string
	// changed holds the tools that kept their name and got another
	// description, another input schema or other hints the operator trusts
	// (trust_annotations).
	changed []string
}

func (c toolListChange) empty() bool {
	return len(c.added) == 0 && len(c.removed) == 0 && len(c.changed) == 0
}

// diffTools compares the tool list a backend had with the one just read.
// The order of a list is no part of the comparison.
func diffTools(before, after []ToolDescriptor) toolListChange {
	old := make(map[string]ToolDescriptor, len(before))
	for _, t := range before {
		old[t.Name] = t
	}

	var change toolListChange
	kept := make(map[string]struct{}, len(after))
	for _, t := range after {
		kept[t.Name] = struct{}{}
		prev, known := old[t.Name]
		switch {
		case !known:
			change.added = append(change.added, t.Name)
		case prev.Description != t.Description || !reflect.DeepEqual(prev.InputSchema, t.InputSchema) ||
			!reflect.DeepEqual(prev.Annotations, t.Annotations):
			change.changed = append(change.changed, t.Name)
		}
	}
	for name := range old {
		if _, ok := kept[name]; !ok {
			change.removed = append(change.removed, name)
		}
	}

	sort.Strings(change.added)
	sort.Strings(change.removed)
	sort.Strings(change.changed)
	return change
}

// loggedToolNames returns names as they go into a log line: all of them up
// to maxLoggedToolNames, beyond that the first ones and how many more there
// are. A backend chooses the names and their number, so both are bounded
// here.
func loggedToolNames(names []string) []string {
	shown := min(len(names), maxLoggedToolNames)
	out := make([]string, 0, shown+1)
	for _, name := range names[:shown] {
		out = append(out, loggedToolName(name))
	}
	if rest := len(names) - shown; rest > 0 {
		out = append(out, fmt.Sprintf("and %d more", rest))
	}
	return out
}

// MaxLoggedToolNames bounds how many tool names, or log lines about one
// tool each, a single event writes to the log: a backend chooses the names
// and their number.
const MaxLoggedToolNames = maxLoggedToolNames

// LoggedToolName returns a tool name as it goes into a log line: no more
// than the 128 bytes MCP lets a tool name be.
func LoggedToolName(name string) string {
	return loggedToolName(name)
}

// loggedToolName returns a tool name as it goes into a log line: no more
// than maxLoggedToolNameLen bytes of it.
func loggedToolName(name string) string {
	if len(name) > maxLoggedToolNameLen {
		return strings.ToValidUTF8(name[:maxLoggedToolNameLen], "") + "..."
	}
	return name
}
