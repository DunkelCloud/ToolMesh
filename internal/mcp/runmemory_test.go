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

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/DunkelCloud/ToolMesh/internal/userlimit"
)

// textBlocks is the content of a result with one text.
func textBlocks(text string) []any {
	return []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: text}}
}

// TestCodeRunner_LongArguments pins that the process of a script does not
// hand the server more than the arguments of one call may have: the script
// gets an exception and goes on.
func TestCodeRunner_LongArguments(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	res, err := newTestCodeRunner(t, mb).Execute(testCtx(), `
		const said = [];
		const attempt = async (f) => { try { await f(); said.push("ok"); } catch (e) { said.push(e.message); } };
		await attempt(() => toolmesh.test_foo({a: "x".repeat(12 << 20)}));
		await attempt(() => toolmesh.test_foo({a: "x".repeat(9 << 20)}));
		await attempt(() => toolmesh.discover("x".repeat(60 << 20)));
		await attempt(() => toolmesh.describe("x".repeat(60 << 20)));
		return said;`)
	if err != nil {
		t.Fatal(err)
	}
	said := scriptReturnOf(t, res).([]any)
	want := []string{"at most 10 MB are allowed; the call was not made", "ok", "the query has 62914560 bytes, at most 500", "the name has 62914560 bytes, at most 500"}
	if len(said) != len(want) {
		t.Fatalf("the script got %v", said)
	}
	for i, part := range want {
		if text, _ := said[i].(string); !strings.Contains(text, part) {
			t.Errorf("attempt %d: the script got %q, want %q", i+1, text, part)
		}
	}
	if len(mb.calls) != 1 {
		t.Errorf("%d calls reached the backend, want the one that was not too long", len(mb.calls))
	}
}

// scriptReturnOf returns what the script of a run returned.
func scriptReturnOf(t *testing.T, res *backend.ToolResult) any {
	t.Helper()
	var entries []map[string]any
	if err := json.Unmarshal([]byte(extractText(t, res)), &entries); err != nil {
		t.Fatal(err)
	}
	return entries[len(entries)-1][resultKeyReturn]
}

// TestCodeRunner_ManyViolations pins that a script with any number of
// forbidden patterns is refused with a short text.
func TestCodeRunner_ManyViolations(t *testing.T) {
	res, err := newTestCodeRunner(t, &codeRunnerTestBackend{}).Execute(testCtx(), strings.Repeat("eval(1);\n", 100_000))
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprint(res.Content)
	if !res.IsError || !strings.Contains(text, "line 1:") || !strings.Contains(text, "more)") || len(text) > 16<<10 {
		t.Errorf("%d bytes: %.300s", len(text), text)
	}
}

// TestCodeRun_KeepsNoMoreThanItAnswers pins what the server keeps of the
// results of a run: as much as the run may answer, of read tools and of the
// others.
func TestCodeRun_KeepsNoMoreThanItAnswers(t *testing.T) {
	const reads, writes = "crm_get", "crm_add"
	run := &codeRun{view: &toolView{descBySanitized: map[string]backend.ToolDescriptor{
		reads: {Name: reads, Access: accessClassRead}, writes: {Name: writes},
	}}}
	for range 5 {
		for _, name := range []string{reads, writes} {
			run.list(map[string]any{logKeyTool: name, resultKeyResult: &backend.ToolResult{Content: textBlocks(strings.Repeat("x", 4<<20))}})
		}
	}
	kept := map[string]int{}
	for _, entry := range run.results {
		m := entry.(map[string]any)
		if _, ok := m[resultKeyResult].(*backend.ToolResult); ok {
			kept[m[logKeyTool].(string)]++
		}
	}
	if kept[reads] != 2 || kept[writes] != 2 || len(run.results) != 10 {
		t.Errorf("kept %v of %d results, want two of each tool", kept, len(run.results))
	}
	for name, listed := range map[string][]any{"compacted": compactCallResults(run.results), "after a hint stop": compactReadResults(run.results, run.view.isReadTool)} {
		last, err := json.Marshal(listed[8])
		if err != nil || string(last) != fmt.Sprintf(`{"resultBytes":%d,"status":"ok","tool":%q}`, 4<<20, reads) {
			t.Errorf("%s: %s, %v", name, last, err)
		}
	}
	raw, err := entryWithin(run.results[9], 1<<20)
	if err != nil || !strings.Contains(string(raw), `"resultBytes":4194304`) || !strings.Contains(string(raw), "more than 10 MB") {
		t.Errorf("listed as %s, %v", raw, err)
	}
	// The arguments of a failed call give way as well.
	failed := map[string]any{logKeyTool: writes, outcomeError: "no", resultKeyParams: map[string]any{"a": strings.Repeat("x", 1000)}}
	for room, whole := range map[int]bool{2000: true, 500: false} {
		raw, err := entryWithin(failed, room)
		if err != nil || strings.Contains(string(raw), "xxx") != whole || !strings.Contains(string(raw), `"error":"no"`) || strings.Contains(string(raw), "arguments are left out") == whole {
			t.Errorf("room for %d bytes: %s, %v", room, raw, err)
		}
	}
}

// TestCodeRunner_FailedCallsHaveNoRoomOfTheirOwn pins that failed calls do
// not make the answer of a run longer than it may be.
func TestCodeRunner_FailedCallsHaveNoRoomOfTheirOwn(t *testing.T) {
	for _, tc := range []struct {
		name, args string
		h          func(string, map[string]any) (*backend.ToolResult, error)
	}{
		{"long errors", `{}`, func(string, map[string]any) (*backend.ToolResult, error) {
			return nil, errors.New(strings.Repeat("x", 1<<20))
		}},
		{"arguments that JSON escapes", `Object.fromEntries(Array.from({length: 32}, (_, i) => ["p" + i, "\u0001".repeat(4096)]))`, func(string, map[string]any) (*backend.ToolResult, error) {
			return backend.RefusalResult(toolerr.CodeDenied, "t", "User x is not authorized"), nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := newTestCodeRunner(t, &codeRunnerTestBackend{handler: tc.h}).
				Execute(testCtx(), fmt.Sprintf(`for (let i = 0; i < 50; i++) { try { await toolmesh.test_foo(%s); } catch (e) {} } return 1;`, tc.args))
			if err != nil {
				t.Fatal(err)
			}
			text := extractText(t, res)
			var entries []map[string]any
			if err := json.Unmarshal([]byte(text), &entries); err != nil {
				t.Fatal(err)
			}
			if len(text) > maxRunResultBytes+maxRunResultBytes/10 || len(entries) != 51 {
				t.Errorf("an answer of %d bytes with %d entries", len(text), len(entries))
			}
			for _, e := range entries[:50] {
				if e[resultKeyToolError] == nil {
					t.Fatalf("an entry that does not say why: %.200v", e)
				}
			}
		})
	}
}

// TestCodeRunner_LongResultTakesNoRoom pins that a result which is too long
// for the listing only once its characters are escaped is listed by its size,
// and leaves its room to the others.
func TestCodeRunner_LongResultTakesNoRoom(t *testing.T) {
	quoted, plain := strings.Repeat(`"`, 9<<20), strings.Repeat("y", 2<<20)
	calls := 0
	res, err := newTestCodeRunner(t, &codeRunnerTestBackend{handler: func(string, map[string]any) (*backend.ToolResult, error) {
		if calls++; calls == 1 {
			return &backend.ToolResult{Content: textBlocks(quoted)}, nil
		}
		return &backend.ToolResult{Content: textBlocks(plain)}, nil
	}}).Execute(testCtx(), `await toolmesh.test_foo({}); await toolmesh.test_foo({});`)
	if err != nil {
		t.Fatal(err)
	}
	text := extractText(t, res)
	if !strings.Contains(text, fmt.Sprintf(`"resultBytes":%d`, len(quoted))) || !strings.Contains(text, plain) {
		t.Errorf("%d bytes: %.300s", len(text), text)
	}
}

// TestCodeRunner_AnswerKeepsItsSlot pins that a run keeps its slot until its
// answer is out, and that a run of the same user waits for it.
func TestCodeRunner_AnswerKeepsItsSlot(t *testing.T) {
	r := newTestCodeRunner(t, &codeRunnerTestBackend{})
	r.SetMaxConcurrent(1)
	r.slotWait = 100 * time.Millisecond
	ctx, answer := withPendingAnswer(testCtx())
	if res, err := r.Execute(ctx, `return 1;`); err != nil || res.IsError {
		t.Fatalf("%v, %v", res, err)
	}
	refused, err := r.Execute(testCtx(), `return 2;`)
	if err != nil || !refused.IsError || !strings.Contains(fmt.Sprint(refused.Content), "have an answer you have not taken yet") {
		t.Fatalf("while the answer waits: %v, %v", refused, err)
	}
	r.slotWait = 10 * time.Second
	next := make(chan bool, 1)
	go func() {
		res, err := r.Execute(testCtx(), `return 3;`)
		next <- err == nil && !res.IsError
	}()
	time.Sleep(50 * time.Millisecond)
	answer.done()
	select {
	case ok := <-next:
		if !ok {
			t.Error("the run that waited failed")
		}
	case <-time.After(9 * time.Second):
		t.Error("the run that waited did not learn of the free slot")
	}
	// An answer that is given up before its run ends keeps nothing.
	if res, err := r.Execute(ctx, `return 4;`); err != nil || res.IsError {
		t.Fatalf("%v, %v", res, err)
	}
	if n := len(r.slots); n != 0 || len(r.perUser) != 0 || len(r.answering) != 0 {
		t.Errorf("%d slots, %v, %v held at the end", n, r.perUser, r.answering)
	}
}

// pipeListener hands out connections without any buffer: what one end has not
// read, the other has not written. Over TCP that depends on the system, and
// Windows takes a whole answer into its buffers.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// pipeServer serves the MCP endpoint of s over unbuffered connections.
func pipeServer(t *testing.T, s *Server) *pipeListener {
	t.Helper()
	mux := http.NewServeMux()
	s.SetupRoutes(mux)
	listener := newPipeListener()
	srv := httptest.NewUnstartedServer(mux)
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
	return listener
}

// callUnread sends a tools/call over a connection of its own and reads its
// answer up to the start of the JSON.
func callUnread(t *testing.T, l *pipeListener, accept, body string) (net.Conn, error) {
	conn, err := l.dial(t.Context(), "", "")
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprintf(conn, "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nAccept: %s\r\nContent-Length: %d\r\n\r\n%s", testAPIKey, accept, len(body), body); err != nil {
		return nil, err
	}
	var start []byte
	for b := make([]byte, 1); !bytes.Contains(start, []byte(`{"`)); start = append(start, b[0]) {
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, fmt.Errorf("after %q: %w", start, err)
		}
	}
	return conn, nil
}

// bigResults answers every tool with the same large text.
type bigResults struct {
	codeRunnerTestBackend
	text string
}

func (b *bigResults) Execute(context.Context, string, map[string]any) (*backend.ToolResult, error) {
	return &backend.ToolResult{Content: textBlocks(b.text)}, nil
}

// TestToolsCall_UnreadAnswersAreBounded pins that the answers of direct calls
// a user does not read take a bounded amount of memory, that a call beyond it
// is told so, and that there is room again once an answer was read.
func TestToolsCall_UnreadAnswersAreBounded(t *testing.T) {
	logger := newQuietMCPLogger()
	mb := &bigResults{text: strings.Repeat("x", 9<<20)}
	s := NewServer(NewHandler(executor.New(nil, nil, mb, nil, nil, time.Minute, logger, nil, nil), mb, nil, "", nil, logger, false),
		&config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil)
	s.unsent = userlimit.New(20<<20, 0, 1) // two answers, and none may wait
	l := pipeServer(t, s)
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test_foo","arguments":{}}}`
	full := func(conn net.Conn) bool {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if rest, _ := io.ReadAll(conn); bytes.Contains(rest, []byte("have not been read yet")) {
			return false
		} else if len(rest) < len(mb.text) {
			t.Fatalf("an answer of %d bytes: %.300s", len(rest), rest)
		}
		return true
	}
	conns := make([]net.Conn, 3)
	for i, accept := range []string{mimeJSON, mimeJSON + ", " + mimeEventStream, mimeJSON} {
		var err error
		if conns[i], err = callUnread(t, l, accept, body); err != nil {
			t.Fatal(err)
		}
	}
	if full(conns[2]) {
		t.Error("a third answer was kept as well")
	}
	if !full(conns[0]) || !full(conns[1]) {
		t.Error("the answers that fit were left out")
	}
	for deadline := time.Now().Add(10 * time.Second); s.unsent.Users() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an answer that was read still takes room")
		}
	}
	conn, err := callUnread(t, l, mimeJSON, body)
	if err != nil || !full(conn) {
		t.Errorf("with room again: %v", err)
	}
}

// TestToolsList_NeedsRoomToo pins that a long tool list counts like the answer
// of a call, and that the caller learns why there is none.
func TestToolsList_NeedsRoomToo(t *testing.T) {
	logger := newQuietMCPLogger()
	mb := &promotingBackend{promoted: []backend.Promotion{{
		Descriptor: backend.ToolDescriptor{Name: anToolLookup, Description: strings.Repeat("x", freeUnsentBytes), InputSchema: map[string]any{contentKeyType: jsonTypeObject}},
		Canonical:  anBackend + "_" + anToolLookup,
	}}}
	s := NewServer(NewHandler(nil, mb, nil, "", nil, logger, false), &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil)
	s.unsent = userlimit.New(1<<20, 0, 1)
	mux := http.NewServeMux()
	s.SetupRoutes(mux)
	list := func() string {
		return mcpPost(t, mux, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil).Body.String()
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", http.NoBody)
	authorize(req)
	uc, err := s.authenticate(req)
	if err != nil || !uc.Authenticated {
		t.Fatalf("%+v, %v", uc, err)
	}
	release, err := s.unsent.Acquire(userctx.WithUserContext(t.Context(), uc), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got := list(); !strings.Contains(got, "leave no room") || strings.Contains(got, anToolLookup) {
		t.Errorf("without room: %.200s", got)
	}
	release()
	if got := list(); !strings.Contains(got, anToolLookup) {
		t.Errorf("with room: %.200s", got)
	}
	if n := s.unsent.Users(); n != 0 {
		t.Errorf("%d users still hold room", n)
	}
}

// TestRequestID pins which ids a request may have: the answer repeats it.
func TestRequestID(t *testing.T) {
	logger := newQuietMCPLogger()
	mb := &codeRunnerTestBackend{}
	mux := http.NewServeMux()
	NewServer(NewHandler(nil, mb, nil, "", nil, logger, false), &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil).SetupRoutes(mux)
	long := strings.Repeat("<", maxRequestIDBytes)
	for _, tc := range []struct {
		id string
		ok bool
	}{
		{`7`, true}, {`-1.5`, true}, {`"a"`, true}, {`""`, true}, {`"` + long + `"`, true},
		{`"` + long + `<"`, false}, {`true`, false}, {`["` + long + `"]`, false}, {`{"a":1}`, false},
	} {
		w := mcpPost(t, mux, `{"jsonrpc":"2.0","id":`+tc.id+`,"method":"ping"}`, nil)
		var answer struct {
			ID    any            `json:"id"`
			Error map[string]any `json:"error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
			t.Fatalf("%.40s: %v", tc.id, err)
		}
		var id any
		_ = json.Unmarshal([]byte(tc.id), &id)
		if ok := answer.Error == nil && answer.ID == id; tc.ok && !ok {
			t.Errorf("%.40s: refused: %.200s", tc.id, w.Body)
		}
		if refused := answer.ID == nil && answer.Error["code"] == float64(codeInvalidRequest); !tc.ok && !refused {
			t.Errorf("%.40s: not refused: %.200s", tc.id, w.Body)
		}
	}
}

// TestEscapedBytes compares with what json.Marshal makes.
func TestEscapedBytes(t *testing.T) {
	for _, text := range []string{"", "just text", "\"\\\n\r\t\b\f\x00\x1f\x7f", "<a href=x>&</a>", "Prüfung €😀", "\xfcber\xff", "\u2028\u2029\ufffd"} {
		data, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(text)+escapedBytes(text), len(data)-2; got != want {
			t.Errorf("%q: %d bytes, want %d", text, got, want)
		}
	}
}

// TestToolsCall_UnreadAnswerKeepsItsSlot pins the same over HTTP, for a
// client that reads nothing and then goes away.
func TestToolsCall_UnreadAnswerKeepsItsSlot(t *testing.T) {
	logger := newQuietMCPLogger()
	mb := &codeRunnerTestBackend{}
	h := NewHandler(executor.New(nil, nil, mb, nil, nil, time.Minute, logger, nil, nil), mb, nil, "", nil, logger, false)
	h.codeRunner.SetMaxConcurrent(4)
	listener := pipeServer(t, NewServer(h, &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil))
	held := func() (slots, answering int) {
		h.codeRunner.perUserMu.Lock()
		defer h.codeRunner.perUserMu.Unlock()
		for _, n := range h.codeRunner.answering {
			answering += n
		}
		return len(h.codeRunner.slots), answering
	}
	waitFor := func(what string, want int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			slots, answering := held()
			if slots == want && answering == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d slots held, %d for an answer, want %d", what, slots, answering, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_code","arguments":{"code":"return 'x'.repeat(10*1024*1024-2);"}}}`
	for _, accept := range []string{mimeJSON, mimeJSON + ", " + mimeEventStream} {
		conn, err := callUnread(t, listener, accept, body)
		if err != nil {
			t.Fatal(err)
		}
		waitFor("nobody reads", 1)
		time.Sleep(200 * time.Millisecond)
		waitFor("still nobody reads", 1)
		_ = conn.Close()
		waitFor("the client went away", 0)
	}
	// One that reads.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://toolmesh.test/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	authorize(req)
	req.Header.Set("Content-Type", mimeJSON)
	transport := &http.Transport{DialContext: listener.dial}
	t.Cleanup(transport.CloseIdleConnections)
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n < 10<<20 {
		t.Errorf("%d bytes, %v", n, err)
	}
	waitFor("the answer was read", 0)
}
