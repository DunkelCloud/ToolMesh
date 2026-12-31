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

// Tests of the class a backend gives a failed call. The class is what
// telemetry counts, so these tests go through Execute: what matters is what
// arrives at its end, not what one place in between knows.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

const (
	fcToolStatus = "status"
	fcToolSlow   = "slow"
	fcPathSlow   = "/slow-answer"
	fcParamCode  = "code"
	fcTimeout    = "20s"
	fcCredential = "failureclass_token"
	fcVariable   = "CREDENTIAL_FAILURECLASS_TOKEN"
)

// classOf returns the class of a failed call, from its error or its result.
func classOf(t *testing.T, result *ToolResult, err error) toolerr.Class {
	t.Helper()
	if err != nil {
		return ErrorClass(err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("the call did not fail: %+v", result)
	}
	return ResultClass(result)
}

// refusedAddr returns a local address nobody listens on.
func refusedAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

// fcTools are a tool whose answer has the status the caller asks for, and
// one that is answered too late.
func fcTools() map[string]dadl.ToolDef {
	return map[string]dadl.ToolDef{
		fcToolStatus: {
			Method: http.MethodGet, Path: "/status/{code}", Access: accessStubClassR,
			Params: map[string]dadl.ParamDef{fcParamCode: {Type: "integer", In: paramInPath, Required: true}},
		},
		fcToolSlow: {Method: http.MethodGet, Path: fcPathSlow, Access: accessStubClassR},
	}
}

// fcServer answers the tools of fcTools.
func fcServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fcPathSlow {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		code, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/status/"))
		if err != nil {
			code = http.StatusNotFound
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFailureClass_REST(t *testing.T) {
	srv := fcServer(t)
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tlsSrv.Close)

	status := func(code any) map[string]any { return map[string]any{fcParamCode: code} }
	tests := []struct {
		name   string
		url    string
		tool   string
		params map[string]any
		want   toolerr.Class
	}{
		{"401", srv.URL, fcToolStatus, status(401), toolerr.ClassAuth},
		{"403", srv.URL, fcToolStatus, status(403), toolerr.ClassPermission},
		{"404", srv.URL, fcToolStatus, status(404), toolerr.ClassTarget},
		{"422", srv.URL, fcToolStatus, status(422), toolerr.ClassSchema},
		{"500", srv.URL, fcToolStatus, status(500), toolerr.ClassTarget},
		{"argument of another type", srv.URL, fcToolStatus, status("x"), toolerr.ClassSchema},
		{"argument missing", srv.URL, fcToolStatus, nil, toolerr.ClassSchema},
		{"no answer in time", srv.URL, fcToolSlow, nil, toolerr.ClassTimeout},
		{"connection refused", "http://" + refusedAddr(t), fcToolStatus, status(200), toolerr.ClassConnection},
		{"name does not resolve", "http://toolmesh.invalid", fcToolStatus, status(200), toolerr.ClassConnection},
		{"certificate not trusted", tlsSrv.URL, fcToolStatus, status(200), toolerr.ClassConnection},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args, err := json.Marshal(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			a := tpAdapter(t, tc.url, fcTools(), map[string]dadl.CompositeDef{
				tpOuter: {
					Description: "calls the tool", Access: accessStubClassR, Timeout: fcTimeout,
					Code: `return await api.` + tc.tool + `(` + string(args) + ` || {});`,
				},
			})
			if tc.tool == fcToolSlow {
				a.SetHTTPTimeout(100 * time.Millisecond)
			}
			result, err := a.Execute(t.Context(), tc.tool, tc.params)
			if got := classOf(t, result, err); got != tc.want {
				t.Errorf("class = %q, want %q (%v %+v)", got, tc.want, err, result)
			}
			result, err = a.Execute(t.Context(), tpOuter, nil)
			if got := classOf(t, result, err); got != tc.want {
				t.Errorf("class through a composite = %q, want %q (%v %+v)", got, tc.want, err, result)
			}
		})
	}
}

// A composite fails with the class of the call that ended it, and with none
// when its own code did.
func TestFailureClass_Composite(t *testing.T) {
	srv := fcServer(t)
	tests := []struct {
		name, code string
		want       toolerr.Class
	}{
		{"a child fails", `return await api.status({code: 401});`, toolerr.ClassAuth},
		{"a child gets no answer in time", `return await api.slow({});`, toolerr.ClassTimeout},
		{"the last failure counts", `try { await api.status({code: 401}); } catch (e) {} return await api.status({code: 500});`, toolerr.ClassTarget},
		{"the script itself throws after a success", `await api.status({code: 200}); throw new Error("no items");`, ""},
		{"the script itself throws after a failure it caught", `try { await api.status({code: 401}); } catch (e) {} throw new Error("no items");`, ""},
		{"the script passes the failure on", `try { await api.status({code: 401}); } catch (e) { throw new Error("no items: " + e.message); }`, toolerr.ClassAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := tpAdapter(t, srv.URL, fcTools(), map[string]dadl.CompositeDef{
				tpOuter: {Description: "composite", Code: tc.code, Access: accessStubClassR, Timeout: fcTimeout},
			})
			a.SetHTTPTimeout(200 * time.Millisecond)
			result, err := a.Execute(t.Context(), tpOuter, map[string]any{})
			if got := classOf(t, result, err); got != tc.want {
				t.Errorf("class = %q, want %q (%v %+v)", got, tc.want, err, result)
			}
		})
	}
}

// fcAuthAdapter builds a REST adapter whose backend logs in as auth says.
func fcAuthAdapter(t *testing.T, url string, auth dadl.AuthConfig) *RESTAdapter {
	t.Helper()
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: tpBackend, Type: transportTypeREST, BaseURL: url, Auth: auth, Tools: fcTools(),
		},
	}
	a, err := NewRESTAdapter(spec, credentials.NewEmbeddedStore(), quietLogger(), testRESTOpts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	return a
}

// An API refuses a request without credentials in a way of its own. As long
// as the credential is not set and no call has succeeded, that is a matter of
// the login, whatever the status says.
func TestFailureClass_WithoutACredential(t *testing.T) {
	srv := fcServer(t)
	auth := dadl.AuthConfig{Type: testTokenBearer, Credential: fcCredential}
	for _, tc := range []struct {
		status        any
		notSet, isSet toolerr.Class
	}{
		{400, toolerr.ClassAuth, toolerr.ClassSchema},
		{401, toolerr.ClassAuth, toolerr.ClassAuth},
		{403, toolerr.ClassAuth, toolerr.ClassPermission},
		{404, toolerr.ClassAuth, toolerr.ClassTarget},
		{408, toolerr.ClassTimeout, toolerr.ClassTimeout},
		{429, toolerr.ClassTarget, toolerr.ClassTarget},
		{500, toolerr.ClassTarget, toolerr.ClassTarget},
		{"no number, so nothing is sent", toolerr.ClassSchema, toolerr.ClassSchema},
	} {
		for value, want := range map[string]toolerr.Class{"": tc.notSet, "token": tc.isSet} {
			t.Run(fmt.Sprintf("%v credential %q", tc.status, value), func(t *testing.T) {
				t.Setenv(fcVariable, value)
				result, err := fcAuthAdapter(t, srv.URL, auth).Execute(t.Context(), fcToolStatus, map[string]any{fcParamCode: tc.status})
				if got := classOf(t, result, err); got != want {
					t.Errorf("class = %q, want %q (%v %+v)", got, want, err, result)
				}
			})
		}
	}
}

// An API that has answered a call without the credential does not need it, so
// a later refusal means what its status says.
func TestFailureClass_WithoutACredentialTheAPIDoesNotNeed(t *testing.T) {
	t.Setenv(fcVariable, "")
	a := fcAuthAdapter(t, fcServer(t).URL, dadl.AuthConfig{Type: testTokenBearer, Credential: fcCredential})
	for i, tc := range []struct {
		status int
		want   toolerr.Class
	}{
		{404, toolerr.ClassAuth},
		{200, ""},
		{404, toolerr.ClassTarget},
		{400, toolerr.ClassSchema},
		{401, toolerr.ClassAuth},
	} {
		result, err := a.Execute(t.Context(), fcToolStatus, map[string]any{fcParamCode: tc.status})
		if err != nil {
			t.Fatal(err)
		}
		if got := ResultClass(result); got != tc.want {
			t.Errorf("call %d, status %d: class = %q, want %q", i+1, tc.status, got, tc.want)
		}
	}
}

// refuseLate returns the URL of an MCP server that answers the initialize
// handshake without looking at the key and refuses what comes after it.
func refuseLate(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&msg)
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case r.Method != http.MethodPost:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case msg.Method == "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "s1")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{},"serverInfo":{"name":"late","version":"1"}}}`, msg.ID, mcpRevisionHandshake)
		case msg.Method == "notifications/initialized":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A call of an MCP server that is not connected has the class of the reason
// it is not.
func TestFailureClass_MCPNotConnected(t *testing.T) {
	answer := func(status int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	tests := []struct {
		name  string
		entry BackendEntry
		want  toolerr.Class
	}{
		{"401", BackendEntry{URL: answer(401)}, toolerr.ClassAuth},
		{"401 over SSE", BackendEntry{URL: answer(401) + "/sse"}, toolerr.ClassAuth},
		{"403", BackendEntry{URL: answer(403)}, toolerr.ClassPermission},
		{"404", BackendEntry{URL: answer(404)}, toolerr.ClassTarget},
		{"refused after the handshake", BackendEntry{URL: refuseLate(t)}, toolerr.ClassPermission},
		{"key not set", BackendEntry{URL: answer(200), APIKeyEnv: "FC_NOT_SET"}, toolerr.ClassAuth},
		{"nobody listens", BackendEntry{URL: "http://" + refusedAddr(t)}, toolerr.ClassConnection},
		{"program not there", BackendEntry{Transport: transportTypeSTDIO, Command: "toolmesh-no-such-program"}, toolerr.ClassConnection},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.entry.Name, tc.entry.Transport = tpBackend, cmp.Or(tc.entry.Transport, transportTypeHTTP)
			a := NewMCPAdapterFromEntries([]BackendEntry{tc.entry}, credentials.NewEmbeddedStore(), quietLogger())
			t.Cleanup(a.Close)
			if err := a.reconnectBackend(t.Context(), tpBackend); err == nil {
				t.Fatal("the backend was connected")
			}
			call := func() toolerr.Class {
				_, err := a.Execute(t.Context(), tpBackend+"_tool", nil)
				if err == nil || !strings.Contains(err.Error(), "is not connected") {
					t.Fatalf("error = %v", err)
				}
				return ErrorClass(err)
			}
			if got := call(); got != tc.want {
				t.Errorf("class = %q, want %q", got, tc.want)
			}

			// A caller that gives up learns nothing about the backend.
			gone, cancel := context.WithCancel(t.Context())
			cancel()
			if err := a.reconnectBackend(gone, tpBackend); err == nil {
				t.Fatal("the backend was connected")
			}
			if got := call(); got != tc.want {
				t.Errorf("class after an attempt that was canceled = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorClass(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want toolerr.Class
	}{
		{"no error", nil, ""},
		{"unknown", errors.New("boom"), ""},
		{"canceled by the caller", fmt.Errorf("http request: %w", context.Canceled), ""},
		{"deadline", fmt.Errorf("http request: %w", context.DeadlineExceeded), toolerr.ClassTimeout},
		{"name not found", &net.DNSError{Err: "no such host", IsNotFound: true}, toolerr.ClassConnection},
		{"name server too slow", &net.DNSError{Err: "timeout", IsTimeout: true}, toolerr.ClassConnection},
		{"nobody takes the connection", fmt.Errorf("http request: %w", &net.OpError{Op: opDial, Err: os.ErrDeadlineExceeded}), toolerr.ClassConnection},
		{"no answer over the connection", fmt.Errorf("http request: %w", &net.OpError{Op: "recv", Err: os.ErrDeadlineExceeded}), toolerr.ClassTimeout},
		{"login refused", &dadl.AuthExchangeError{What: "session login", Status: 401}, toolerr.ClassAuth},
		{"credential of the user", &credentials.UserCredentialError{Reason: "missing"}, toolerr.ClassAuth},
		{"answer of the API", &dadl.APIError{HTTPStatus: 403}, toolerr.ClassPermission},
		{"refused by ToolMesh", toolerr.New(toolerr.CodeDenied, "no"), toolerr.ClassPolicy},
		{"marked", toolerr.WithClass(toolerr.ClassSchema, context.DeadlineExceeded), toolerr.ClassSchema},
		{"SSH key", &sshConnectError{reason: sshReasonKey, detail: os.ErrNotExist}, toolerr.ClassAuth},
		{"SSH host key", &sshConnectError{reason: sshReasonHostKey, detail: errors.New("mismatch")}, toolerr.ClassConnection},
		{"SSH too slow", &sshConnectError{code: HealthErrTimeout, detail: errors.New("late")}, toolerr.ClassTimeout},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ErrorClass(tc.err); got != tc.want {
				t.Errorf("ErrorClass(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// A host that nobody reaches often refuses nothing and stays silent. The call
// ends with the time for the connect, which says something else than an API
// that is slow to answer. For a script it is a timeout all the same.
func TestFailureClass_NobodyTakesTheConnection(t *testing.T) {
	const over = -time.Second // the time for the connect has passed at once
	late := func(url string) http.RoundTripper {
		trusted := map[string]bool{strings.TrimPrefix(url, "http://"): true}
		return guardedTransport(over, false, trusted, false)
	}
	for name, url := range map[string]string{"connect": "http://" + refusedAddr(t), "name resolution": "http://toolmesh.invalid"} {
		t.Run("REST "+name, func(t *testing.T) {
			a := tpAdapter(t, url, fcTools(), nil)
			a.httpClient.Transport = late(url)
			result, err := a.Execute(t.Context(), fcToolStatus, map[string]any{fcParamCode: 200})
			if got := classOf(t, result, err); got != toolerr.ClassConnection {
				t.Errorf("class = %q, want %q (%v)", got, toolerr.ClassConnection, err)
			}
			if got := toolerr.From(err).Code; got != dadl.ErrCodeTimeout {
				t.Errorf("code = %q, want %q (%v)", got, dadl.ErrCodeTimeout, err)
			}
		})
	}
	t.Run("SSH", func(t *testing.T) {
		_, a := sshFixture(t)
		a.dial = (&net.Dialer{Timeout: over}).DialContext
		result, err := a.Execute(t.Context(), sshToolSay, map[string]any{sshParamWord: "a"})
		if got := classOf(t, result, err); got != toolerr.ClassConnection {
			t.Errorf("class = %q, want %q (%v %+v)", got, toolerr.ClassConnection, err, result)
		}
	})
}

// The fallback names what the place was about to do, so it only counts when
// the error says nothing about the connection.
func TestWithClass_TheErrorDecidesFirst(t *testing.T) {
	refused := &net.OpError{Op: "connect", Err: errors.New("refused")}
	if got := ErrorClass(withClass(refused, toolerr.ClassAuth)); got != toolerr.ClassConnection {
		t.Errorf("a login without an answer has the class %q", got)
	}
	if got := ErrorClass(withClass(errors.New("empty token"), toolerr.ClassAuth)); got != toolerr.ClassAuth {
		t.Errorf("a login that failed otherwise has the class %q", got)
	}
	if got := ErrorClass(withClass(context.Canceled, toolerr.ClassAuth)); got != "" {
		t.Errorf("a canceled call has the class %q", got)
	}
}

func TestResultClass(t *testing.T) {
	if got := ResultClass(nil); got != "" {
		t.Errorf("class of no result = %q", got)
	}
	if got := ResultClass(&ToolResult{FailureClass: toolerr.ClassAuth}); got != "" {
		t.Errorf("class of a success = %q", got)
	}
	if got := ResultClass(&ToolResult{IsError: true}); got != "" {
		t.Errorf("class of a failure that says nothing = %q", got)
	}
}

func TestFailureClass_SSH(t *testing.T) {
	_, adapter := sshFixture(t)
	key := newSSHTestKey(t)
	server := newSSHTestServer(t, key.public, defaultSSHHandler)
	with := func(pem string) *SSHAdapter {
		creds := map[string]string{}
		if pem != "" {
			creds[sshTestKeyCred] = pem
		}
		return newTestSSHAdapter(t, SSHConfig{
			Hosts: []string{server.addr}, KnownHosts: writeKnownHosts(t, server), KeyCredential: sshTestKeyCred,
		}, creds, SSHAdapterOptions{})
	}
	tests := []struct {
		name    string
		adapter *SSHAdapter
		tool    string
		params  map[string]any
		want    toolerr.Class
	}{
		{"exit code", adapter, sshToolProbe, map[string]any{sshParamCode: 1}, toolerr.ClassTarget},
		{"argument", adapter, sshToolProbe, map[string]any{sshParamCode: "x"}, toolerr.ClassSchema},
		{"command never ends", adapter, sshToolHang, nil, toolerr.ClassTimeout},
		{"no key", with(""), sshToolSay, map[string]any{sshParamWord: "a"}, toolerr.ClassAuth},
		{"key not accepted", with(newSSHTestKey(t).pem), sshToolSay, map[string]any{sshParamWord: "a"}, toolerr.ClassAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := tc.adapter.Execute(t.Context(), tc.tool, tc.params)
			if got := classOf(t, result, err); got != tc.want {
				t.Errorf("class = %q, want %q (%v %+v)", got, tc.want, err, result)
			}
		})
	}
}

func TestFailureClass_MCP(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "upstream", Version: testVersion01}, nil)
	server.AddTool(pgTool("fails"), func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "no"}}}, nil
	})
	adapter, conn, _ := newPagingTestAdapter(t, server, BackendEntry{Name: testBackendNameMy, Transport: transportTypeHTTP, URL: testMCPURLExample})
	if err := adapter.discoverTools(t.Context(), testBackendNameMy, conn); err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Execute(t.Context(), testBackendNameMy+"_fails", map[string]any{})
	if got := classOf(t, result, err); got != toolerr.ClassTarget {
		t.Errorf("class of an error result = %q, want target (%v)", got, err)
	}

	conn.session = nil
	_, err = adapter.Execute(t.Context(), testBackendNameMy+"_fails", map[string]any{})
	if got := ErrorClass(err); got != toolerr.ClassConnection {
		t.Errorf("class without a connection = %q, want connection (%v)", got, err)
	}
}
