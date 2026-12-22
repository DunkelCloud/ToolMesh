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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/sshcmd"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// requestLog keeps what a server was asked.
type requestLog struct {
	mu   sync.Mutex
	seen []*http.Request
}

// server answers every request with the given status.
func (l *requestLog) server(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen = append(l.seen, r)
		l.mu.Unlock()
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// assertBare fails when the server got anything but one request without a
// query and without a credential.
func (l *requestLog) assertBare(t *testing.T, secret string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seen) != 1 {
		t.Fatalf("the server got %d requests, want 1", len(l.seen))
	}
	r := l.seen[0]
	if r.Method != http.MethodHead || r.URL.RawQuery != "" {
		t.Errorf("request = %s %s, want a HEAD without a query", r.Method, r.URL)
	}
	for name, values := range r.Header {
		if name == "Authorization" || name == "Cookie" || strings.Contains(strings.Join(values, " "), secret) {
			t.Errorf("the request carries %s: %q", name, values)
		}
	}
}

func TestRESTAdapter_Reach(t *testing.T) {
	const secret = "reach-secret-value" //nolint:gosec // test value
	t.Setenv(fcVariable, secret)
	auth := dadl.AuthConfig{Type: testTokenBearer, Credential: fcCredential}

	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusFound, http.StatusBadGateway} {
		var log requestLog
		srv := log.server(t, status)
		if err := fcAuthAdapter(t, srv.URL, auth).Reach(t.Context()); err != nil {
			t.Errorf("an answer with status %d: %v", status, err)
		}
		log.assertBare(t, secret)
	}

	err := fcAuthAdapter(t, "http://"+refusedAddr(t), auth).Reach(t.Context())
	if got := ErrorClass(err); got != toolerr.ClassConnection {
		t.Errorf("class = %q, want connection (%v)", got, err)
	}
}

func TestReachMCP(t *testing.T) {
	const secret = "query-secret-value" //nolint:gosec // test value
	var log requestLog
	srv := log.server(t, http.StatusMethodNotAllowed)
	if err := ReachMCP(t.Context(), BackendEntry{URL: srv.URL + "/mcp?key=" + secret, APIKeyEnv: fcCredential}); err != nil {
		t.Errorf("a server that answers: %v", err)
	}
	log.assertBare(t, secret)

	for _, url := range []string{"http://user:" + secret + "@" + refusedAddr(t) + "/mcp?key=" + secret, "http://[" + secret} {
		err := ReachMCP(t.Context(), BackendEntry{URL: url})
		if err == nil || ErrorClass(err) == "" {
			t.Errorf("err = %v, class %q, want a failure with a class", err, ErrorClass(err))
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("the error repeats the URL: %v", err)
		}
	}
}

func TestSSHAdapter_Reach(t *testing.T) {
	server, adapter := sshFixture(t)
	if err := adapter.Reach(t.Context()); err != nil {
		t.Errorf("a host that listens: %v", err)
	}
	if commands, requests := server.seen(); len(commands)+len(requests) != 0 {
		t.Errorf("the host got commands %v and requests %v", commands, requests)
	}

	down := newTestSSHAdapter(t, SSHConfig{
		Hosts:         []string{server.addr, refusedAddr(t)},
		KnownHosts:    writeKnownHosts(t, server),
		KeyCredential: sshTestKeyCred,
	}, nil, SSHAdapterOptions{})
	if got := ErrorClass(down.Reach(t.Context())); got != toolerr.ClassConnection {
		t.Errorf("class with one host down = %q, want connection", got)
	}
}

func TestSSHAdapter_CredentialStates(t *testing.T) {
	spec, err := sshcmd.ParseBytes([]byte(sshTestCommands))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIAL_WEB_SSH_KEY", "a key")
	t.Setenv("CREDENTIAL_WEB_SSH_KEY_PASSPHRASE", "")
	keyFile := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(keyFile, []byte("a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	states := func(cfg SSHConfig) []dadl.CredentialState {
		cfg.User, cfg.Hosts, cfg.KnownHosts = sshTestUser, []string{sshExampleHost}, "known_hosts"
		a, err := NewSSHAdapter(spec, credentials.NewEmbeddedStore(), quietLogger(), SSHAdapterOptions{Name: sshTestBackend, SSH: cfg})
		if err != nil {
			t.Fatal(err)
		}
		return a.CredentialStates(context.Background())
	}
	tests := []struct {
		name string
		cfg  SSHConfig
		want []dadl.CredentialState
	}{
		{"credentials", SSHConfig{KeyCredential: sshTestKeyCred, PassphraseCredential: sshTestPassCred}, []dadl.CredentialState{
			{Name: sshTestKeyCred, Field: sshKeyCredentialSetting, Set: true},
			{Name: sshTestPassCred, Field: sshPassphraseCredentialSetting, Missing: true},
		}},
		{"key file", SSHConfig{KeyFile: keyFile}, []dadl.CredentialState{{Name: SSHKeyFileSetting, Field: SSHKeyFileSetting, Set: true}}},
		{"key file missing", SSHConfig{KeyFile: keyFile + "x"}, []dadl.CredentialState{{Name: SSHKeyFileSetting, Field: SSHKeyFileSetting, Missing: true}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := states(tc.cfg); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("states = %+v, want %+v", got, tc.want)
			}
		})
	}
}
