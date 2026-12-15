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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Fixtures of the refresh token rotation tests.
const (
	rrRefresh    = "mail_refresh_token"
	rrClientID   = "mail_client_id"
	rrAliceFirst = "alice-r0"
	rrBobFirst   = "bob-r0"
	rrBobAccount = "bob@example.com"
	rrTokenPath  = "/token"
)

// rrDADL is a mail API with OAuth2 whose token endpoint replaces the
// refresh token with every request.
func rrDADL(baseURL string) string {
	return fmt.Sprintf(`spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [refresh_token_rotation]
backend:
  name: mail
  type: rest
  base_url: %[1]s
  description: "A mail API"
  auth:
    type: oauth2
    flow: refresh_token
    token_url: %[1]s/token
    client_id_credential: mail_client_id
    refresh_token_credential: mail_refresh_token
    rotates_refresh_token: true
  health:
    path: /status
  tools:
    list_messages:
      method: GET
      path: /messages
      access: read
`, baseURL)
}

// rrServer is the API and its token endpoint. The token endpoint accepts
// each refresh token once and issues the next of its chain; its access
// tokens last a second, so every call renews.
type rrServer struct {
	mu      sync.Mutex
	valid   map[string]string // refresh token → chain
	issued  int
	sent    []string // refresh tokens of the token requests
	refused int
	auths   []string // Authorization of the API requests
}

func (s *rrServer) grant(token, chain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.valid[token] = chain
}

func (s *rrServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set(testHeaderContentType, testContentTypeJSON)
	if r.URL.Path != rrTokenPath {
		s.auths = append(s.auths, r.Header.Get(testHeaderAuth))
		_, _ = io.WriteString(w, `{"ok":true}`)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(raw))
	token := form.Get("refresh_token")
	s.sent = append(s.sent, token)
	chain, ok := s.valid[token]
	if !ok {
		s.refused++
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		return
	}
	delete(s.valid, token)
	s.issued++
	next := fmt.Sprintf("%s-r%d", chain, s.issued)
	s.valid[next] = chain
	_, _ = fmt.Fprintf(w, `{"access_token":"access-%s-%d","expires_in":1,"refresh_token":%q}`, chain, s.issued, next)
}

// rrAdapter builds the backend over api with the user credentials given.
func rrAdapter(t *testing.T, api *rrServer, binding *UserCredentialBinding) (*RESTAdapter, error) {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	return rrLoad(t, srv.URL, binding)
}

// rrLoad builds the backend for the API at baseURL, as every load of the
// backends does.
func rrLoad(t *testing.T, baseURL string, binding *UserCredentialBinding) (*RESTAdapter, error) {
	t.Helper()
	spec, err := dadl.ParseBytes([]byte(rrDADL(baseURL)))
	if err != nil {
		t.Fatalf("parse dadl: %v", err)
	}
	instance := &testCredStore{creds: map[string]string{rrClientID: "client", rrRefresh: "instance-r0"}}
	return NewRESTAdapter(spec, instance, quietLogger(), RESTAdapterOptions{
		AllowPrivateURL: true,
		Scope:           &BackendScope{EntryName: ucBackend, Owners: dadl.NewCredentialOwners(ucBackend)},
		UserCredentials: binding,
	})
}

// rrUserRefresh declares the refresh token as a credential users store.
var rrUserRefresh = UserCredential{Name: rrRefresh, Format: UserCredentialFormatSecret}

// usersWithoutSwap is a store for credentials of users that cannot replace
// a value in place.
type usersWithoutSwap struct{ credentials.UserStore }

// TestRESTAdapter_RotatingRefreshToken_NeedsAStoreThatCanBeWritten is the
// rule of the DADL spec for a runtime whose credential store cannot write:
// the backend is not loaded, and the reason says what to change.
func TestRESTAdapter_RotatingRefreshToken_NeedsAStoreThatCanBeWritten(t *testing.T) {
	tests := []struct {
		name    string
		binding func(t *testing.T) *UserCredentialBinding
		perUser bool
		want    string
	}{
		{
			name:    "the refresh token is a credential of the instance",
			binding: func(*testing.T) *UserCredentialBinding { return nil },
			want:    "List mail_refresh_token under user_credentials",
		},
		{
			name: "users store another credential, not the refresh token",
			binding: func(t *testing.T) *UserCredentialBinding {
				return &UserCredentialBinding{Credentials: []UserCredential{{Name: rrClientID, Format: UserCredentialFormatSecret}}, Store: ucUserStore(t)}
			},
			want: "List mail_refresh_token under user_credentials",
		},
		{
			name: "the store for credentials of users cannot replace a value",
			binding: func(t *testing.T) *UserCredentialBinding {
				return &UserCredentialBinding{Credentials: []UserCredential{rrUserRefresh}, Store: usersWithoutSwap{ucUserStore(t)}}
			},
			perUser: true,
			want:    "cannot replace mail_refresh_token in place",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &rrServer{valid: map[string]string{}}
			adapter, err := rrAdapter(t, api, tt.binding(t))
			var storeErr *RefreshTokenStoreError
			if adapter != nil || !errors.As(err, &storeErr) {
				t.Fatalf("adapter = %v, err = %v, want a RefreshTokenStoreError", adapter, err)
			}
			if storeErr.Backend != ucBackend || storeErr.Credential != rrRefresh || storeErr.PerUser != tt.perUser {
				t.Errorf("error = %+v", storeErr)
			}
			for _, want := range []string{tt.want, "rotates_refresh_token"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("message = %q, want it to contain %q", err.Error(), want)
				}
			}
			if len(api.sent) != 0 {
				t.Errorf("token requests = %v, want none for a backend that is not loaded", api.sent)
			}
		})
	}
}

// TestRESTAdapter_RotatingRefreshToken_EndToEnd runs tool calls of two
// users against an API that accepts each refresh token once: every call
// renews with the token the one before stored, in the slot of its user.
func TestRESTAdapter_RotatingRefreshToken_EndToEnd(t *testing.T) {
	api := &rrServer{valid: map[string]string{}}
	users := ucUserStore(t)
	adapter, err := rrAdapter(t, api, &UserCredentialBinding{Credentials: []UserCredential{rrUserRefresh}, Store: users})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	ctx := context.Background()
	slot := func(user, account string) credentials.UserSlot {
		return credentials.UserSlot{UserID: user, Backend: ucBackend, Account: account, Name: rrRefresh}
	}
	stored := func(user, account string) string {
		t.Helper()
		v, err := users.GetUser(ctx, slot(user, account))
		if err != nil {
			t.Fatalf("stored refresh token of %s: %v", user, err)
		}
		return v
	}
	api.grant(rrAliceFirst, ucAlice)
	api.grant(rrBobFirst, ucBob)
	if err := users.PutUser(ctx, slot(ucAlice, ucAccount), rrAliceFirst); err != nil {
		t.Fatal(err)
	}
	if err := users.PutUser(ctx, slot(ucBob, rrBobAccount), rrBobFirst); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 3; i++ {
		res, err := adapter.Execute(ucCtx(ucAlice), ucToolList, map[string]any{})
		if err != nil || res.IsError {
			t.Fatalf("call %d of alice: %+v, %v", i, res, err)
		}
	}
	if got := stored(ucAlice, ucAccount); got != "alice-r3" {
		t.Errorf("alice's slot = %q, want alice-r3", got)
	}
	if got := stored(ucBob, rrBobAccount); got != rrBobFirst {
		t.Errorf("bob's slot = %q after alice's calls, want it untouched", got)
	}
	res, err := adapter.Execute(ucCtx(ucBob), ucToolList, map[string]any{})
	if err != nil || res.IsError {
		t.Fatalf("call of bob: %+v, %v", res, err)
	}
	if got := stored(ucBob, rrBobAccount); got != "bob-r4" {
		t.Errorf("bob's slot = %q, want bob-r4", got)
	}

	// The check the credentials page runs after a change renews as well,
	// and what it gets is stored like any other.
	if check := adapter.CheckUserCredentials(ucCtx(ucAlice), ucAccount); check.Outcome != UserCheckAccepted {
		t.Errorf("check of alice's account = %+v, want accepted", check)
	}
	if got := stored(ucAlice, ucAccount); got != "alice-r5" {
		t.Errorf("alice's slot after the check = %q, want alice-r5", got)
	}

	api.mu.Lock()
	defer api.mu.Unlock()
	wantSent := []string{rrAliceFirst, "alice-r1", "alice-r2", rrBobFirst, "alice-r3"}
	if !slices.Equal(api.sent, wantSent) || api.refused != 0 {
		t.Errorf("refresh tokens sent = %v (%d refused), want %v and none refused", api.sent, api.refused, wantSent)
	}
	wantAuths := []string{"Bearer access-alice-1", "Bearer access-alice-2", "Bearer access-alice-3", "Bearer access-bob-4", "Bearer access-alice-5"}
	if !slices.Equal(api.auths, wantAuths) {
		t.Errorf("Authorization of the API requests = %v, want %v", api.auths, wantAuths)
	}
}

// TestRESTAdapter_RotatingRefreshToken_FailedWriteAcrossLoads is the
// fail-closed rule seen from a tool call, across a load of the backends: a
// new refresh token that cannot be stored ends the call as an error result
// with a code of its own, a backend loaded afterwards sends no token request
// with the replaced refresh token either, and once the store can be written
// the calls go on with the token the API issued.
func TestRESTAdapter_RotatingRefreshToken_FailedWriteAcrossLoads(t *testing.T) {
	api := &rrServer{valid: map[string]string{}}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	users, err := credentials.NewFileUserStore(dir, bytes.Repeat([]byte{5}, credentials.UserCredentialsKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	binding := &UserCredentialBinding{Credentials: []UserCredential{rrUserRefresh}, Store: users, EnrollURL: ucEnrollURL}
	load := func() *RESTAdapter {
		t.Helper()
		adapter, err := rrLoad(t, srv.URL, binding)
		if err != nil {
			t.Fatalf("new adapter: %v", err)
		}
		return adapter
	}
	ctx := context.Background()
	slot := credentials.UserSlot{UserID: ucAlice, Backend: ucBackend, Account: ucAccount, Name: rrRefresh}
	api.grant(rrAliceFirst, ucAlice)
	if err := users.PutUser(ctx, slot, rrAliceFirst); err != nil {
		t.Fatal(err)
	}

	// A directory stands where the store's file belongs: no write succeeds.
	file := filepath.Join(dir, "user-credentials.json")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(file, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}

	superseded := func(adapter *RESTAdapter) {
		t.Helper()
		res, err := adapter.Execute(ucCtx(ucAlice), ucToolList, map[string]any{})
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("result %+v, err %v; want an error result", res, err)
		}
		if code := res.Metadata[metadataKeyErrorCode]; code != "user_credential_"+credentials.UserCredentialSuperseded {
			t.Errorf("error code = %v", code)
		}
		text := ucText(res)
		for _, leaked := range []string{"alice-r", "in-the-way", "user-credentials.json"} {
			if strings.Contains(text, leaked) {
				t.Errorf("the result carries %q: %s", leaked, text)
			}
		}
		if !strings.Contains(text, ucEnrollURL) {
			t.Errorf("the result does not name the page: %s", text)
		}
	}
	first := load()
	superseded(first)
	second := load()
	superseded(second)
	if check := second.CheckUserCredentials(ucCtx(ucAlice), ucAccount); check.Outcome != UserCheckUnknown || !strings.Contains(check.Detail, "could not be stored") {
		t.Errorf("check while the refresh token is not stored = %+v, want an undecided check that says so", check)
	}
	api.mu.Lock()
	sent, auths := slices.Clone(api.sent), len(api.auths)
	api.mu.Unlock()
	if !slices.Equal(sent, []string{rrAliceFirst}) || auths != 0 {
		t.Fatalf("refresh tokens sent = %v, API requests = %d; want one token request and no request to the API", sent, auths)
	}

	if err := os.RemoveAll(file); err != nil {
		t.Fatal(err)
	}
	res, err := second.Execute(ucCtx(ucAlice), ucToolList, map[string]any{})
	if err != nil || res.IsError {
		t.Fatalf("call once the store can be written: %+v, %v", res, err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if want := []string{rrAliceFirst, "alice-r1"}; !slices.Equal(api.sent, want) || api.refused != 0 {
		t.Errorf("refresh tokens sent = %v (%d refused), want %v and none refused", api.sent, api.refused, want)
	}
}
