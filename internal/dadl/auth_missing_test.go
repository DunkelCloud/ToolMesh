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

package dadl

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	mcToken    = "api_token"
	mcUser     = "api_user"
	mcPassword = "api_password"
	mcScope    = "api_scope"
)

// TestRestAuth_MissingCredentials pins which credentials the loader reports
// as not set: the ones a call would go out without.
func TestRestAuth_MissingCredentials(t *testing.T) {
	ref := func(name string) string { return credentialPrefix + name }
	session := AuthConfig{Type: authTypeSession, Login: &SessionLogin{
		Method:   http.MethodPost,
		Path:     formsLogin,
		Body:     map[string]any{puBodyField: ref(mcUser), loScopeField: ref(mcScope)},
		Optional: []string{loScopeField},
	}}
	cases := []struct {
		name   string
		auth   AuthConfig
		values map[string]string
		want   []string
	}{
		{"bearer not set", AuthConfig{Type: authTypeBearer, Credential: mcToken}, nil, []string{mcToken}},
		{"bearer set", AuthConfig{Type: authTypeBearer, Credential: mcToken}, map[string]string{mcToken: "t"}, nil},
		{"apikey not set", AuthConfig{Type: authTypeAPIKey, Credential: mcToken}, nil, []string{mcToken}},
		{
			"basic without the password",
			AuthConfig{Type: authTypeBasic, UsernameCredential: mcUser, PasswordCredential: mcPassword},
			map[string]string{mcUser: "u"},
			[]string{mcPassword},
		},
		{
			"basic with both",
			AuthConfig{Type: authTypeBasic, UsernameCredential: mcUser, PasswordCredential: mcPassword},
			map[string]string{mcUser: "u", mcPassword: "p"},
			nil,
		},
		{"no-secret placeholder", AuthConfig{Type: authTypeBearer, Credential: NoCredential}, nil, nil},
		{"no auth", AuthConfig{}, nil, nil},
		{"session login: the optional field is not missing", session, nil, []string{mcUser}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			auth := NewRestAuth(c.auth, "", &realMockCreds{creds: c.values}, newQuietLogger())
			if got := auth.MissingCredentials(context.Background()); !slices.Equal(got, c.want) {
				t.Errorf("MissingCredentials = %v, want %v", got, c.want)
			}
		})
	}
}

// A store that fails for another reason than a missing value does not make
// the credential missing: the call reports that failure itself.
func TestRestAuth_MissingCredentials_StoreError(t *testing.T) {
	creds := &errMockCredsSelective{errFor: mcToken, err: errors.New("vault unreachable")}
	auth := NewRestAuth(AuthConfig{Type: authTypeBearer, Credential: mcToken}, "", creds, newQuietLogger())
	if got := auth.MissingCredentials(context.Background()); len(got) != 0 {
		t.Errorf("MissingCredentials = %v, want none for a store error", got)
	}
}

// A backend that authenticates as the calling user reports nothing: its
// calls are refused with an error naming the credential instead of going
// out without it.
func TestRestAuth_MissingCredentials_PerUser(t *testing.T) {
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, &realMockCreds{}, newQuietLogger())
	auth.SetPerUser("bucket", sigV4UserAccounts{})
	if got := auth.MissingCredentials(context.Background()); len(got) != 0 {
		t.Errorf("MissingCredentials = %v, want none for a per-user backend", got)
	}
}

// A credential outside the backend's scope is refused at load already; the
// scoped store answers it with no ErrCredentialNotFound, so it is not
// reported as missing here.
func TestRestAuth_MissingCredentials_Scoped(t *testing.T) {
	scope, err := NewCredentialScope("api", nil, nil, NewCredentialOwners("api"))
	if err != nil {
		t.Fatal(err)
	}
	auth := NewRestAuth(AuthConfig{Type: authTypeBearer, Credential: mcToken}, "", &realMockCreds{}, newQuietLogger())
	auth.SetScope(scope, nil)
	if got := auth.MissingCredentials(context.Background()); !slices.Equal(got, []string{mcToken}) {
		t.Errorf("MissingCredentials = %v, want [%s]: the name is in the entry's namespace", got, mcToken)
	}

	other := NewRestAuth(AuthConfig{Type: authTypeBearer, Credential: "other_token"}, "", &realMockCreds{}, newQuietLogger())
	other.SetScope(scope, nil)
	if got := other.MissingCredentials(context.Background()); len(got) != 0 {
		t.Errorf("MissingCredentials = %v, want none for a name outside the scope", got)
	}
}

// TestRestAuth_CredentialStates pins what a report about the installation
// says of each credential: set, missing, optional, or unknown because the
// store fails.
func TestRestAuth_CredentialStates(t *testing.T) {
	const mcLoginBody = "auth.login.body"
	session := AuthConfig{Type: authTypeSession, Login: &SessionLogin{
		Method:   http.MethodPost,
		Path:     formsLogin,
		Body:     map[string]any{puBodyField: credentialPrefix + mcUser, loScopeField: credentialPrefix + mcScope},
		Optional: []string{loScopeField},
	}}
	auth := NewRestAuth(session, "", &realMockCreds{creds: map[string]string{mcUser: "u"}}, newQuietLogger())
	got := auth.CredentialStates(t.Context())
	slices.SortFunc(got, func(a, b CredentialState) int { return strings.Compare(a.Name, b.Name) })
	want := []CredentialState{
		{Name: mcScope, Field: mcLoginBody, Optional: true, Missing: true},
		{Name: mcUser, Field: mcLoginBody, Set: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("states = %+v, want %+v", got, want)
	}

	broken := &errMockCredsSelective{errFor: mcToken, err: errors.New("vault unreachable")}
	auth = NewRestAuth(AuthConfig{Type: authTypeBearer, Credential: mcToken}, "", broken, newQuietLogger())
	if got := auth.CredentialStates(t.Context()); !slices.Equal(got, []CredentialState{{Name: mcToken, Field: "auth.credential"}}) {
		t.Errorf("states with a store that fails = %+v, want neither set nor missing", got)
	}

	auth = NewRestAuth(sigV4AuthConfig(), svBucketHost, &realMockCreds{}, newQuietLogger())
	auth.SetPerUser("bucket", sigV4UserAccounts{})
	for _, state := range auth.CredentialStates(t.Context()) {
		if perUser := (sigV4UserAccounts{}).PerUser(state.Name); state.PerUser != perUser || state.Missing == perUser || state.Set {
			t.Errorf("state = %+v, want per user: %v, and nothing set", state, perUser)
		}
	}
}
