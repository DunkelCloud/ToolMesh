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

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

const (
	mcToken    = "api_token"
	mcUser     = "api_user"
	mcPassword = "api_password"
	mcScope    = "api_scope"

	mcClientID     = "books_client_id"
	mcClientSecret = "books_client_secret" //nolint:gosec // the name of a credential, not its value
	mcRefresh      = "books_refresh_token"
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
		{
			"sigv4 with long-term keys, which have no session token",
			sigV4AuthConfig(),
			map[string]string{svAccessKeyName: "a", svSecretKeyName: "s"},
			nil,
		},
		{
			"sigv4 with temporary keys of AWS, which are valid with their session token only",
			sigV4AuthConfig(),
			map[string]string{svAccessKeyName: "ASIAEXAMPLEKEYID", svSecretKeyName: "s"},
			[]string{svTokenName},
		},
		{"sigv4 without its keys", sigV4AuthConfig(), nil, []string{svAccessKeyName, svSecretKeyName}},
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

// mcUserNames declares the names it holds as credentials of users.
type mcUserNames []string

func (n mcUserNames) PerUser(name string) bool { return slices.Contains(n, name) }

func (mcUserNames) ResolveAccount(context.Context, credentials.TenantInfo) (string, error) {
	return "", nil
}

func (mcUserNames) JSONValue(string) bool { return false }

// A backend that authenticates as the calling user reports the credentials
// that stay with the instance, and not the ones every user stores: those are
// not the operator's to set.
func TestRestAuth_MissingCredentials_PerUser(t *testing.T) {
	oauth := AuthConfig{ //nolint:gosec // names of credentials, not values
		Type: authTypeOAuth2, Flow: oauth2FlowRefreshToken, TokenURL: "https://auth.example.com/token",
		ClientIDCredential: mcClientID, ClientSecretCredential: mcClientSecret, RefreshTokenCredential: mcRefresh,
	}
	cases := []struct {
		name   string
		auth   AuthConfig
		users  mcUserNames
		values map[string]string
		want   []string
	}{
		{"every key of the users", sigV4AuthConfig(), mcUserNames{svAccessKeyName, svSecretKeyName}, nil, nil},
		{"client of the instance not set", oauth, mcUserNames{mcRefresh}, nil, []string{mcClientID, mcClientSecret}},
		{"client of the instance set", oauth, mcUserNames{mcRefresh}, map[string]string{mcClientID: "i", mcClientSecret: "s"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			auth := NewRestAuth(c.auth, svBucketHost, &realMockCreds{creds: c.values}, newQuietLogger())
			auth.SetPerUser("books", c.users)
			if got := auth.MissingCredentials(context.Background()); !slices.Equal(got, c.want) {
				t.Errorf("MissingCredentials = %v, want %v", got, c.want)
			}
		})
	}
}

// A call of a per-user backend whose OAuth2 client is not set is refused
// with an error that names the credential to set, whichever of them it is.
func TestRestAuth_OAuth2_UnsetCredentialIsNamed(t *testing.T) {
	cases := []struct {
		name   string
		flow   string
		values map[string]string
		want   string
	}{
		{"client id", oauth2FlowRefreshToken, nil, mcClientID},
		{"client secret", oauth2FlowRefreshToken, map[string]string{mcClientID: "i", mcRefresh: "r"}, mcClientSecret},
		{"refresh token", oauth2FlowAuthorizationCode, map[string]string{mcClientID: "i"}, mcRefresh},
		{"client secret of client_credentials", oauth2FlowClientCredentials, map[string]string{mcClientID: "i"}, mcClientSecret},
		{"service account", oauth2FlowJWTBearer, nil, mcToken},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := AuthConfig{ //nolint:gosec // names of credentials, not values
				Type: authTypeOAuth2, Flow: c.flow, TokenURL: "https://auth.example.com/token",
				ClientIDCredential: mcClientID, ClientSecretCredential: mcClientSecret,
				RefreshTokenCredential: mcRefresh, ServiceAccountCredential: mcToken,
			}
			auth := NewRestAuth(cfg, "https://api.example.com", &realMockCreds{creds: c.values}, newQuietLogger())
			auth.SetPerUser("books", mcUserNames{mcClientID, mcClientSecret, mcRefresh, mcToken})
			ctx := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: testUserAlice, Authenticated: true})
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			err = auth.InjectAuth(ctx, req)
			if err == nil || !strings.Contains(err.Error(), `credential "`+c.want+`" is not set`) {
				t.Errorf("err = %v, want it to name %s", err, c.want)
			}
		})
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

	// Long-term keys of AWS have no session token, temporary ones are valid
	// with it only.
	for accessKey, optional := range map[string]bool{"a": true, "ASIAEXAMPLEKEYID": false} {
		creds := &realMockCreds{creds: map[string]string{svAccessKeyName: accessKey, svSecretKeyName: "s"}}
		auth = NewRestAuth(sigV4AuthConfig(), svBucketHost, creds, newQuietLogger())
		got := auth.CredentialStates(t.Context())
		if last := got[len(got)-1]; last.Name != svTokenName || !last.Missing || last.Optional != optional {
			t.Errorf("access key %q: state = %+v, want the session token missing, optional: %v", accessKey, last, optional)
		}
	}

	auth = NewRestAuth(sigV4AuthConfig(), svBucketHost, &realMockCreds{}, newQuietLogger())
	auth.SetPerUser("bucket", sigV4UserAccounts{})
	for _, state := range auth.CredentialStates(t.Context()) {
		if perUser := (sigV4UserAccounts{}).PerUser(state.Name); state.PerUser != perUser || state.Missing == perUser || state.Set {
			t.Errorf("state = %+v, want per user: %v, and nothing set", state, perUser)
		}
	}
}
