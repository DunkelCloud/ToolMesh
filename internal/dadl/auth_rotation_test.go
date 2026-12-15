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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// Fixtures of the refresh token rotation tests.
const (
	rtRefresh    = "mail_refresh_token"
	rtClientID   = "mail_client_id"
	rtAliceChain = "alice"
	rtBobChain   = "bob"
	rtFreshChain = "fresh"
	rtAliceFirst = rtAliceChain + "-r0"
	rtBobFirst   = rtBobChain + "-r0"
	rtFreshFirst = rtFreshChain + "-r0"
	rtLong       = 3600 // expires_in of an access token that is reused
	rtShort      = 1    // expires_in below refresh_before_expiry: every call renews
	// rtStoreFile is the file of the store for credentials of users in its
	// data directory.
	rtStoreFile = "user-credentials.json"
)

// rtPage is an answer of something in front of the API.
type rtPage struct{ contentType, body string }

// rtToken is the refresh token the API issues with its n-th answer, for a
// request of chain.
func rtToken(chain string, n int) string {
	return fmt.Sprintf("%s-r%d", chain, n)
}

// rotatingAPI is a token endpoint that issues a new refresh token with
// every request and accepts each refresh token once, as an API with refresh
// token rotation does. A refresh token belongs to a chain; the access
// tokens name the chain and count the requests.
type rotatingAPI struct {
	srv *httptest.Server

	mu        sync.Mutex
	valid     map[string]string // refresh token → chain
	issued    int
	sent      []string // the refresh token of every request, in order
	refused   int
	expiresIn int
	accepts   []string // the Accept header of every request, in order
	keep      bool     // answer without a new refresh token
	status    int      // status of an accepted request, 200 when 0
	textual   bool     // answer with expires_in as a string
	form      bool     // answer with a form instead of JSON
	refusal   string   // refuse every request with this body, taking none
	// page, when set, answers every request with status 200 in place of the
	// API, which does not get the request: a Content-Type and a body in
	// which %s stands for the request's own body.
	page    *rtPage
	hold    chan struct{} // a request waits until it is closed
	entered chan struct{} // gets a value when a request has arrived
}

func newRotatingAPI(t *testing.T, expiresIn int) *rotatingAPI {
	t.Helper()
	api := &rotatingAPI{valid: map[string]string{}, expiresIn: expiresIn, entered: make(chan struct{}, 64)}
	api.srv = httptest.NewServer(api)
	t.Cleanup(api.srv.Close)
	return api
}

// grant makes token a refresh token the API accepts, the first of chain.
func (api *rotatingAPI) grant(token, chain string) {
	api.mu.Lock()
	defer api.mu.Unlock()
	api.valid[token] = chain
}

// holdRequests makes requests wait from now on; the returned function lets
// them go. A test that ends early lets them go as well: the server does not
// close while a request waits.
func (api *rotatingAPI) holdRequests(t *testing.T) (release func()) {
	t.Helper()
	hold := make(chan struct{})
	api.mu.Lock()
	api.hold = hold
	api.mu.Unlock()
	var once sync.Once
	release = func() {
		once.Do(func() {
			api.mu.Lock()
			api.hold = nil
			api.mu.Unlock()
			close(hold)
		})
	}
	t.Cleanup(release)
	return release
}

// awaitRequest waits until a token request has arrived.
func (api *rotatingAPI) awaitRequest(t *testing.T) {
	t.Helper()
	select {
	case <-api.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no token request arrived")
	}
}

func (api *rotatingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(raw))
	token := form.Get("refresh_token")

	api.mu.Lock()
	api.sent = append(api.sent, token)
	api.accepts = append(api.accepts, r.Header.Get("Accept"))
	hold := api.hold
	api.mu.Unlock()
	api.entered <- struct{}{}
	if hold != nil {
		<-hold
	}

	api.mu.Lock()
	defer api.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if api.page != nil {
		w.Header().Set("Content-Type", api.page.contentType)
		_, _ = io.WriteString(w, strings.ReplaceAll(api.page.body, "%s", string(raw)))
		return
	}
	chain, ok := api.valid[token]
	if !ok || api.refusal != "" || form.Get("grant_type") != oauth2FlowRefreshToken {
		api.refused++
		w.WriteHeader(http.StatusBadRequest)
		answer := `{"error":"invalid_grant"}`
		if api.refusal != "" {
			answer = api.refusal
		}
		_, _ = io.WriteString(w, answer)
		return
	}
	api.issued++
	if api.keep {
		_, _ = fmt.Fprintf(w, `{"access_token":"access-%s-%d","expires_in":%d}`, chain, api.issued, api.expiresIn)
		return
	}
	delete(api.valid, token)
	next := rtToken(chain, api.issued)
	api.valid[next] = chain
	if api.status != 0 {
		w.WriteHeader(api.status)
	}
	if api.form {
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
		_, _ = fmt.Fprintf(w, "access_token=access-%s-%d&expires_in=%d&refresh_token=%s", chain, api.issued, api.expiresIn, url.QueryEscape(next))
		return
	}
	expires := fmt.Sprint(api.expiresIn)
	if api.textual {
		expires = `"` + expires + `"`
	}
	_, _ = fmt.Fprintf(w, `{"access_token":"access-%s-%d","expires_in":%s,"refresh_token":%q}`, chain, api.issued, expires, next)
}

// answer changes how the API answers accepted requests from now on.
func (api *rotatingAPI) answer(change func(api *rotatingAPI)) {
	api.mu.Lock()
	defer api.mu.Unlock()
	change(api)
}

// requests returns the refresh tokens sent so far and how many requests
// were refused.
func (api *rotatingAPI) requests() (sent []string, refused int) {
	api.mu.Lock()
	defer api.mu.Unlock()
	return slices.Clone(api.sent), api.refused
}

// rtFixture is an oauth2 backend whose users store the refresh token, at a
// token endpoint that rotates it.
type rtFixture struct {
	api      *rotatingAPI
	auth     *RestAuth
	users    *credentials.FileUserStore
	scoped   *credentials.UserScopedStore
	dir      string
	declared bool
	logger   *slog.Logger
}

// newRTFixture builds the fixture. With declared false the DADL does not
// declare rotates_refresh_token and no store takes a new refresh token.
func newRTFixture(t *testing.T, expiresIn int, declared bool, logger *slog.Logger) *rtFixture {
	t.Helper()
	f := &rtFixture{api: newRotatingAPI(t, expiresIn), dir: t.TempDir(), declared: declared, logger: logger}
	users, err := credentials.NewFileUserStore(f.dir, bytes.Repeat([]byte{7}, credentials.UserCredentialsKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	f.users = users
	f.scoped = credentials.NewUserScopedStore(mapCreds{rtClientID: puClient}, users, puBackend, []string{rtRefresh}, "")
	f.auth = f.newAuth()
	return f
}

// newAuth returns another RestAuth of the backend over the same store, as
// every load of the backends builds one.
func (f *rtFixture) newAuth() *RestAuth {
	a := NewRestAuth(AuthConfig{
		Type:                   authTypeOAuth2,
		Flow:                   oauth2FlowRefreshToken,
		TokenURL:               f.api.srv.URL + puTokenPath,
		ClientIDCredential:     rtClientID,
		RefreshTokenCredential: rtRefresh,
		RotatesRefreshToken:    f.declared,
	}, f.api.srv.URL, f.scoped, f.logger)
	a.SetPerUser(puBackend, f.scoped)
	if f.declared {
		a.SetRefreshTokenStore(f.scoped)
	}
	return a
}

// breakStore makes every write of the store fail until the returned
// function is called: a directory stands where its file belongs.
func (f *rtFixture) breakStore(t *testing.T) (repair func()) {
	t.Helper()
	path := filepath.Join(f.dir, rtStoreFile)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

func rtSlot(user, account string) credentials.UserSlot {
	return credentials.UserSlot{UserID: user, Backend: puBackend, Account: account, Name: rtRefresh}
}

// enroll stores token as the refresh token of the user's account and makes
// the API accept it as the first of chain.
func (f *rtFixture) enroll(t *testing.T, user, account, token, chain string) {
	t.Helper()
	f.api.grant(token, chain)
	if err := f.users.PutUser(context.Background(), rtSlot(user, account), token); err != nil {
		t.Fatal(err)
	}
}

// stored returns the refresh token the store holds for the user's account.
func (f *rtFixture) stored(t *testing.T, user, account string) string {
	t.Helper()
	v, err := f.users.GetUser(context.Background(), rtSlot(user, account))
	if err != nil {
		t.Fatalf("stored refresh token of %s/%s: %v", user, account, err)
	}
	return v
}

// call runs InjectAuth for the user and returns the Authorization header.
func (f *rtFixture) call(user, account string) (string, error) {
	return f.callWith(f.auth, puCtx(user, account))
}

// callWith runs InjectAuth of a for the call in ctx and returns the
// Authorization header.
func (f *rtFixture) callWith(a *RestAuth, ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.api.srv.URL+puDataPath, http.NoBody)
	if err != nil {
		return "", err
	}
	err = a.InjectAuth(ctx, req)
	return req.Header.Get(headerAuthorization), err
}

// wantSent checks which refresh tokens reached the API, in order, and how
// many of the requests it refused.
func (f *rtFixture) wantSent(t *testing.T, refused int, want ...string) {
	t.Helper()
	sent, got := f.api.requests()
	if !slices.Equal(sent, want) || got != refused {
		t.Errorf("refresh tokens sent = %v (%d refused), want %v (%d refused)", sent, got, want, refused)
	}
}

// wantSuperseded checks the error of a call whose new refresh token is not
// stored: it says so, carries neither a token nor the store's own text, and
// the request has no Authorization.
func wantSuperseded(t *testing.T, header string, err error) {
	t.Helper()
	puUserErr(t, err, credentials.UserCredentialSuperseded)
	if header != "" {
		t.Fatalf("the request carries %q although the refresh token is not stored", header)
	}
	for _, leaked := range []string{"alice-r", "bob-r", rtStoreFile, "in-the-way"} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("the error carries %q: %v", leaked, err)
		}
	}
}

// mustCall is call for a call that has to succeed with the access token
// want.
func (f *rtFixture) mustCall(t *testing.T, user, account, want string) {
	t.Helper()
	got, err := f.call(user, account)
	if err != nil || got != "Bearer "+want {
		t.Fatalf("%s: Authorization = %q, %v, want %q", user, got, err, "Bearer "+want)
	}
}

// TestRestAuth_RotatingRefreshToken_RenewsInARow is the reason for the
// feature: against an API that accepts each refresh token once, several
// renewals in a row succeed, because each one sends the token the one
// before stored. An answer without a new refresh token keeps the stored
// one.
func TestRestAuth_RotatingRefreshToken_RenewsInARow(t *testing.T) {
	f := newRTFixture(t, rtShort, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)

	for i := 1; i <= 4; i++ {
		f.mustCall(t, puAlice, "", fmt.Sprintf("access-alice-%d", i))
		if got, want := f.stored(t, puAlice, puAccount), rtToken(rtAliceChain, i); got != want {
			t.Fatalf("after renewal %d the store holds %q, want %q", i, got, want)
		}
	}
	f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1), rtToken(rtAliceChain, 2), rtToken(rtAliceChain, 3))

	f.api.answer(func(api *rotatingAPI) { api.keep = true })
	f.mustCall(t, puAlice, "", "access-alice-5")
	f.mustCall(t, puAlice, "", "access-alice-6")
	if got := f.stored(t, puAlice, puAccount); got != rtToken(rtAliceChain, 4) {
		t.Errorf("after answers without a refresh token the store holds %q, want the one stored before", got)
	}
	if _, refused := f.api.requests(); refused != 0 {
		t.Errorf("%d token requests refused, want none", refused)
	}
}

// TestRestAuth_RotatingRefreshToken_SlotOfTheCaller pins where a new
// refresh token goes: into the slot of the user and account the call was
// made for, and into no other.
func TestRestAuth_RotatingRefreshToken_SlotOfTheCaller(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	const officeFirst = "office-r0"
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	f.enroll(t, puAlice, puSecond, officeFirst, "office")
	f.enroll(t, puBob, puBobAcct, rtBobFirst, rtBobChain)

	f.mustCall(t, puBob, "", "access-bob-1")
	if got := f.stored(t, puBob, puBobAcct); got != rtToken(rtBobChain, 1) {
		t.Errorf("bob's slot = %q, want the token of his renewal", got)
	}
	if got := f.stored(t, puAlice, puAccount); got != rtAliceFirst {
		t.Errorf("alice's slot = %q after bob's call, want it untouched", got)
	}

	f.mustCall(t, puAlice, puAccount, "access-alice-2")
	if got := f.stored(t, puAlice, puAccount); got != rtToken(rtAliceChain, 2) {
		t.Errorf("alice's slot = %q, want the token of her renewal", got)
	}
	if got := f.stored(t, puAlice, puSecond); got != officeFirst {
		t.Errorf("alice's second account = %q after a call with the first, want it untouched", got)
	}
	if got := f.stored(t, puBob, puBobAcct); got != rtToken(rtBobChain, 1) {
		t.Errorf("bob's slot = %q after alice's call, want it unchanged", got)
	}
}

// TestRestAuth_RotatingRefreshToken_StoreFails is the fail-closed rule: a
// new refresh token that cannot be stored fails the call, and no further
// request goes out with the stored one, which the API no longer accepts.
// Once the store takes the token, calls work again without the user doing
// anything.
func TestRestAuth_RotatingRefreshToken_StoreFails(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	repair := f.breakStore(t)

	for range 3 {
		header, err := f.call(puAlice, "")
		wantSuperseded(t, header, err)
	}
	f.wantSent(t, 0, rtAliceFirst)

	repair()
	f.mustCall(t, puAlice, "", "access-alice-2")
	if got := f.stored(t, puAlice, puAccount); got != rtToken(rtAliceChain, 2) {
		t.Errorf("the store holds %q, want the token of the renewal after the repair", got)
	}
	f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1))
}

// TestRestAuth_RotatingRefreshToken_StoreFailsForOneAccount pins that a
// refresh token the store did not take belongs to its account: the calls of
// another account neither use it nor make the store forget it.
func TestRestAuth_RotatingRefreshToken_StoreFailsForOneAccount(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	f.enroll(t, puBob, puBobAcct, rtBobFirst, rtBobChain)
	repair := f.breakStore(t)
	header, err := f.call(puAlice, "")
	wantSuperseded(t, header, err)
	header, err = f.call(puBob, "")
	wantSuperseded(t, header, err)

	repair()
	f.mustCall(t, puBob, "", "access-bob-3")
	f.mustCall(t, puAlice, "", "access-alice-4")
	f.wantSent(t, 0, rtAliceFirst, rtBobFirst, rtToken(rtBobChain, 2), rtToken(rtAliceChain, 1))
}

// TestRestAuth_RotatingRefreshToken_StoreFailsAcrossLoads pins that the
// rule holds when the backends are loaded again, which builds a new
// RestAuth: the store, not the RestAuth, knows that the stored refresh
// token is replaced, so the new one sends no request with it either.
func TestRestAuth_RotatingRefreshToken_StoreFailsAcrossLoads(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	repair := f.breakStore(t)
	header, err := f.call(puAlice, "")
	wantSuperseded(t, header, err)

	reloaded := f.newAuth()
	header, err = f.callWith(reloaded, puCtx(puAlice, ""))
	wantSuperseded(t, header, err)
	f.wantSent(t, 0, rtAliceFirst)

	repair()
	if header, err := f.callWith(reloaded, puCtx(puAlice, "")); err != nil || header != "Bearer access-alice-2" {
		t.Fatalf("after the repair: Authorization = %q, %v", header, err)
	}
	f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1))
}

// TestRestAuth_RotatingRefreshToken_StoreFailsThenTheUserStoresAnew pins
// the other way out of a failed write: the user stores a refresh token
// anew. That one counts, and the one that was never stored is not used.
func TestRestAuth_RotatingRefreshToken_StoreFailsThenTheUserStoresAnew(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	repair := f.breakStore(t)
	header, err := f.call(puAlice, "")
	wantSuperseded(t, header, err)

	repair()
	f.enroll(t, puAlice, puAccount, rtFreshFirst, rtFreshChain)
	f.auth.ForgetAccount(puAlice, puAccount)
	f.mustCall(t, puAlice, "", "access-fresh-2")
	f.wantSent(t, 0, rtAliceFirst, rtFreshFirst)
}

// TestRestAuth_RotatingRefreshToken_OneRequestForParallelCalls pins the
// serialization: calls that arrive together for one account cause one
// token request, so a refresh token is never sent twice.
func TestRestAuth_RotatingRefreshToken_OneRequestForParallelCalls(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	release := f.api.holdRequests(t)

	const callers = 20
	headers := make([]string, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			headers[i], errs[i] = f.call(puAlice, "")
		}()
	}
	f.api.awaitRequest(t)
	// The others have time to send a request of their own, if they would.
	time.Sleep(100 * time.Millisecond)
	release()
	wg.Wait()

	for i := range callers {
		if errs[i] != nil || headers[i] != "Bearer access-alice-1" {
			t.Errorf("caller %d: Authorization = %q, %v", i, headers[i], errs[i])
		}
	}
	f.wantSent(t, 0, rtAliceFirst)
	if got := f.stored(t, puAlice, puAccount); got != rtToken(rtAliceChain, 1) {
		t.Errorf("the store holds %q, want the token of the one renewal", got)
	}
}

// rtSecondCallWaits runs a call of alice with first, and while its token
// request is at the API a call with second, after between. The second call
// must wait for the first and then send the refresh token the first one
// stored: each refresh token reaches the API once.
func rtSecondCallWaits(t *testing.T, f *rtFixture, first, second *RestAuth, between func()) {
	t.Helper()
	release := f.api.holdRequests(t)
	firstDone := make(chan error, 1)
	go func() {
		_, err := f.callWith(first, puCtx(puAlice, ""))
		firstDone <- err
	}()
	f.api.awaitRequest(t)
	between()
	secondDone := make(chan error, 1)
	go func() {
		_, err := f.callWith(second, puCtx(puAlice, ""))
		secondDone <- err
	}()
	select {
	case <-f.api.entered:
		t.Fatal("a second token request went out while the first was running")
	case err := <-secondDone:
		t.Fatalf("the second call ended while the first token request was running: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	release()
	if err := <-firstDone; err != nil {
		t.Errorf("first call: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Errorf("second call: %v", err)
	}
	f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1))
}

// TestRestAuth_RotatingRefreshToken_ForgetWaitsForTheRenewal pins that the
// serialization does not hang on the token state: after ForgetAccount, as
// the credentials page calls it, a call gets a new state and still waits
// for the token request that is running.
func TestRestAuth_RotatingRefreshToken_ForgetWaitsForTheRenewal(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	rtSecondCallWaits(t, f, f.auth, f.auth, func() { f.auth.ForgetAccount(puAlice, puAccount) })
}

// TestRestAuth_RotatingRefreshToken_LoadsShareTheLock pins the same across
// two RestAuths over one store, as they exist side by side while the
// backends are loaded again and calls of the earlier load still run.
func TestRestAuth_RotatingRefreshToken_LoadsShareTheLock(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	rtSecondCallWaits(t, f, f.auth, f.newAuth(), func() {})
}

// TestRestAuth_RotatingRefreshToken_WaiterLeavesWithItsDeadline pins that
// only the caller whose token request is at the API is held until the
// answer: one that waits for it, here of another load of the backends,
// gives up with its own deadline and sends nothing.
func TestRestAuth_RotatingRefreshToken_WaiterLeavesWithItsDeadline(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	release := f.api.holdRequests(t)
	first := make(chan error, 1)
	go func() {
		_, err := f.call(puAlice, "")
		first <- err
	}()
	f.api.awaitRequest(t)

	ctx, cancel := context.WithTimeout(puCtx(puAlice, ""), 50*time.Millisecond)
	defer cancel()
	waiter := make(chan error, 1)
	go func() {
		_, err := f.callWith(f.newAuth(), ctx)
		waiter <- err
	}()
	select {
	case err := <-waiter:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("waiting caller: err = %v, want its deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the waiting caller did not leave with its deadline")
	}
	release()
	if err := <-first; err != nil {
		t.Errorf("first call: %v", err)
	}
	f.wantSent(t, 0, rtAliceFirst)
}

// TestRestAuth_RotatingRefreshToken_CallerGivesUp pins that a token request
// outlives its caller. The API replaces the refresh token when it takes the
// request; if the answer were dropped because the caller stopped waiting,
// the new one would be lost and the old one sent again.
func TestRestAuth_RotatingRefreshToken_CallerGivesUp(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	release := f.api.holdRequests(t)

	ctx, cancel := context.WithCancel(puCtx(puAlice, ""))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := f.callWith(f.auth, ctx)
		done <- err
	}()
	f.api.awaitRequest(t)
	cancel()
	select {
	case err := <-done:
		t.Fatalf("the call ended while its token request was at the API: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	<-done

	if got := f.stored(t, puAlice, puAccount); got != rtToken(rtAliceChain, 1) {
		t.Fatalf("the store holds %q, want the refresh token of the answer", got)
	}
	// The next call needs no token request, and a later one sends the
	// stored token.
	f.mustCall(t, puAlice, "", "access-alice-1")
	if err := f.auth.HandleUnauthorized(puCtx(puAlice, "")); err != nil {
		t.Fatal(err)
	}
	f.mustCall(t, puAlice, "", "access-alice-2")
	f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1))
}

// TestRestAuth_RotatingRefreshToken_NotSentForACallerThatGaveUp pins the
// other side: a call that has ended before its token request is sent sends
// none.
func TestRestAuth_RotatingRefreshToken_NotSentForACallerThatGaveUp(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	ctx, cancel := context.WithCancel(puCtx(puAlice, ""))
	cancel()
	for range 20 {
		if header, err := f.callWith(f.auth, ctx); !errors.Is(err, context.Canceled) || header != "" {
			t.Fatalf("Authorization = %q, err = %v, want the context's error", header, err)
		}
	}
	f.wantSent(t, 0)
}

// TestRestAuth_RotatingRefreshToken_ChangeOfTheAccount covers a change of
// the account on the credentials page around a renewal. The page stores
// what the user entered, checks it with a call, and puts the earlier state
// back when the API refuses it.
func TestRestAuth_RotatingRefreshToken_ChangeOfTheAccount(t *testing.T) {
	ctx := context.Background()
	// save stores value as the page does and returns the earlier state.
	save := func(t *testing.T, f *rtFixture, value string) credentials.UserSnapshot {
		t.Helper()
		before, err := f.users.ChangeUser(ctx, credentials.UserChange{Put: map[credentials.UserSlot]string{rtSlot(puAlice, puAccount): value}})
		if err != nil {
			t.Fatal(err)
		}
		f.auth.ForgetAccount(puAlice, puAccount)
		return before
	}
	undo := func(t *testing.T, f *rtFixture, before credentials.UserSnapshot) {
		t.Helper()
		if err := f.users.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		f.auth.ForgetAccount(puAlice, puAccount)
	}
	// renewing starts a call of alice and returns once its token request is
	// at the API; the returned function lets the API answer and returns the
	// call's result.
	renewing := func(t *testing.T, f *rtFixture) (finish func() (string, error)) {
		t.Helper()
		release := f.api.holdRequests(t)
		type result struct {
			header string
			err    error
		}
		done := make(chan result, 1)
		go func() {
			h, err := f.call(puAlice, "")
			done <- result{h, err}
		}()
		f.api.awaitRequest(t)
		return func() (string, error) {
			release()
			res := <-done
			return res.header, res.err
		}
	}

	t.Run("a refresh token stored while a renewal runs is kept", func(t *testing.T) {
		f := newRTFixture(t, rtLong, true, newQuietLogger())
		f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
		finish := renewing(t, f)
		f.api.grant(rtFreshFirst, rtFreshChain)
		save(t, f, rtFreshFirst)

		header, err := finish()
		if err == nil || header != "" {
			t.Fatalf("the call went on with %q, %v: its tokens belong to credentials that were replaced", header, err)
		}
		var uce *credentials.UserCredentialError
		if errors.As(err, &uce) {
			t.Errorf("err = %v: a replaced credential is not a failed write", err)
		}
		if got := f.stored(t, puAlice, puAccount); got != rtFreshFirst {
			t.Fatalf("the store holds %q, want what the user stored", got)
		}
		f.mustCall(t, puAlice, "", "access-fresh-2")
	})

	t.Run("a refused change is undone after a renewal ran into it", func(t *testing.T) {
		f := newRTFixture(t, rtLong, true, newQuietLogger())
		f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
		finish := renewing(t, f)
		const mistyped = "mistyped"
		before := save(t, f, mistyped)
		if _, err := finish(); err == nil {
			t.Fatal("the renewing call went on although the account was changed under it")
		}
		// The check of the save: the API refuses what the user entered.
		_, err := f.call(puAlice, "")
		var exchange *AuthExchangeError
		if !errors.As(err, &exchange) || !exchange.Refused() {
			t.Fatalf("check of the mistyped token: err = %v, want the API's refusal", err)
		}
		undo(t, f, before)

		// The earlier refresh token is back in the slot, and the API has
		// replaced it meanwhile: the call sends what replaced it.
		f.mustCall(t, puAlice, "", "access-alice-2")
		f.wantSent(t, 1, rtAliceFirst, mistyped, rtToken(rtAliceChain, 1))
	})

	t.Run("a refused change is undone after its check renewed", func(t *testing.T) {
		f := newRTFixture(t, rtLong, true, newQuietLogger())
		f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
		// The user saves the account with the refresh token it holds. The
		// check gets a token, and the API then refuses the check's request.
		before := save(t, f, rtAliceFirst)
		f.mustCall(t, puAlice, "", "access-alice-1")
		undo(t, f, before)

		f.mustCall(t, puAlice, "", "access-alice-2")
		f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1))
	})
}

// TestRestAuth_RotatingRefreshToken_AnswerThatCannotBeUsed pins that the
// refresh token of an answer is stored before the answer is judged: the
// API has replaced the one that was sent, whatever else it answered. An
// answer in the 2xx range is not quoted in the error either, which goes to
// the caller of the tool.
func TestRestAuth_RotatingRefreshToken_AnswerThatCannotBeUsed(t *testing.T) {
	tests := []struct {
		name   string
		answer func(api *rotatingAPI)
		check  func(t *testing.T, err error)
	}{
		{
			name:   "a member of another type",
			answer: func(api *rotatingAPI) { api.textual = true },
			check: func(t *testing.T, err error) {
				if !strings.Contains(err.Error(), "parse oauth2 token response") {
					t.Errorf("err = %v, want the parse error", err)
				}
			},
		},
		{
			name:   "a form instead of JSON",
			answer: func(api *rotatingAPI) { api.form = true },
			check: func(t *testing.T, err error) {
				if !strings.Contains(err.Error(), "parse oauth2 token response") {
					t.Errorf("err = %v, want the parse error", err)
				}
			},
		},
		{
			name:   "a status other than 200",
			answer: func(api *rotatingAPI) { api.status = http.StatusCreated },
			check: func(t *testing.T, err error) {
				var exchange *AuthExchangeError
				if !errors.As(err, &exchange) || exchange.Status != http.StatusCreated {
					t.Errorf("err = %v, want the status of the answer", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRTFixture(t, rtLong, true, newQuietLogger())
			f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
			f.api.answer(tt.answer)

			header, err := f.call(puAlice, "")
			if err == nil || header != "" {
				t.Fatalf("Authorization = %q, err = %v, want the call to fail", header, err)
			}
			tt.check(t, err)
			for _, leaked := range []string{"access-alice", "alice-r"} {
				if strings.Contains(err.Error(), leaked) {
					t.Errorf("the error carries a token (%q): %v", leaked, err)
				}
			}
			if got := f.stored(t, puAlice, puAccount); got != rtToken(rtAliceChain, 1) {
				t.Fatalf("the store holds %q, want the refresh token of the answer", got)
			}

			f.api.answer(func(api *rotatingAPI) {
				api.textual, api.form, api.status = false, false, 0
				// Endpoints that answer in another form unless asked are
				// asked for JSON.
				for i, accept := range api.accepts {
					if accept != pcTokenJSON {
						t.Errorf("Accept of token request %d = %q, want %q", i+1, accept, pcTokenJSON)
					}
				}
			})
			f.mustCall(t, puAlice, "", "access-alice-2")
			f.wantSent(t, 0, rtAliceFirst, rtToken(rtAliceChain, 1))
		})
	}
}

// TestRestAuth_RotatingRefreshToken_QuotedRequestChangesNothing pins that
// only a token answer replaces the refresh token. A proxy or maintenance
// page that answers 200 and quotes the request holds the text
// "refresh_token=" as well; the API never took that request, so the stored
// token still works and has to stay.
func TestRestAuth_RotatingRefreshToken_QuotedRequestChangesNothing(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	pages := map[string]rtPage{
		"HTML page":                  {"text/html", "<html><body><p>%s</p></body></html>"},
		"maintenance text":           {"text/plain; charset=utf-8", "maintenance, request was [%s]"},
		"JSON cut short":             {pcTokenJSON, `{"request":"%s","trace`},
		"JSON array":                 {pcTokenJSON, `[{"request":"%s"}]`},
		"member of another type":     {pcTokenJSON, `{"refresh_token":1,"request":"%s"}`},
		"no Content-Type that fits":  {"", "%s]"},
		"form without access token":  {form, "%s]"},
		"text like a form":           {"text/plain", "seen&access_token=none&%s]"},
		"JSON without refresh token": {pcTokenJSON, `{"request":"%s"}`},
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			f := newRTFixture(t, rtLong, true, newQuietLogger())
			f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
			f.api.answer(func(api *rotatingAPI) { api.page = &page })
			if header, err := f.call(puAlice, ""); err == nil || header != "" {
				t.Fatalf("Authorization = %q, err = %v, want the call to fail", header, err)
			}
			if got := f.stored(t, puAlice, puAccount); got != rtAliceFirst {
				t.Fatalf("the store holds %q, want the token the API still accepts", got)
			}
			f.api.answer(func(api *rotatingAPI) { api.page = nil })
			f.mustCall(t, puAlice, "", "access-alice-1")
		})
	}
}

// TestRestAuth_RotatingRefreshToken_RefusalChangesNothing pins the other
// side: a refused token request took no refresh token, so one its answer
// names replaces nothing, and the stored one is sent again.
func TestRestAuth_RotatingRefreshToken_RefusalChangesNothing(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	f.api.answer(func(api *rotatingAPI) { api.refusal = `{"error":"slow_down","refresh_token":"not-issued"}` })
	_, err := f.call(puAlice, "")
	var exchange *AuthExchangeError
	if !errors.As(err, &exchange) || !exchange.Refused() {
		t.Fatalf("err = %v, want the API's refusal", err)
	}
	if got := f.stored(t, puAlice, puAccount); got != rtAliceFirst {
		t.Fatalf("the store holds %q after a refusal, want it unchanged", got)
	}
	f.api.answer(func(api *rotatingAPI) { api.refusal = "" })
	f.mustCall(t, puAlice, "", "access-alice-1")
	f.wantSent(t, 1, rtAliceFirst, rtAliceFirst)
}

// TestRestAuth_RotatingRefreshToken_NoStore is the second line behind the
// loader's refusal: without a store for the new refresh token no token
// request is sent at all.
func TestRestAuth_RotatingRefreshToken_NoStore(t *testing.T) {
	f := newRTFixture(t, rtLong, true, newQuietLogger())
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	f.auth.SetRefreshTokenStore(nil)

	header, err := f.call(puAlice, "")
	if err == nil || header != "" || !strings.Contains(err.Error(), "rotates_refresh_token") {
		t.Fatalf("Authorization = %q, err = %v, want a refusal that names rotates_refresh_token", header, err)
	}
	f.wantSent(t, 0)
}

// TestRestAuth_UndeclaredRotationIsReported pins the log line for an API
// that rotates while the DADL does not say so: the stored refresh token
// stays, the next renewal fails at the API, and one warning names the
// cause.
func TestRestAuth_UndeclaredRotationIsReported(t *testing.T) {
	var logs bytes.Buffer
	f := newRTFixture(t, rtShort, false, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)

	f.mustCall(t, puAlice, "", "access-alice-1")
	if got := f.stored(t, puAlice, puAccount); got != rtAliceFirst {
		t.Errorf("the store holds %q, want it unchanged without the declaration", got)
	}
	_, err := f.call(puAlice, "")
	var exchange *AuthExchangeError
	if !errors.As(err, &exchange) || !exchange.Refused() {
		t.Errorf("second renewal: err = %v, want the API's refusal of the replaced token", err)
	}
	if n := strings.Count(logs.String(), "does not declare rotates_refresh_token"); n != 1 {
		t.Errorf("the warning was logged %d times, want once:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "alice-r") {
		t.Errorf("the log carries a refresh token:\n%s", logs.String())
	}
}

// TestRestAuth_FailedWriteIsLogged pins what the operator gets when a new
// refresh token cannot be stored: a line for every call that fails for it,
// with the account and the store's error, and no token.
func TestRestAuth_FailedWriteIsLogged(t *testing.T) {
	var logs bytes.Buffer
	f := newRTFixture(t, rtLong, true, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	f.enroll(t, puAlice, puAccount, rtAliceFirst, rtAliceChain)
	f.breakStore(t)
	for range 3 {
		header, err := f.call(puAlice, "")
		wantSuperseded(t, header, err)
	}

	log := logs.String()
	if first, again := strings.Count(log, "could not be stored"), strings.Count(log, "could still not be stored"); first != 1 || again != 2 {
		t.Errorf("lines for the first failure = %d and for later ones = %d, want 1 and 2:\n%s", first, again, log)
	}
	for _, want := range []string{"level=ERROR", "could not be stored", "credential=" + rtRefresh, "user=" + puAlice, "account=" + puAccount, rtStoreFile} {
		if !strings.Contains(log, want) {
			t.Errorf("the log does not contain %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "alice-r") {
		t.Errorf("the log carries a refresh token:\n%s", log)
	}
}

// TestAuthConfig_RotatingRefreshToken pins when an auth block has a
// refresh token that the API replaces.
func TestAuthConfig_RotatingRefreshToken(t *testing.T) {
	tests := []struct {
		name string
		auth AuthConfig
		want string
	}{
		{"declared, flow refresh_token", AuthConfig{Type: authTypeOAuth2, Flow: oauth2FlowRefreshToken, RefreshTokenCredential: rtRefresh, RotatesRefreshToken: true}, rtRefresh},
		{"declared, flow authorization_code", AuthConfig{Type: authTypeOAuth2, Flow: oauth2FlowAuthorizationCode, RefreshTokenCredential: rtRefresh, RotatesRefreshToken: true}, rtRefresh},
		{"not declared", AuthConfig{Type: authTypeOAuth2, Flow: oauth2FlowRefreshToken, RefreshTokenCredential: rtRefresh}, ""},
		{"a flow without a refresh token", AuthConfig{Type: authTypeOAuth2, RefreshTokenCredential: rtRefresh, RotatesRefreshToken: true}, ""},
		{"declared for auth type bearer", AuthConfig{Type: authTypeBearer, RefreshTokenCredential: rtRefresh, RotatesRefreshToken: true}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.auth.RotatingRefreshToken(); got != tt.want {
				t.Errorf("RotatingRefreshToken() = %q, want %q", got, tt.want)
			}
		})
	}
}
