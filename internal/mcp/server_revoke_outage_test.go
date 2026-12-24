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
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// TestRevoke_HoldsAfterRedisOutage pins revocation with Redis and the file
// store together: a token revoked while Redis answers every command with
// an error stays revoked once Redis answers again, although Redis kept the
// token, and the token is then removed from Redis.
func TestRevoke_HoldsAfterRedisOutage(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	fs, err := auth.NewFileTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := auth.NewHybridTokenStore(auth.NewRedisTokenStore(rdb), fs)

	mb := &mockTestBackend{}
	exec := executor.New(nil, nil, mb, nil, nil, 120*time.Second, logger, nil, nil)
	handler := NewHandler(exec, mb, nil, "", nil, logger, false)
	srv := NewServer(handler, loginTestConfig(), logger, store, nil, nil, auth.NewLocalDCRRateLimiter(), nil, nil)
	mux := http.NewServeMux()
	srv.SetupRoutes(mux)

	ctx := context.Background()
	now := time.Now()
	ti := &auth.TokenInfo{
		AccessToken: generateID(), RefreshToken: generateID(), ClientID: "c1", UserID: testLoginOwner,
		ExpiresAt: now.Add(time.Hour), RefreshExpiresAt: now.Add(24 * time.Hour),
	}
	if err := store.SaveToken(ctx, ti); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRefreshToken(ctx, ti); err != nil {
		t.Fatal(err)
	}
	accessKey, refreshKey := "oauth:token:"+ti.AccessToken, "oauth:refresh:"+ti.RefreshToken

	mr.SetError("LOADING Redis is loading the dataset in memory")
	form := url.Values{oauthRevokeToken: {ti.AccessToken}}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, pathRevoke, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = testLoginAddr
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke during the outage: status %d", w.Code)
	}

	mr.SetError("")
	if !mr.Exists(accessKey) || !mr.Exists(refreshKey) {
		t.Fatal("test setup: Redis was expected to keep both tokens through the outage")
	}
	if _, err := store.GetToken(ctx, ti.AccessToken); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("the revoked access token is honored again after the outage: %v", err)
	}
	if _, err := store.ConsumeRefreshToken(ctx, ti.RefreshToken); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("the revoked refresh token is honored again after the outage: %v", err)
	}
	if redisHolds(mr, accessKey) || redisHolds(mr, refreshKey) {
		t.Error("Redis still holds a revoked token after it was presented")
	}
}

// redisHolds reports whether Redis has a token or code under key, and not
// only the mark that it was removed.
func redisHolds(mr *miniredis.Miniredis, key string) bool {
	val, err := mr.Get(key)
	return err == nil && strings.HasPrefix(val, "{")
}

const tokenPath = "/token"

// tokenInstance is one of several instances of ToolMesh on one Redis, each
// with a file store of its own.
type tokenInstance struct {
	auth.TokenStore
	mux *http.ServeMux
	srv *Server
}

func newTokenInstance(t *testing.T, mr *miniredis.Miniredis) *tokenInstance {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	file, err := auth.NewFileTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := auth.NewHybridTokenStore(auth.NewRedisTokenStore(rdb), file)
	mb := &mockTestBackend{}
	handler := NewHandler(executor.New(nil, nil, mb, nil, nil, time.Minute, logger, nil, nil), mb, nil, "", nil, logger, false)
	i := &tokenInstance{TokenStore: store, mux: http.NewServeMux()}
	i.srv = NewServer(handler, loginTestConfig(), logger, store, nil, nil, auth.NewLocalDCRRateLimiter(), nil, nil)
	i.srv.SetupRoutes(i.mux)
	return i
}

// pair stores a new pair of tokens as a login at this instance does.
func (i *tokenInstance) pair(t *testing.T) *auth.TokenInfo {
	t.Helper()
	now := time.Now()
	id, _ := i.srv.currentIdentity(testLoginOwner)
	ti := &auth.TokenInfo{
		AccessToken: generateID(), RefreshToken: generateID(), ClientID: "c1", UserID: testLoginOwner, CredentialFP: id.fp,
		ExpiresAt: now.Add(time.Hour), RefreshExpiresAt: now.Add(24 * time.Hour),
	}
	if err := errors.Join(i.SaveToken(t.Context(), ti), i.SaveRefreshToken(t.Context(), ti)); err != nil {
		t.Fatal(err)
	}
	return ti
}

func (i *tokenInstance) post(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = testLoginAddr
	w := httptest.NewRecorder()
	i.mux.ServeHTTP(w, req)
	return w
}

func (i *tokenInstance) refresh(t *testing.T, refreshToken string) *httptest.ResponseRecorder {
	t.Helper()
	return i.post(t, tokenPath, url.Values{oauthGrantType: {oauthRefreshToken}, oauthRefreshToken: {refreshToken}, oauthClientID: {"c1"}})
}

// TestTokens_InDoubtDuringOutage pins that an instance without the token does
// not call it unknown while it cannot ask Redis: the client would drop a
// token that is good, or take one for revoked that is not.
func TestTokens_InDoubtDuringOutage(t *testing.T) {
	mr := miniredis.RunT(t)
	issuer, other := newTokenInstance(t, mr), newTokenInstance(t, mr)
	inDoubt := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" ||
			!strings.Contains(w.Body.String(), oauthErrTemporarilyUnavailable) {
			t.Errorf("%s during the outage: %d %s", what, w.Code, w.Body)
		}
	}
	for _, byRefresh := range []bool{false, true} {
		ti := issuer.pair(t)
		revoke := url.Values{oauthRevokeToken: {ti.AccessToken}}
		if byRefresh {
			revoke.Set(oauthRevokeToken, ti.RefreshToken)
		}
		mr.SetError("LOADING")
		inDoubt("revoke", other.post(t, pathRevoke, revoke))
		mr.SetError("")
		if w := other.post(t, pathRevoke, revoke); w.Code != http.StatusOK {
			t.Errorf("revoke after the outage: %d", w.Code)
		}
		if _, err := issuer.GetToken(t.Context(), ti.AccessToken); !errors.Is(err, auth.ErrNotFound) {
			t.Errorf("by refresh token %v: the revoked access token counts: %v", byRefresh, err)
		}
		if w := issuer.refresh(t, ti.RefreshToken); w.Code != http.StatusBadRequest {
			t.Errorf("by refresh token %v: the revoked refresh token counts: %d", byRefresh, w.Code)
		}
	}

	ti := issuer.pair(t)
	mr.SetError("LOADING")
	inDoubt("refresh", other.refresh(t, ti.RefreshToken))
	inDoubt("code", other.post(t, tokenPath, url.Values{oauthGrantType: {oauthGrantAuthCode}, oauthCode: {"elsewhere"}, oauthClientID: {"c1"}}))
	mr.SetError("")
	if w := other.refresh(t, ti.RefreshToken); w.Code != http.StatusOK {
		t.Errorf("refresh after the outage: %d %s", w.Code, w.Body)
	}
}

// TestRefresh_TwoAtOnce pins that of two requests that send the same refresh
// token at the same time one is answered: with none the user would have to
// sign in again.
func TestRefresh_TwoAtOnce(t *testing.T) {
	mr := miniredis.RunT(t)
	instance := newTokenInstance(t, mr)
	for range 50 {
		ti := instance.pair(t)
		codes := make([]int, 2)
		var wg sync.WaitGroup
		for i := range codes {
			wg.Go(func() { codes[i] = instance.refresh(t, ti.RefreshToken).Code })
		}
		wg.Wait()
		if codes[0]+codes[1] != http.StatusOK+http.StatusBadRequest {
			t.Fatalf("answers %v, want one 200 and one 400", codes)
		}
	}
}

// TestRevoke_HoldsAtEveryInstance pins a revocation that a load balancer
// sends to another instance than the one that issued the token.
func TestRevoke_HoldsAtEveryInstance(t *testing.T) {
	mr := miniredis.RunT(t)
	issuer, other := newTokenInstance(t, mr), newTokenInstance(t, mr)
	for _, byRefresh := range []bool{false, true} {
		ti := issuer.pair(t)
		token := ti.AccessToken
		if byRefresh {
			token = ti.RefreshToken
		}
		if w := other.post(t, pathRevoke, url.Values{oauthRevokeToken: {token}}); w.Code != http.StatusOK {
			t.Fatalf("revoke: %d", w.Code)
		}
		if _, err := issuer.GetToken(t.Context(), ti.AccessToken); !errors.Is(err, auth.ErrNotFound) {
			t.Errorf("by refresh token %v: the issuer honors the revoked access token: %v", byRefresh, err)
		}
		if _, err := issuer.ConsumeRefreshToken(t.Context(), ti.RefreshToken); !errors.Is(err, auth.ErrNotFound) {
			t.Errorf("by refresh token %v: the issuer honors the revoked refresh token: %v", byRefresh, err)
		}
	}
}
