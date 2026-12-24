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

package auth

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// sharedInstance is the token store of one of several instances on one Redis,
// each with a file store of its own.
func sharedInstance(t *testing.T, mr *miniredis.Miniredis, dir string) (*HybridTokenStore, *FileTokenStore, *RedisTokenStore) {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	file, err := NewFileTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	primary := NewRedisTokenStore(rdb)
	return NewHybridTokenStore(primary, file), file, primary
}

func sharedPair() *TokenInfo {
	now := time.Now()
	return &TokenInfo{AccessToken: "shared-access", RefreshToken: "shared-refresh", ClientID: "c", UserID: "u",
		ExpiresAt: now.Add(time.Hour), RefreshExpiresAt: now.Add(7 * 24 * time.Hour)}
}

func savePair(t *testing.T, s TokenStore, ti *TokenInfo) {
	t.Helper()
	if err := errors.Join(s.SaveToken(t.Context(), ti), s.SaveRefreshToken(t.Context(), ti)); err != nil {
		t.Fatal(err)
	}
}

// TestHybridStore_RemovalByAnotherInstance pins that a token or code one
// instance removes counts nowhere any more, also not at the instance that
// wrote it and has a copy in its file, and not after that one is restarted.
func TestHybridStore_RemovalByAnotherInstance(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	dir := t.TempDir()
	issuer, file, _ := sharedInstance(t, mr, dir)
	other, _, _ := sharedInstance(t, mr, t.TempDir())

	ti := sharedPair()
	savePair(t, issuer, ti)
	ac := &AuthCode{Code: "shared-code", ClientID: "c", ExpiresAt: time.Now().Add(time.Minute)}
	if err := issuer.SaveAuthCode(ctx, ac); err != nil {
		t.Fatal(err)
	}

	if err := other.DeleteToken(ctx, ti.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ConsumeAuthCode(ctx, ac.Code); err != nil {
		t.Fatal(err)
	}

	// A restart of the issuer copies what its file holds back to Redis.
	restarted, restartedFile, redisStore := sharedInstance(t, mr, dir)
	restartedFile.WarmUp(ctx, redisStore)
	if restartedFile.Holds(ti.AccessToken) || restartedFile.Holds(ti.RefreshToken) {
		t.Error("the restarted issuer kept a token another instance removed")
	}
	for name, store := range map[string]TokenStore{"issuer": issuer, "issuer after a restart": restarted, "other": other} {
		if _, err := store.GetToken(ctx, ti.AccessToken); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: a deleted access token counts: %v", name, err)
		}
		if _, err := store.ConsumeRefreshToken(ctx, ti.RefreshToken); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: a used refresh token counts: %v", name, err)
		}
		if _, err := store.ConsumeAuthCode(ctx, ac.Code); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: a used code counts: %v", name, err)
		}
	}
	if file.Holds(ti.AccessToken) || file.Holds(ti.RefreshToken) {
		t.Error("the issuer keeps a copy it knows to be removed")
	}
}

// The mark of a removal lives as long as the entry would have, and holds
// nothing of it.
func TestRedisTokenStore_MarkOfARemoval(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	_, _, store := sharedInstance(t, mr, t.TempDir())
	ti := sharedPair()
	savePair(t, store, ti)
	mr.FastForward(20 * time.Minute)
	if err := store.DeleteToken(ctx, ti.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]time.Duration{
		prefixToken + ti.AccessToken:    40 * time.Minute,
		prefixRefresh + ti.RefreshToken: 7*24*time.Hour - 20*time.Minute,
	} {
		if got := mr.TTL(key); got < want-time.Minute || got > want {
			t.Errorf("%s: the mark lives for %s, want %s", key, got, want)
		}
		if val, _ := mr.Get(key); !strings.HasPrefix(val, removedPrefix) || strings.Contains(val, ti.UserID+`"`) {
			t.Errorf("%s: value %q", key, val)
		}
	}
	if err := store.SaveToken(ctx, ti); !errors.Is(err, errRemoved) {
		t.Errorf("a removed token was stored again: %v", err)
	}
	// What Redis never had leaves nothing behind: anybody can send a made-up
	// token to the revocation endpoint.
	if err := store.DeleteToken(ctx, "made-up"); err != nil || mr.Exists(prefixToken+"made-up") {
		t.Errorf("a made-up token left a key: %v", err)
	}
	mr.FastForward(8 * 24 * time.Hour)
	if keys := mr.Keys(); len(keys) != 0 {
		t.Errorf("keys left after everything has expired: %v", keys)
	}
}

// lostAnswer drops the connection after a script has run, once, so that the
// client sends the command again.
type lostAnswer struct {
	net.Conn
	armed *atomic.Bool
	sent  bool
}

func (c *lostAnswer) Write(p []byte) (int, error) {
	c.sent = strings.Contains(strings.ToLower(string(p)), "evalsha") && c.armed.CompareAndSwap(true, false)
	return c.Conn.Write(p)
}

func (c *lostAnswer) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.sent && err == nil {
		_ = c.Close()
		return 0, net.ErrClosed
	}
	return n, err
}

// A refresh token whose removal was carried out although its answer got lost
// is not taken for one that another instance used: the user would have to
// sign in again.
func TestHybridStore_AnswerOfARemovalLost(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	var armed atomic.Bool
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return &lostAnswer{Conn: conn, armed: &armed}, err
	}})
	t.Cleanup(func() { _ = rdb.Close() })
	file, err := NewFileTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := NewHybridTokenStore(NewRedisTokenStore(rdb), file)
	ti := sharedPair()
	savePair(t, store, ti)
	if _, err := store.ConsumeRefreshToken(ctx, "loads-the-script"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}

	armed.Store(true)
	if _, err := store.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
		t.Errorf("the refresh token was refused: %v", err)
	}
	if armed.Load() {
		t.Error("test setup: no answer was lost")
	}
	if _, err := store.ConsumeRefreshToken(ctx, ti.RefreshToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refresh token counts twice: %v", err)
	}
}
