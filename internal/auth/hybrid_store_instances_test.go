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
	"sync"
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

func sharedCode() *AuthCode {
	return &AuthCode{Code: "shared-code", ClientID: "c", ExpiresAt: time.Now().Add(time.Minute)}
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
	ac := sharedCode()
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
	restarted, restartedFile, _ := sharedInstance(t, mr, dir)
	restarted.WarmUp(ctx)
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

// winners has n requests ask for the same entry at the same time and counts
// those that get it.
func winners(n int, consume func(i int) error) int {
	var got atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			if consume(i) == nil {
				got.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(got.Load())
}

// TestHybridStore_OneRequestGetsTheEntry pins that of several requests with
// the same refresh token or code exactly one gets it: none would sign the
// user out, two would hand out two sessions.
func TestHybridStore_OneRequestGetsTheEntry(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	issuer, _, _ := sharedInstance(t, mr, t.TempDir())
	other, _, _ := sharedInstance(t, mr, t.TempDir())
	for name, stores := range map[string][]*HybridTokenStore{
		"at the issuer":        {issuer, issuer, issuer},
		"at another instance":  {other, other, other},
		"at several instances": {issuer, other, issuer},
	} {
		for range 100 {
			ti := sharedPair()
			savePair(t, issuer, ti)
			ac := sharedCode()
			if err := issuer.SaveAuthCode(ctx, ac); err != nil {
				t.Fatal(err)
			}
			if n := winners(len(stores), func(i int) error { _, err := stores[i].ConsumeRefreshToken(ctx, ti.RefreshToken); return err }); n != 1 {
				t.Fatalf("%s: %d requests got the refresh token", name, n)
			}
			if n := winners(len(stores), func(i int) error { _, err := stores[i].ConsumeAuthCode(ctx, ac.Code); return err }); n != 1 {
				t.Fatalf("%s: %d requests got the code", name, n)
			}
			mr.FlushAll()
			issuer.file.removed = newRemovals()
		}
	}
}

// removalHook runs before once, when the primary store is asked to remove a
// refresh token or to take one.
type removalHook struct {
	TokenStore
	beforeRemove, beforeSave func()
}

func (h *removalHook) ConsumeRefreshToken(ctx context.Context, rt string) (*TokenInfo, error) {
	if f := h.beforeRemove; f != nil {
		h.beforeRemove = nil
		f()
	}
	return h.TokenStore.ConsumeRefreshToken(ctx, rt)
}

func (h *removalHook) SaveRefreshToken(ctx context.Context, ti *TokenInfo) error {
	if f := h.beforeSave; f != nil {
		h.beforeSave = nil
		f()
	}
	return h.TokenStore.SaveRefreshToken(ctx, ti)
}

// The primary store may be told about a removal between the two steps of the
// request that makes it.
func TestHybridStore_ToldMeanwhile(t *testing.T) {
	_, file, primary := sharedInstance(t, miniredis.RunT(t), t.TempDir())
	hook := &removalHook{TokenStore: primary}
	store := NewHybridTokenStore(hook, file)
	ti := sharedPair()
	savePair(t, store, ti)
	hook.beforeRemove = func() { store.reconcile(t.Context()) }
	if _, err := store.ConsumeRefreshToken(t.Context(), ti.RefreshToken); err != nil {
		t.Errorf("the refresh token was refused: %v", err)
	}
}

// TestHybridStore_CatchesUp pins that what an instance could only write to
// its file during an outage reaches the others afterwards, and that their
// revocations count for it.
func TestHybridStore_CatchesUp(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	issuer, _, _ := sharedInstance(t, mr, t.TempDir())
	other, _, _ := sharedInstance(t, mr, t.TempDir())
	ti := sharedPair()
	ac := sharedCode()
	mr.SetError("LOADING")
	savePair(t, issuer, ti)
	if err := errors.Join(issuer.SaveAuthCode(ctx, ac), issuer.SaveClient(ctx, &OAuthClient{ClientID: "c"})); err != nil {
		t.Fatal(err)
	}
	issuer.reconcile(ctx)
	mr.SetError("")
	issuer.reconcile(ctx)

	if _, err := other.GetClient(ctx, "c"); err != nil {
		t.Errorf("the client: %v", err)
	}
	if _, err := other.ConsumeAuthCode(ctx, ac.Code); err != nil {
		t.Errorf("the code: %v", err)
	}
	if err := other.DeleteToken(ctx, ti.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := other.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
		t.Errorf("the refresh token: %v", err)
	}
	if _, err := issuer.GetToken(ctx, ti.AccessToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("the access token counts after another instance deleted it: %v", err)
	}
	if _, err := issuer.ConsumeRefreshToken(ctx, ti.RefreshToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refresh token counts after another instance used it: %v", err)
	}
	if issuer.behind {
		t.Error("there is nothing left to copy")
	}
}

// What was copied to the primary store after one outage has to be removed
// there after the next one.
func TestHybridStore_UsedInTheNextOutage(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	issuer, _, _ := sharedInstance(t, mr, t.TempDir())
	other, _, _ := sharedInstance(t, mr, t.TempDir())
	ti := sharedPair()
	mr.SetError("LOADING")
	savePair(t, issuer, ti)
	mr.SetError("")
	issuer.reconcile(ctx)
	mr.SetError("LOADING")
	if _, err := issuer.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
		t.Fatal(err)
	}
	mr.SetError("")
	issuer.reconcile(ctx)
	if _, err := other.ConsumeRefreshToken(ctx, ti.RefreshToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refresh token counts twice: %v", err)
	}
}

// TestHybridStore_RemovedWhileCopied pins that a token used at the moment it
// is copied to the primary store does not live on there.
func TestHybridStore_RemovedWhileCopied(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	_, file, primary := sharedInstance(t, mr, t.TempDir())
	hook := &removalHook{TokenStore: primary}
	store := NewHybridTokenStore(hook, file)
	ti := sharedPair()
	mr.SetError("LOADING")
	savePair(t, store, ti)
	mr.SetError("")
	hook.beforeSave = func() {
		if _, err := store.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
			t.Errorf("test setup: %v", err)
		}
	}
	store.WarmUp(ctx)
	if val, err := mr.Get(prefixRefresh + ti.RefreshToken); err != nil || !strings.HasPrefix(val, removedPrefix) {
		t.Errorf("Redis holds the used token: %q %v", val, err)
	}
	if file.removed.hasPending() {
		t.Error("the removal waits for the primary store")
	}
}

// TestHybridStore_StartedDuringOutage pins an instance that starts while
// Redis does not answer: it honors what its file holds, and from the moment
// Redis answers it takes part in what the other instances do.
func TestHybridStore_StartedDuringOutage(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	mr := miniredis.RunT(t)
	dir := t.TempDir()
	before, _, _ := sharedInstance(t, mr, dir)
	other, _, _ := sharedInstance(t, mr, t.TempDir())
	kept, used := sharedPair(), sharedPair()
	used.AccessToken, used.RefreshToken = "used-access", "used-refresh"
	savePair(t, before, kept)
	savePair(t, before, used)

	restarted, file, primary := sharedInstance(t, mr, dir)
	restarted.AwaitPrimary(true)
	if _, err := restarted.ConsumeRefreshToken(ctx, used.RefreshToken); err != nil {
		t.Fatalf("a token of the file is refused: %v", err)
	}
	if !file.removed.hasPending() {
		t.Fatal("the removal is not on record for Redis")
	}
	var up atomic.Bool
	pinged := make(chan struct{}, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		restarted.run(ctx, func(ctx context.Context) error {
			defer func() { pinged <- struct{}{} }()
			if !up.Load() {
				return errPrimaryDown
			}
			return primary.rdb.Ping(ctx).Err()
		}, time.Millisecond, time.Hour)
	}()
	<-pinged
	<-pinged
	if restarted.absent.Load() == nil {
		t.Fatal("Redis counts as reached although no ping was answered")
	}
	up.Store(true)
	for deadline := time.Now().Add(10 * time.Second); file.removed.hasPending(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the removal does not reach Redis")
		}
	}
	if _, err := other.ConsumeRefreshToken(ctx, used.RefreshToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refresh token used during the outage counts at another instance: %v", err)
	}
	if err := other.DeleteToken(ctx, kept.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.GetToken(ctx, kept.AccessToken); !errors.Is(err, ErrNotFound) {
		t.Errorf("a token another instance deleted after the outage counts: %v", err)
	}
	cancel()
	<-done
}

// TestHybridStore_UnknownOrInDoubt pins the answer for a token the instance
// does not hold: unknown when the shared store says so or there is none, in
// doubt while a store that exists cannot be asked.
func TestHybridStore_UnknownOrInDoubt(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	for name, tc := range map[string]struct {
		prepare func(h *HybridTokenStore)
		down    bool
		want    error
		deleted error
	}{
		"the store answers":                {want: ErrNotFound},
		"an outage":                        {down: true, want: ErrUnavailable, deleted: ErrUnavailable},
		"a named store never reached":      {prepare: func(h *HybridTokenStore) { h.AwaitPrimary(true) }, want: ErrUnavailable, deleted: ErrUnavailable},
		"there may be no store, none seen": {prepare: func(h *HybridTokenStore) { h.AwaitPrimary(false) }, want: ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _ := sharedInstance(t, mr, t.TempDir())
			if tc.prepare != nil {
				tc.prepare(h)
			}
			if tc.down {
				mr.SetError("LOADING")
				defer mr.SetError("")
			}
			_, refresh := h.ConsumeRefreshToken(ctx, "somewhere-else")
			_, code := h.ConsumeAuthCode(ctx, "somewhere-else")
			if !errors.Is(refresh, tc.want) || !errors.Is(code, tc.want) {
				t.Errorf("refresh token: %v, code: %v, want %v", refresh, code, tc.want)
			}
			if err := h.DeleteToken(ctx, "somewhere-else"); !errors.Is(err, tc.deleted) {
				t.Errorf("DeleteToken: %v, want %v", err, tc.deleted)
			}
			// One this instance used itself is known to be used.
			ti := sharedPair()
			savePair(t, h, ti)
			if _, err := h.ConsumeRefreshToken(ctx, ti.RefreshToken); err != nil {
				t.Fatal(err)
			}
		})
	}
}
