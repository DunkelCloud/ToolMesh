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

package grants

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// TestAwaitedStore_RevocationIsNotLost pins a start that does not reach the
// Redis which holds a grant: a revocation then fails and says so, instead of
// finding nothing to revoke while the grant comes back with Redis; and it
// works once Redis answers.
func TestAwaitedStore_RevocationIsNotLost(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	cat := newTestCatalog()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	trail := &memAudit{}
	start := func(store Store) *Service {
		return New(Options{Store: store, Kits: cat, Approvers: cat, Audit: trail, Logger: log})
	}

	before := start(NewRedisStore(rdb))
	var ids [2]string
	for i, kit := range []string{testKitAdmin, testKitNetDiag} {
		res, err := before.Request(ctx, caller(testCaller), RequestInput{Kit: kit, Reason: testReason})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = res.Grant.ID
	}
	active, pending := ids[0], ids[1]
	if _, err := before.Approve(ctx, testApprover, active, 30*time.Minute); err != nil {
		t.Fatal(err)
	}

	mr.Close()
	svc := start(awaitRedis(ctx, rdb, log, 10*time.Millisecond))
	h := svc.Handler()
	for _, path := range []string{"/" + active + "/revoke", "/" + pending + "/deny", "/" + pending + "/approve"} {
		var out map[string]string
		if code := call(t, h, http.MethodPost, PathPrefix+path, "", &out); code != http.StatusServiceUnavailable || out[jsonKeyError] != ErrUnavailable.Error() {
			t.Errorf("POST %s without Redis = %d %v, want 503", path, code, out)
		}
	}
	if code := call(t, h, http.MethodGet, PathPrefix, "", nil); code != http.StatusServiceUnavailable {
		t.Errorf("GET without Redis = %d, want 503", code)
	}
	if _, err := svc.Request(ctx, caller(testCaller), RequestInput{Kit: testKitAdmin, Reason: testReason}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Request without Redis: %v", err)
	}
	if held := heldWhole(ctx, svc, testCaller); len(held) != 0 {
		t.Errorf("kits held without Redis: %v", held)
	}
	recorded := len(trail.entries)
	page := svc.ApprovalHandler()
	if rec := serveFrom(t, page, "203.0.113.7", ApprovePathPrefix+"/"+pending, approvalBody{Approver: testApprover, Signature: "x"}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("signed approval without Redis = %d, want 503", rec.Code)
	}
	if got := len(trail.entries); got != recorded {
		t.Errorf("%d audit entries for an approval nobody could check", got-recorded)
	}

	if err := mr.Restart(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(heldWhole(ctx, svc, testCaller)) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the store does not take up Redis once it answers")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code := call(t, h, http.MethodPost, PathPrefix+"/"+active+"/revoke", "", nil); code != http.StatusOK {
		t.Errorf("revoke with Redis back = %d", code)
	}
	if held := heldWhole(ctx, start(NewRedisStore(rdb)), testCaller); len(held) != 0 {
		t.Errorf("the revoked grant is in force after the next start: %v", held)
	}
}

// Without a client, as for a REDIS_URL that cannot be read, nothing is ever
// stored.
func TestAwaitRedis_NoClient(t *testing.T) {
	store := AwaitRedis(t.Context(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := store.Put(t.Context(), testGrant("x", StateActive, testKitAdmin, testCaller, time.Minute)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Put: %v", err)
	}
	if _, err := store.List(t.Context(), StateActive); !errors.Is(err, ErrUnavailable) {
		t.Errorf("List: %v", err)
	}
}
