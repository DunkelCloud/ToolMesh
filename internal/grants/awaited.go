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
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// ErrUnavailable is returned by an AwaitedStore that has not reached its
// Redis yet. The approval page shows it to anybody; the log says more.
var ErrUnavailable = errors.New("grants are not available right now, try again later")

// awaitInterval is how often an AwaitedStore tries to reach its Redis.
const awaitInterval = 5 * time.Second

// AwaitedStore is the store of a ToolMesh whose Redis did not answer at the
// start. Redis may hold grants from before, and other instances may use
// them: a store of its own would answer that there is nothing to revoke,
// while the grant is in force again with the next start. So every operation
// fails with ErrUnavailable until Redis answers, and uses it from then on.
type AwaitedStore struct {
	redis atomic.Pointer[RedisStore]
}

// AwaitRedis returns a store on rdb and tries to reach it in the background
// until ctx ends. A nil rdb, for a URL that cannot be used, is never reached.
func AwaitRedis(ctx context.Context, rdb *redis.Client, logger *slog.Logger) *AwaitedStore {
	return awaitRedis(ctx, rdb, logger, awaitInterval)
}

func awaitRedis(ctx context.Context, rdb *redis.Client, logger *slog.Logger, interval time.Duration) *AwaitedStore {
	a := &AwaitedStore{}
	if rdb == nil {
		return a
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if rdb.Ping(ctx).Err() == nil {
				a.redis.Store(NewRedisStore(rdb))
				logger.InfoContext(ctx, "Redis reached, kits can be requested and granted")
				return
			}
		}
	}()
	return a
}

// Put implements Store.
func (a *AwaitedStore) Put(ctx context.Context, g Grant) error {
	if r := a.redis.Load(); r != nil {
		return r.Put(ctx, g)
	}
	return ErrUnavailable
}

// AddPending implements Store.
func (a *AwaitedStore) AddPending(ctx context.Context, g Grant, limit int) (existing Grant, found bool, err error) {
	if r := a.redis.Load(); r != nil {
		return r.AddPending(ctx, g, limit)
	}
	return Grant{}, false, ErrUnavailable
}

// Get implements Store.
func (a *AwaitedStore) Get(ctx context.Context, state, id string) (Grant, error) {
	if r := a.redis.Load(); r != nil {
		return r.Get(ctx, state, id)
	}
	return Grant{}, ErrUnavailable
}

// Take implements Store.
func (a *AwaitedStore) Take(ctx context.Context, state, id string) (Grant, error) {
	if r := a.redis.Load(); r != nil {
		return r.Take(ctx, state, id)
	}
	return Grant{}, ErrUnavailable
}

// ForSubject implements Store.
func (a *AwaitedStore) ForSubject(ctx context.Context, state string, s Subject) ([]Grant, error) {
	if r := a.redis.Load(); r != nil {
		return r.ForSubject(ctx, state, s)
	}
	return nil, ErrUnavailable
}

// List implements Store.
func (a *AwaitedStore) List(ctx context.Context, state string) ([]Grant, error) {
	if r := a.redis.Load(); r != nil {
		return r.List(ctx, state)
	}
	return nil, ErrUnavailable
}
