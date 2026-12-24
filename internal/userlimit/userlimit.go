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

// Package userlimit bounds what the calls of one user hold of something the
// server has little of, such as memory, so that one caller neither takes it
// all nor keeps the others waiting.
package userlimit

import (
	"context"
	"errors"
	"sync"

	"golang.org/x/sync/semaphore"

	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// ErrQueueFull refuses a call when the waiting calls of its user already ask
// for as much as may wait.
var ErrQueueFull = errors.New("too much is waiting already")

// Limit is a bound for each user and, if total says so, one for all of them.
type Limit struct {
	perUser int64
	queue   int64 // what may wait for each user, no bound at 0
	total   *semaphore.Weighted

	mu    sync.Mutex
	users map[string]*share
}

// share is what the calls of one user hold and wait for.
type share struct {
	sem     *semaphore.Weighted
	calls   int   // guarded by Limit.mu
	waiting int64 // guarded by Limit.mu
}

// New returns a Limit of perUser for each user, total for all users together
// (0 for no bound) and queue for what may wait for each user (0 for no
// bound). total has to be perUser at least.
func New(perUser, total, queue int64) *Limit {
	l := &Limit{perUser: perUser, queue: queue, users: make(map[string]*share)}
	if total > 0 {
		l.total = semaphore.NewWeighted(total)
	}
	return l
}

// Acquire takes n for the user of ctx, or all that a user may hold if that is
// less, and returns the function that gives it back. It waits until there is
// room or ctx ends.
func (l *Limit) Acquire(ctx context.Context, n int64) (release func(), err error) {
	n = min(n, l.perUser)
	user := ""
	if uc := userctx.FromContext(ctx); uc != nil {
		user = uc.UserID
	}
	s := l.join(user)
	// The share of the user first: whoever waits for that stands in nobody
	// else's way.
	if err := l.acquireShare(ctx, s, n); err != nil {
		l.leave(user, s)
		return nil, err
	}
	if l.total != nil {
		if err := l.total.Acquire(ctx, n); err != nil {
			s.sem.Release(n)
			l.leave(user, s)
			return nil, err
		}
	}
	return func() {
		if l.total != nil {
			l.total.Release(n)
		}
		s.sem.Release(n)
		l.leave(user, s)
	}, nil
}

// acquireShare takes n out of the share of a user.
func (l *Limit) acquireShare(ctx context.Context, s *share, n int64) error {
	if s.sem.TryAcquire(n) {
		return nil
	}
	l.mu.Lock()
	full := l.queue > 0 && s.waiting+n > l.queue
	if !full {
		s.waiting += n
	}
	l.mu.Unlock()
	if full {
		return ErrQueueFull
	}
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		s.waiting -= n
	}()
	return s.sem.Acquire(ctx, n)
}

// join returns the share of user for one more call.
func (l *Limit) join(user string) *share {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.users[user]
	if s == nil {
		s = &share{sem: semaphore.NewWeighted(l.perUser)}
		l.users[user] = s
	}
	s.calls++
	return s
}

// leave ends a call of join.
func (l *Limit) leave(user string, s *share) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.calls--
	if s.calls == 0 {
		delete(l.users, user)
	}
}

// Users returns how many users hold or wait for something.
func (l *Limit) Users() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.users)
}
