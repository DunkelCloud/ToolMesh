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
	"sync"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

const (
	// maxUserSearches is how many searches of discover_tools run at once for
	// one user. One may take a CPU for maxDiscoverMatchTime.
	maxUserSearches = 2
	// searchWait is how long a search waits for the others of its user.
	searchWait = 5 * time.Second
)

// errSearchesRunning refuses a search after searchWait.
var errSearchesRunning = errors.New("your other searches are still running; try again when they have ended")

// searchLimit bounds the searches of each user. The zero value is ready.
type searchLimit struct {
	mu    sync.Mutex
	users map[string]*userSearches
}

// userSearches are the searches of a user, running or waiting.
type userSearches struct {
	slots chan struct{}
	known int // guarded by searchLimit.mu
}

// acquire waits until a search of the user of ctx may run, for no longer than
// searchWait, and returns the function that ends it.
func (l *searchLimit) acquire(ctx context.Context) (release func(), err error) {
	user := ""
	if uc := userctx.FromContext(ctx); uc != nil {
		user = uc.UserID
	}
	l.mu.Lock()
	if l.users == nil {
		l.users = make(map[string]*userSearches)
	}
	s := l.users[user]
	if s == nil {
		s = &userSearches{slots: make(chan struct{}, maxUserSearches)}
		l.users[user] = s
	}
	s.known++
	l.mu.Unlock()
	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		s.known--
		if s.known == 0 {
			delete(l.users, user)
		}
	}

	timer := time.NewTimer(searchWait)
	defer timer.Stop()
	select {
	case s.slots <- struct{}{}:
		return func() {
			<-s.slots
			leave()
		}, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = errSearchesRunning
	}
	leave()
	return nil, err
}
