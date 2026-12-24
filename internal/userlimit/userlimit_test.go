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

package userlimit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

func user(t *testing.T, id string, wait time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: id}), wait)
	t.Cleanup(cancel)
	return ctx
}

const (
	soon  = 20 * time.Millisecond
	later = 10 * time.Second
)

// TestLimit pins that a user gets no more than a share, and that the calls
// waiting for that share keep no other user from theirs.
func TestLimit(t *testing.T) {
	l := New(10, 20, 0)
	first, err := l.Acquire(user(t, "a", later), 8)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire(user(t, "a", soon), 5); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("over the share: %v", err)
	}
	waiting := make(chan func(), 1)
	go func() {
		release, err := l.Acquire(user(t, "a", later), 9)
		if err != nil {
			t.Errorf("the call that waits: %v", err)
			release = func() {}
		}
		waiting <- release
	}()
	time.Sleep(soon)
	// More than a share counts as one.
	other, err := l.Acquire(user(t, "b", soon), 1000)
	if err != nil {
		t.Fatalf("another user: %v", err)
	}
	// Two shares are all there is for everybody but for 2 of a.
	if _, err := l.Acquire(user(t, "c", soon), 5); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("over the total: %v", err)
	}
	first()
	(<-waiting)()
	other()
	if n := l.Users(); n != 0 {
		t.Errorf("%d users left", n)
	}
	all, err := l.Acquire(user(t, "c", soon), 10)
	if err != nil {
		t.Fatalf("with nothing taken: %v", err)
	}
	all()
}

// TestLimit_Queue pins that no more waits for a user than the queue takes.
func TestLimit_Queue(t *testing.T) {
	l := New(10, 0, 10)
	release, err := l.Acquire(user(t, "a", later), 10)
	if err != nil {
		t.Fatal(err)
	}
	waits := make(chan error, 1)
	go func() {
		release, err := l.Acquire(user(t, "a", later), 6)
		if err == nil {
			release()
		}
		waits <- err
	}()
	for deadline := time.Now().Add(later); ; time.Sleep(time.Millisecond) {
		l.mu.Lock()
		waiting := l.users["a"].waiting
		l.mu.Unlock()
		if waiting == 6 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the call does not wait")
		}
	}
	if _, err := l.Acquire(user(t, "a", later), 5); !errors.Is(err, ErrQueueFull) {
		t.Errorf("with a full queue: %v", err)
	}
	release()
	if err := <-waits; err != nil {
		t.Errorf("the call that waited: %v", err)
	}
	if n := l.Users(); n != 0 {
		t.Errorf("%d users left", n)
	}
}
