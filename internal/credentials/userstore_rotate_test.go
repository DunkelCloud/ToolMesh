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

package credentials

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fixtures of the rotation tests: the values of one chain of refresh
// tokens, and one the user stores anew.
const (
	swFirst  = "refresh-1" //nolint:gosec // test fixture, not a credential
	swSecond = "refresh-2" //nolint:gosec // test fixture, not a credential
	swThird  = "refresh-3" //nolint:gosec // test fixture, not a credential
	swFresh  = "fresh-1"   //nolint:gosec // test fixture, not a credential
)

// swStore returns a store in which alice's slot holds swFirst.
func swStore(t *testing.T) (*FileUserStore, string) {
	t.Helper()
	dir := t.TempDir()
	s := usOpen(t, dir, usKey(1))
	if err := s.PutUser(context.Background(), usSlot(usAlice), swFirst); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

// swBreak makes every write of s fail until the returned function is
// called.
func swBreak(s *FileUserStore) (repair func()) {
	path := s.path
	s.path = filepath.Join(filepath.Dir(path), "gone", userFileName)
	return func() { s.path = path }
}

// swWant checks what a reader gets for alice's slot.
func swWant(t *testing.T, s *FileUserStore, want string) {
	t.Helper()
	if got, err := s.GetUser(context.Background(), usSlot(usAlice)); err != nil || got != want {
		t.Fatalf("GetUser = %q, %v, want %q", got, err, want)
	}
}

// TestFileUserStore_SwapUser pins the conditional replacement: the value is
// replaced when the slot holds what the caller read, the file holds it
// after a restart, and the entry keeps the time the user stored it.
func TestFileUserStore_SwapUser(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := usOpen(t, dir, usKey(1))
	stored := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return stored }
	if err := s.PutUser(ctx, usSlot(usAlice), swFirst); err != nil {
		t.Fatal(err)
	}
	if err := s.PutUser(ctx, usSlot(usBob), swFirst); err != nil {
		t.Fatal(err)
	}

	s.now = func() time.Time { return stored.Add(time.Hour) }
	// The slot is named as a DADL and a call write it.
	lookup := UserSlot{UserID: usAlice, Backend: usBackend, Account: strings.ToUpper(usAccount), Name: usLower}
	if err := s.SwapUser(ctx, lookup, swFirst, swSecond); err != nil {
		t.Fatalf("SwapUser: %v", err)
	}
	swWant(t, s, swSecond)
	// Another user's slot with the same value is another credential: what
	// replaced alice's does not replace bob's.
	if got, err := s.GetUser(ctx, usSlot(usBob)); err != nil || got != swFirst {
		t.Errorf("another user's slot: GetUser = %q, %v, want it untouched", got, err)
	}
	infos, err := s.ListUser(ctx, usAlice)
	if err != nil || len(infos) != 1 || !infos[0].UpdatedAt.Equal(stored) {
		t.Errorf("ListUser = %+v, %v, want the time the user stored the value (%s)", infos, err, stored)
	}

	swWant(t, usOpen(t, dir, usKey(1)), swSecond)
}

// TestFileUserStore_SwapUser_Changed pins what a swap leaves alone: a slot
// that holds another value, no value, or one that cannot be read.
func TestFileUserStore_SwapUser_Changed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := usOpen(t, dir, usKey(1))
	if err := s.PutUser(ctx, usSlot(usAlice), swFresh); err != nil {
		t.Fatal(err)
	}

	if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); !errors.Is(err, ErrUserCredentialChanged) {
		t.Errorf("slot holds another value: err = %v, want ErrUserCredentialChanged", err)
	}
	if err := s.SwapUser(ctx, usSlot(usBob), swFirst, swSecond); !errors.Is(err, ErrUserCredentialChanged) {
		t.Errorf("empty slot: err = %v, want ErrUserCredentialChanged", err)
	}
	if _, err := s.GetUser(ctx, usSlot(usBob)); !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("a refused swap created the slot: %v", err)
	}
	if err := s.SwapUser(ctx, usSlot(usAlice), "", swSecond); err == nil {
		t.Error("a swap from an empty value went through")
	}
	swWant(t, s, swFresh)

	// Under another key the value cannot be read, so it cannot be compared.
	other := usOpen(t, dir, usKey(2))
	if err := other.SwapUser(ctx, usSlot(usAlice), swFresh, swThird); !errors.Is(err, ErrUserCredentialUnreadable) {
		t.Errorf("unreadable value: err = %v, want ErrUserCredentialUnreadable", err)
	}
}

// TestFileUserStore_SwapUser_WriteFails is the fail-closed rule of a value
// its API has replaced: when the new value cannot be written, the old one
// is not handed out again, and every read tries the write anew.
func TestFileUserStore_SwapUser_WriteFails(t *testing.T) {
	ctx := context.Background()
	s, dir := swStore(t)

	repair := swBreak(s)
	err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond)
	if !errors.Is(err, ErrUserCredentialSuperseded) || errors.Is(err, ErrUserCredentialChanged) {
		t.Fatalf("SwapUser while the file cannot be written: err = %v, want ErrUserCredentialSuperseded", err)
	}
	for range 2 {
		if got, err := s.GetUser(ctx, usSlot(usAlice)); !errors.Is(err, ErrUserCredentialSuperseded) || got != "" {
			t.Fatalf("GetUser while the new value is not stored = %q, %v, want ErrUserCredentialSuperseded and no value", got, err)
		}
	}
	// The file still holds the old value: a restart in this state reads it.
	swWant(t, usOpen(t, dir, usKey(1)), swFirst)

	repair()
	swWant(t, s, swSecond)
	swWant(t, usOpen(t, dir, usKey(1)), swSecond)
}

// TestFileUserStore_SupersededValueComesBack pins what the store does when
// a value its API has replaced is in the slot again, as after a change of
// the account that is undone: a reader gets the value that replaces it,
// and the file holds that value from then on.
func TestFileUserStore_SupersededValueComesBack(t *testing.T) {
	ctx := context.Background()
	put := func(t *testing.T, s *FileUserStore, value string) UserSnapshot {
		t.Helper()
		before, err := s.ChangeUser(ctx, UserChange{Put: map[UserSlot]string{usSlot(usAlice): value}})
		if err != nil {
			t.Fatal(err)
		}
		return before
	}

	t.Run("the change is undone after the renewal", func(t *testing.T) {
		s, dir := swStore(t)
		// The user saves the same value again; the check of the save
		// renews; the API then refuses the check and the save is undone.
		before := put(t, s, swFirst)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		swWant(t, s, swSecond)
		swWant(t, usOpen(t, dir, usKey(1)), swSecond)
	})

	t.Run("the renewal ends while the account holds another value", func(t *testing.T) {
		s, _ := swStore(t)
		// A renewal is under way when the user saves another value. Its
		// answer finds that value in the slot; then the save is undone.
		before := put(t, s, swFresh)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); !errors.Is(err, ErrUserCredentialChanged) {
			t.Fatalf("SwapUser = %v, want ErrUserCredentialChanged", err)
		}
		swWant(t, s, swFresh)
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		swWant(t, s, swSecond)
	})

	t.Run("two renewals back", func(t *testing.T) {
		s, _ := swStore(t)
		before := put(t, s, swFirst)
		for _, step := range [][2]string{{swFirst, swSecond}, {swSecond, swThird}} {
			if err := s.SwapUser(ctx, usSlot(usAlice), step[0], step[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		swWant(t, s, swThird)
	})

	t.Run("the user stores the replaced value again", func(t *testing.T) {
		s, _ := swStore(t)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		put(t, s, swFirst)
		swWant(t, s, swSecond)
	})

	t.Run("a value the user stores anew is kept", func(t *testing.T) {
		s, _ := swStore(t)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		put(t, s, swFresh)
		swWant(t, s, swFresh)
	})

	t.Run("a second renewal from a value that came back", func(t *testing.T) {
		s, _ := swStore(t)
		before := put(t, s, swFirst)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		// The save is undone, and before anybody reads the slot a renewal
		// from the value that came back ends: its answer is the newest word
		// on that value.
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swThird); err != nil {
			t.Fatal(err)
		}
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		swWant(t, s, swThird)
	})

	t.Run("a swap that lost to another one does not count", func(t *testing.T) {
		s, _ := swStore(t)
		before := put(t, s, swFirst)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swThird); !errors.Is(err, ErrUserCredentialChanged) {
			t.Fatalf("second swap from the same value = %v, want ErrUserCredentialChanged", err)
		}
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		swWant(t, s, swSecond)
	})

	t.Run("an API that issues a value again", func(t *testing.T) {
		s, _ := swStore(t)
		for _, step := range [][2]string{{swFirst, swSecond}, {swSecond, swFirst}} {
			if err := s.SwapUser(ctx, usSlot(usAlice), step[0], step[1]); err != nil {
				t.Fatal(err)
			}
		}
		// The value is valid again: a read returns it and writes nothing,
		// which it could not at this moment.
		swBreak(s)
		swWant(t, s, swFirst)
		swWant(t, s, swFirst)
	})

	t.Run("the write of the replacing value fails", func(t *testing.T) {
		s, _ := swStore(t)
		before := put(t, s, swFirst)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		repair := swBreak(s)
		if got, err := s.GetUser(ctx, usSlot(usAlice)); !errors.Is(err, ErrUserCredentialSuperseded) || got != "" {
			t.Fatalf("GetUser = %q, %v, want ErrUserCredentialSuperseded and no value", got, err)
		}
		repair()
		swWant(t, s, swSecond)
	})
}

// TestFileUserStore_SwapUser_ValueTheStoreCannotHold pins the way out when
// an API issues a value the store does not take: the replaced value is not
// handed out, and the slot works again once the user stores another one.
func TestFileUserStore_SwapUser_ValueTheStoreCannotHold(t *testing.T) {
	ctx := context.Background()
	s, _ := swStore(t)

	err := s.SwapUser(ctx, usSlot(usAlice), swFirst, strings.Repeat("x", MaxUserCredentialBytes+1))
	if !errors.Is(err, ErrUserCredentialSuperseded) {
		t.Fatalf("SwapUser = %v, want ErrUserCredentialSuperseded", err)
	}
	if got, err := s.GetUser(ctx, usSlot(usAlice)); !errors.Is(err, ErrUserCredentialSuperseded) || got != "" {
		t.Fatalf("GetUser = %q, %v, want ErrUserCredentialSuperseded and no value", got, err)
	}
	if err := s.PutUser(ctx, usSlot(usAlice), swFresh); err != nil {
		t.Fatal(err)
	}
	swWant(t, s, swFresh)
}

// TestFileUserStore_SwapUser_OneWins pins the comparison under concurrency:
// of several swaps from the same value exactly one succeeds.
func TestFileUserStore_SwapUser_OneWins(t *testing.T) {
	ctx := context.Background()
	s, _ := swStore(t)

	const swaps = 8
	errs := make([]error, swaps)
	var wg sync.WaitGroup
	for i := range swaps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.SwapUser(ctx, usSlot(usAlice), swFirst, fmt.Sprintf("%s-%d", swSecond, i))
		}()
	}
	wg.Wait()

	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrUserCredentialChanged):
			t.Errorf("a swap that lost: err = %v, want ErrUserCredentialChanged", err)
		}
	}
	if won != 1 {
		t.Errorf("%d swaps succeeded, want exactly one", won)
	}
}

// TestFileUserStore_SuccessorsAreBounded pins that the store remembers the
// newest few replacements per slot and no more, however long a chain gets.
func TestFileUserStore_SuccessorsAreBounded(t *testing.T) {
	ctx := context.Background()
	s, _ := swStore(t)
	const steps = 3 * maxSuccessors
	link := func(i int) string { return fmt.Sprintf("chain-%d", i) }
	value := swFirst
	for i := range steps {
		if err := s.SwapUser(ctx, usSlot(usAlice), value, link(i)); err != nil {
			t.Fatal(err)
		}
		value = link(i)
	}
	swWant(t, s, value)
	if got := len(s.rotation.successors[usSlot(usAlice)]); got != maxSuccessors {
		t.Errorf("the store remembers %d replacements of the slot, want %d", got, maxSuccessors)
	}

	// A value within the newest replacements leads to the newest one.
	if err := s.PutUser(ctx, usSlot(usAlice), link(steps-1-maxSuccessors)); err != nil {
		t.Fatal(err)
	}
	swWant(t, s, value)
	// One from before them is no longer known and is handed out as stored.
	if err := s.PutUser(ctx, usSlot(usAlice), link(0)); err != nil {
		t.Fatal(err)
	}
	swWant(t, s, link(0))
}

// TestFileUserStore_EmptiedSlotIsForgotten pins that the store keeps
// nothing in memory for a slot that holds nothing: not after its account
// was removed, not after a change that created it was undone, and not for
// a renewal that ends after either.
func TestFileUserStore_EmptiedSlotIsForgotten(t *testing.T) {
	ctx := context.Background()
	remembered := func(s *FileUserStore) int {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return len(s.rotation.successors)
	}

	t.Run("the account is removed", func(t *testing.T) {
		s, _ := swStore(t)
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		if removed, err := s.DeleteUser(ctx, usSlot(usAlice)); err != nil || !removed {
			t.Fatalf("DeleteUser = %v, %v", removed, err)
		}
		if n := remembered(s); n != 0 {
			t.Fatalf("the store remembers replacements for %d slots after the removal", n)
		}
		// A renewal that ends now finds no account and leaves nothing.
		if err := s.SwapUser(ctx, usSlot(usAlice), swSecond, swThird); !errors.Is(err, ErrUserCredentialChanged) {
			t.Fatalf("SwapUser on the removed account = %v, want ErrUserCredentialChanged", err)
		}
		if n := remembered(s); n != 0 {
			t.Fatalf("a renewal for a removed account left something for %d slots", n)
		}
		// The value stored anew is the user's word, not led to a token of
		// the removed account.
		if err := s.PutUser(ctx, usSlot(usAlice), swFirst); err != nil {
			t.Fatal(err)
		}
		swWant(t, s, swFirst)
	})

	t.Run("a change that created the account is undone", func(t *testing.T) {
		s := usOpen(t, t.TempDir(), usKey(1))
		before, err := s.ChangeUser(ctx, UserChange{Put: map[UserSlot]string{usSlot(usAlice): swFirst}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); err != nil {
			t.Fatal(err)
		}
		if err := s.RestoreUser(ctx, before); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetUser(ctx, usSlot(usAlice)); !errors.Is(err, ErrCredentialNotFound) {
			t.Fatalf("GetUser after the undo = %v, want ErrCredentialNotFound", err)
		}
		if n := remembered(s); n != 0 {
			t.Errorf("the store remembers replacements for %d slots after the undo", n)
		}
	})
}

// TestFileUserStore_LockUser pins the lock of a slot: one holder at a time,
// a waiter gives up with its context, other slots are not held up, and
// nothing is kept for a slot nobody holds.
func TestFileUserStore_LockUser(t *testing.T) {
	s, _ := swStore(t)
	unlock, err := s.LockUser(context.Background(), usSlot(usAlice))
	if err != nil {
		t.Fatal(err)
	}

	// The same slot, named the way a call names it, waits.
	same := UserSlot{UserID: usAlice, Backend: usBackend, Account: strings.ToUpper(usAccount), Name: usLower}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.LockUser(ctx, same); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second LockUser of a held slot: err = %v, want the context's deadline", err)
	}
	// Another slot does not.
	other, err := s.LockUser(context.Background(), usSlot(usBob))
	if err != nil {
		t.Fatalf("LockUser of another slot: %v", err)
	}
	other()

	got := make(chan error, 1)
	go func() {
		release, err := s.LockUser(context.Background(), same)
		if err == nil {
			release()
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("a second holder got the lock while it was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	unlock() // a second call changes nothing
	if err := <-got; err != nil {
		t.Fatalf("the waiter did not get the lock: %v", err)
	}

	s.rotation.mu.Lock()
	defer s.rotation.mu.Unlock()
	if len(s.rotation.locks) != 0 {
		t.Errorf("%d locks are kept although nobody holds one", len(s.rotation.locks))
	}
}

// TestFileUserStore_FailedEmptyingForgetsNothing pins that a slot is
// forgotten only once it is empty: when the write that empties it fails,
// the account is still there, and its replaced value is still not handed
// out.
func TestFileUserStore_FailedEmptyingForgetsNothing(t *testing.T) {
	ctx := context.Background()
	for name, empty := range map[string]func(s *FileUserStore) error{
		"removal": func(s *FileUserStore) error {
			_, err := s.DeleteUser(ctx, usSlot(usAlice))
			return err
		},
		"change": func(s *FileUserStore) error {
			_, err := s.ChangeUser(ctx, UserChange{Delete: []UserSlot{usSlot(usAlice)}})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := swStore(t)
			repair := swBreak(s)
			if err := s.SwapUser(ctx, usSlot(usAlice), swFirst, swSecond); !errors.Is(err, ErrUserCredentialSuperseded) {
				t.Fatalf("SwapUser = %v, want ErrUserCredentialSuperseded", err)
			}
			if err := empty(s); err == nil {
				t.Fatal("the slot was emptied although the file cannot be written")
			}
			if got, err := s.GetUser(ctx, usSlot(usAlice)); !errors.Is(err, ErrUserCredentialSuperseded) || got != "" {
				t.Fatalf("GetUser = %q, %v, want ErrUserCredentialSuperseded and no value", got, err)
			}
			repair()
			swWant(t, s, swSecond)
		})
	}
}

// failingRotator is a UserRotator whose swap fails with an error of its own.
type failingRotator struct {
	*FileUserStore
	err error
}

func (f failingRotator) SwapUser(context.Context, UserSlot, string, string) error { return f.err }

// TestUserScopedStore_SwapStoreFailure pins that an error of the store that
// says nothing about the value is reported as a failure of the store, not
// as a value the API has replaced.
func TestUserScopedStore_SwapStoreFailure(t *testing.T) {
	users, _ := swStore(t)
	s := NewUserScopedStore(instanceCreds{}, failingRotator{users, errors.New("store offline")}, usBackend, []string{usLower}, "")
	err := s.SwapCredential(context.Background(), usLower, TenantInfo{UserID: usAlice, Account: usAccount}, swFirst, swSecond)
	var uce *UserCredentialError
	if !errors.As(err, &uce) || uce.Reason != UserCredentialStoreFailed {
		t.Errorf("err = %v, want the reason %q", err, UserCredentialStoreFailed)
	}
}

// readOnlyUsers is a UserStore that cannot replace a value in place.
type readOnlyUsers struct{ UserStore }

// TestUserScopedStore_RotatingCredential pins what the scoped store does
// for a credential its API replaces: it works on a credential users store,
// for the account the call names, and never on one of the instance.
func TestUserScopedStore_RotatingCredential(t *testing.T) {
	ctx := context.Background()
	users, _ := swStore(t)
	if err := users.PutUser(ctx, usSlot(usBob), swFirst); err != nil {
		t.Fatal(err)
	}
	instance := instanceCreds{"MAIL_CLIENT_ID": "client"}
	s := NewUserScopedStore(instance, users, usBackend, []string{usLower}, "")
	const clientID = "mail_client_id"

	if !s.CanRotate(usLower) {
		t.Error("CanRotate = false for a credential users store")
	}
	if s.CanRotate(clientID) {
		t.Error("CanRotate = true for a credential of the instance")
	}
	if NewUserScopedStore(instance, readOnlyUsers{users}, usBackend, []string{usLower}, "").CanRotate(usLower) {
		t.Error("CanRotate = true over a user store that cannot replace a value")
	}

	alice := TenantInfo{UserID: usAlice, Account: usAccount}
	unlock, err := s.LockCredential(ctx, usLower, alice)
	if err != nil {
		t.Fatalf("LockCredential: %v", err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := users.LockUser(short, usSlot(usAlice)); err == nil {
		t.Error("LockCredential does not hold the lock of the user's slot")
	}
	unlock()

	if err := s.SwapCredential(ctx, usLower, alice, swFirst, swSecond); err != nil {
		t.Fatalf("SwapCredential: %v", err)
	}
	swWant(t, users, swSecond)
	if got, err := users.GetUser(ctx, usSlot(usBob)); err != nil || got != swFirst {
		t.Errorf("bob's slot = %q, %v, want it untouched", got, err)
	}

	if err := s.SwapCredential(ctx, clientID, alice, "client", "other"); err == nil {
		t.Error("a credential of the instance was replaced")
	}
	if _, err := s.LockCredential(ctx, clientID, alice); err == nil {
		t.Error("a credential of the instance was locked for renewal")
	}
	for name, tenant := range map[string]TenantInfo{
		"no user":    {Account: usAccount},
		"no account": {UserID: usAlice},
	} {
		if err := s.SwapCredential(ctx, usLower, tenant, swSecond, swThird); err == nil {
			t.Errorf("%s: the swap went through", name)
		}
	}
	if err := s.SwapCredential(ctx, usLower, alice, swFirst, swThird); !errors.Is(err, ErrUserCredentialChanged) {
		t.Errorf("stale value: err = %v, want ErrUserCredentialChanged", err)
	}

	// A value that cannot be read is reported as that, not as one the
	// store will hold back: nothing was compared and nothing remembered.
	otherKey := usOpen(t, filepath.Dir(users.path), usKey(2))
	err = NewUserScopedStore(instance, otherKey, usBackend, []string{usLower}, "").SwapCredential(ctx, usLower, alice, swSecond, swThird)
	var uce *UserCredentialError
	if !errors.As(err, &uce) || uce.Reason != UserCredentialUnreadable {
		t.Errorf("unreadable value: err = %v, want the reason %q", err, UserCredentialUnreadable)
	}
}

// TestUserScopedStore_SupersededCredential pins the error of a credential
// whose replacement could not be stored: the swap and every read answer
// with a UserCredentialError that says so, without the store's own error
// text, and never with ErrCredentialNotFound, which would send the call
// without authentication.
func TestUserScopedStore_SupersededCredential(t *testing.T) {
	ctx := context.Background()
	users, _ := swStore(t)
	s := NewUserScopedStore(instanceCreds{}, users, usBackend, []string{usLower}, "https://toolmesh.example.com/credentials")
	alice := TenantInfo{UserID: usAlice, Account: usAccount}

	superseded := func(t *testing.T, err error) {
		t.Helper()
		var uce *UserCredentialError
		if !errors.As(err, &uce) || uce.Reason != UserCredentialSuperseded {
			t.Fatalf("err = %v, want a UserCredentialError with the reason %q", err, UserCredentialSuperseded)
		}
		if errors.Is(err, ErrCredentialNotFound) {
			t.Fatal("the error wraps ErrCredentialNotFound: the request would go out without authentication")
		}
		if uce.Err == nil || !errors.Is(uce.Err, ErrUserCredentialSuperseded) {
			t.Errorf("Err = %v, want the store's error for the log", uce.Err)
		}
		msg := err.Error()
		for _, leaked := range []string{swFirst, swSecond, "gone", userFileName} {
			if strings.Contains(msg, leaked) {
				t.Errorf("the message carries %q: %s", leaked, msg)
			}
		}
		for _, want := range []string{usAlice, usAccount, usBackend, "https://toolmesh.example.com/credentials"} {
			if !strings.Contains(msg, want) {
				t.Errorf("the message does not name %q: %s", want, msg)
			}
		}
	}

	repair := swBreak(users)
	superseded(t, s.SwapCredential(ctx, usLower, alice, swFirst, swSecond))
	_, err := s.Get(ctx, usLower, alice)
	superseded(t, err)

	repair()
	if got, err := s.Get(ctx, usLower, alice); err != nil || got != swSecond {
		t.Errorf("Get once the store can be written = %q, %v, want %q", got, err, swSecond)
	}
}
