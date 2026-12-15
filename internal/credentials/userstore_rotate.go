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
	"slices"
	"sync"
)

// ErrUserCredentialChanged is returned by SwapUser when the slot does not
// hold the value the caller read: it was replaced or removed meanwhile.
var ErrUserCredentialChanged = errors.New("the stored user credential is not the one that was read")

// ErrUserCredentialSuperseded is returned for a stored value that its API
// has replaced while the value that takes its place is not in the store:
// writing it failed, or the store cannot hold it. The stored value no
// longer works at the API, so it is not handed out.
var ErrUserCredentialSuperseded = errors.New("the API has replaced the stored user credential, and the new one is not stored")

// UserRotator is a UserStore for values that an API replaces while ToolMesh
// runs, such as a refresh token that is issued anew with every token
// request and accepted once. Such a value needs three things that hold for
// the whole process, whichever backend adapter reads the store and however
// often the backends are loaded again:
//
//   - one caller at a time sends the value to the API (LockUser),
//   - the value the API issues takes the place of the one that was sent, and
//     of no other (SwapUser),
//   - a value the API has replaced is never read again: once SwapUser was
//     asked to replace it, GetUser returns what replaces it, also when the
//     write failed at first or when the replaced value came back into the
//     slot, as it does when a change of the account is undone, and fails as
//     long as that cannot be written.
type UserRotator interface {
	// LockUser makes the caller the only one that renews the value of slot
	// until it calls unlock. It fails when ctx ends first.
	LockUser(ctx context.Context, slot UserSlot) (unlock func(), err error)
	// SwapUser stores next in slot in place of prev, as one write: a reader
	// sees prev or next. When the slot does not hold prev, nothing is
	// written and the error wraps ErrUserCredentialChanged. When the slot
	// holds prev and next cannot be written, the error wraps
	// ErrUserCredentialSuperseded. In both cases the store remembers, while
	// the slot holds a value, that next replaces prev; after any other
	// error it remembers nothing.
	SwapUser(ctx context.Context, slot UserSlot, prev, next string) error
}

// successor is what an API issued in place of a value of a slot.
type successor struct {
	prev string
	// next is the value that replaces prev, "" when the store cannot hold
	// what the API issued; unfit then says why.
	next  string
	unfit error
}

// maxSuccessors bounds what the store remembers per slot: the newest
// replacements. One entry covers a change of the account that is undone
// right after a renewal; the others cover renewals that fall into the same
// moment.
const maxSuccessors = 4

// slotLock is the lock of one slot, a channel of one, and the number of
// callers that hold or wait for it.
type slotLock struct {
	ch   chan struct{}
	refs int
}

// rotation is what a FileUserStore keeps for values that are replaced while
// it runs. It lives in memory: after a restart the file is all there is.
type rotation struct {
	// successors holds, per slot that holds a value, the newest
	// replacements SwapUser was asked for, oldest first. No two entries of
	// a slot replace the same value, and no entry replaces the value the
	// newest one ends in, so following them never runs in a circle. A slot
	// that is emptied loses its entries (forget). Guarded by the store's mu.
	successors map[UserSlot][]successor

	mu    sync.Mutex
	locks map[UserSlot]*slotLock
}

// LockUser implements UserRotator.
func (s *FileUserStore) LockUser(ctx context.Context, slot UserSlot) (func(), error) {
	slot = slot.canonical()
	r := &s.rotation
	r.mu.Lock()
	if r.locks == nil {
		r.locks = map[UserSlot]*slotLock{}
	}
	l := r.locks[slot]
	if l == nil {
		l = &slotLock{ch: make(chan struct{}, 1)}
		r.locks[slot] = l
	}
	l.refs++
	r.mu.Unlock()
	leave := func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		l.refs--
		if l.refs == 0 {
			delete(r.locks, slot)
		}
	}
	select {
	case l.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-l.ch
				leave()
			})
		}, nil
	case <-ctx.Done():
		leave()
		return nil, fmt.Errorf("gave up waiting for another renewal of user credential %q of account %q at backend %q: %w", slot.Name, slot.Account, slot.Backend, ctx.Err())
	}
}

// remember notes that rec.next replaces rec.prev in slot. The caller holds
// s.mu.
func (s *FileUserStore) remember(slot UserSlot, rec successor) {
	r := &s.rotation
	if r.successors == nil {
		r.successors = map[UserSlot][]successor{}
	}
	// An earlier word on the same value is replaced. So is one that says
	// the new value is itself replaced: an API that issues a value again
	// has made it valid again.
	list := slices.DeleteFunc(r.successors[slot], func(other successor) bool {
		return other.prev == rec.prev || (rec.next != "" && other.prev == rec.next)
	})
	list = append(list, rec)
	if len(list) > maxSuccessors {
		list = slices.Clone(list[len(list)-maxSuccessors:])
	}
	r.successors[slot] = list
}

// forget drops what is remembered for slot. A slot that is emptied, because
// its account was removed or a change that created it was undone, holds
// nothing to protect, and the tokens of a removed account do not stay in
// memory. The caller holds s.mu.
func (s *FileUserStore) forget(slot UserSlot) {
	delete(s.rotation.successors, slot)
}

// successorOf returns what replaces value in slot, following replacements
// of replacements to the newest one. ok is false when the store was never
// asked to replace value. The caller holds s.mu.
func (s *FileUserStore) successorOf(slot UserSlot, value string) (rec successor, ok bool) {
	list := s.rotation.successors[slot]
	// At most one step per entry: a circle of replacements ends here too.
	for range list {
		i := slices.IndexFunc(list, func(other successor) bool { return other.prev == value })
		if i < 0 {
			break
		}
		rec, ok = list[i], true
		if rec.next == "" {
			break
		}
		value = rec.next
	}
	return rec, ok
}

// supersede writes rec.next into slot in place of the entry held, which
// holds a value rec.next replaces. The entry keeps the time the user stored
// it: the page shows when an account was stored, and a value an API issued
// is not one the user stored. The caller holds s.mu.
func (s *FileUserStore) supersede(slot UserSlot, held userFileEntry, rec successor) error {
	fail := func(err error) error {
		return fmt.Errorf("user credential %q of account %q at backend %q: %w: %w", slot.Name, slot.Account, slot.Backend, ErrUserCredentialSuperseded, err)
	}
	if rec.next == "" {
		return fail(rec.unfit)
	}
	e, err := s.seal(slot, rec.next)
	if err != nil {
		return fail(err)
	}
	e.UpdatedAt = held.UpdatedAt
	s.entries[slot] = e
	if err := s.save(); err != nil {
		// Memory follows the file (see PutUser).
		s.entries[slot] = held
		return fail(err)
	}
	return nil
}

// SwapUser implements UserRotator.
func (s *FileUserStore) SwapUser(_ context.Context, slot UserSlot, prev, next string) error {
	slot = slot.canonical()
	if err := checkSlot(slot); err != nil {
		return err
	}
	if prev == "" {
		return errors.New("user credential: the value to replace is empty")
	}
	rec := successor{prev: prev, next: next}
	if err := checkUserValue(next); err != nil {
		// The API has replaced prev all the same: it is not handed out
		// again, and the slot is usable once the user stores another value.
		rec.next, rec.unfit = "", err
	}
	// The value is compared and replaced under the lock: no other write
	// comes between the two.
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.entries[slot]
	if !ok {
		// The account is gone, and with it what there was to protect.
		return fmt.Errorf("user credential %q of account %q at backend %q is no longer stored: %w", slot.Name, slot.Account, slot.Backend, ErrUserCredentialChanged)
	}
	value, ok := s.open(held, slot)
	if !ok {
		return fmt.Errorf("user credential %q of account %q at backend %q was stored under another key, is damaged or is not in the form this ToolMesh stores: %w", slot.Name, slot.Account, slot.Backend, ErrUserCredentialUnreadable)
	}
	if value != prev {
		// The slot holds another value, as while the account is being
		// changed. If that change is undone, prev comes back, and GetUser
		// then has to know what replaces it. What is already known about
		// prev stays: this caller did not hold the value that counted.
		if _, known := s.successorOf(slot, prev); !known {
			s.remember(slot, rec)
		}
		return fmt.Errorf("user credential %q of account %q at backend %q was replaced meanwhile: %w", slot.Name, slot.Account, slot.Backend, ErrUserCredentialChanged)
	}
	// Remembered before the write: when it fails, the slot keeps prev, and
	// GetUser does not hand that out again.
	s.remember(slot, rec)
	return s.supersede(slot, held, rec)
}

// current returns the value of slot for a reader. superseded is true when
// the slot holds a value an API has replaced: the caller then writes what
// replaces it (renewed). The caller holds s.mu, for reading at least.
func (s *FileUserStore) current(slot UserSlot) (value string, superseded bool, err error) {
	e, ok := s.entries[slot]
	if !ok {
		return "", false, fmt.Errorf("user credential %q of account %q at backend %q: %w", slot.Name, slot.Account, slot.Backend, ErrCredentialNotFound)
	}
	value, ok = s.open(e, slot)
	if !ok {
		return "", false, fmt.Errorf("user credential %q of account %q at backend %q was stored under another key, is damaged or is not in the form this ToolMesh stores: %w", slot.Name, slot.Account, slot.Backend, ErrUserCredentialUnreadable)
	}
	_, superseded = s.successorOf(slot, value)
	return value, superseded, nil
}

// renewed writes what replaces the value of slot and returns it. It is the
// slow path of GetUser for a slot that holds a value an API has replaced:
// the write of the new value failed, or a change of the account was undone
// and brought the old value back.
func (s *FileUserStore) renewed(slot UserSlot) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, superseded, err := s.current(slot)
	if err != nil || !superseded {
		return value, err
	}
	rec, _ := s.successorOf(slot, value)
	if err := s.supersede(slot, s.entries[slot], rec); err != nil {
		return "", err
	}
	return rec.next, nil
}
