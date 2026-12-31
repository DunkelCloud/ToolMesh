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
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashPassword(t *testing.T) {
	const password = "a-new-password" //nolint:gosec // test fixture, not a credential
	withCost := func(cost int) UserEntry {
		hash, err := bcrypt.GenerateFromPassword([]byte("x"), cost)
		if err != nil {
			t.Fatal(err)
		}
		return UserEntry{PasswordHash: string(hash)}
	}
	low, higher := withCost(bcrypt.MinCost), withCost(bcrypt.DefaultCost+1)
	for _, tt := range []struct {
		name   string
		others []UserEntry
		want   int
	}{
		{"the first user", nil, bcrypt.DefaultCost},
		{"as the others", []UserEntry{higher, higher, low}, bcrypt.DefaultCost + 1},
		{"not weaker than the default", []UserEntry{low}, bcrypt.DefaultCost},
	} {
		hash, err := HashPassword(password, tt.others)
		if err != nil {
			t.Fatal(err)
		}
		if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost != tt.want {
			t.Errorf("%s: cost %d, %v, want %d", tt.name, cost, err, tt.want)
		}
		if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
	for cost, want := range map[int]int{16: maxNewHashCost, 31: bcrypt.DefaultCost} {
		others := []UserEntry{{PasswordHash: fmt.Sprintf("$2a$%d$%s", cost, strings.Repeat("a", 53))}}
		if got := newHashCost(others); got != want {
			t.Errorf("next to a hash with the cost %d, the cost is %d, want %d", cost, got, want)
		}
	}
	if _, err := HashPassword(strings.Repeat("x", 73), nil); err == nil || !strings.Contains(err.Error(), "72 bytes") {
		t.Errorf("73 bytes: %v", err)
	}
}

func TestNewAPIKey(t *testing.T) {
	key, sum, err := NewAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := NewAPIKey()
	if err != nil || other == key {
		t.Errorf("the same key again, %v", err)
	}
	store, err := ParseAPIKeyStore([]byte("keys:\n  - key_sha256: "+sum+"\n    user_id: ci\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := store.Find(key); e == nil || e.UserID != "ci" || store.Find(other) != nil {
		t.Errorf("the key belongs to %+v", e)
	}
}
