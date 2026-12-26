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
	"slices"
	"strings"
	"testing"
)

const testKeySum = "00000000000000000000000000000000000000000000000000000000000000aa"

// CheckAPIKeys returns every entry the server refuses the file for,
// ParseAPIKeyStore the first.
func TestCheckAPIKeys(t *testing.T) {
	doc := []byte(`keys:
  - user_id: a
    key_sha256: abc
  - user_id: b
    key_sha256: "` + testKeySum + `"
  - user_id: c
    key_sha256: "` + strings.ToUpper(testKeySum) + `"
  - user_id: d
  - user_id: e
    key_hash: plain
`)
	store, refused, err := CheckAPIKeys(doc, nil)
	if err != nil {
		t.Fatal(err)
	}
	at := make([]int, 0, len(refused))
	for _, p := range refused {
		at = append(at, p.Index)
	}
	if want := []int{0, 2}; !slices.Equal(at, want) {
		t.Errorf("refused entries %v, want %v: %+v", at, want, refused)
	}
	if got := store.Summary(); got.Indexed != 1 || !slices.Equal(got.UnusableAt, []int{3, 4}) || !slices.Equal(got.Unusable, []string{"d", "e"}) {
		t.Errorf("Summary() = %+v", got)
	}
	if _, err := ParseAPIKeyStore(doc, nil); err == nil || err.Error() != refused[0].Text {
		t.Errorf("ParseAPIKeyStore = %v, want %q", err, refused[0].Text)
	}
	if _, _, err := CheckAPIKeys([]byte("keys: abc"), nil); err == nil {
		t.Error("a file that does not decode is no error")
	}
}

func TestEntryProblems(t *testing.T) {
	users, err := ParseUserStore([]byte("users:\n  - username: a\n  - username: a\n  - company: b\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	problems := users.EntryProblems()
	at := make([]int, 0, len(problems))
	for _, p := range problems {
		at = append(at, p.Index)
	}
	if want := []int{1, 2}; !slices.Equal(at, want) {
		t.Errorf("users: entries %v, want %v", at, want)
	}
	for _, data := range []string{"", "user: []\n"} {
		users, err := ParseUserStore([]byte(data), nil)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := ParseAPIKeyStore([]byte(data), nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string][]EntryProblem{"users": users.EntryProblems(), "keys": keys.EntryProblems()} {
			if len(got) != 1 || got[0].Index != -1 {
				t.Errorf("%s of %q: %+v, want one problem about the whole file", name, data, got)
			}
		}
	}
	if (*UserStore)(nil).EntryProblems() != nil || (*APIKeyStore)(nil).EntryProblems() != nil {
		t.Error("a store that is not there has problems")
	}
}
