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

package yamlfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	testList = "users"
	testName = "username"
	testHash = "password_hash"
)

// testItem is the entry the tests add.
var testItem = []Field{{testName, "bob"}, {testHash, Quoted("$2a$10$x")}, {"roles", []string{"admin"}}}

// onlyItem is a document with only this entry.
const onlyItem = `users:
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
`

func TestAppendItem(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"no file", "", onlyItem},
		{"only comments", "# Users\n", `# Users
users:
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
`},
		{"behind the last entry", `# Users of the team
users:
  # The boss
  - username: 'alice' # since 2024
    password_hash: "$2a$12$y"   # rotated
    roles: [ admin,  ops ]
`, `# Users of the team
users:
  # The boss
  - username: 'alice' # since 2024
    password_hash: "$2a$12$y"   # rotated
    roles: [ admin,  ops ]
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
`},
		{"in front of the comments and keys behind the list", `users:
- username: alice
  roles:
    - admin
  # on leave

# Settings
other: 1
`, `users:
- username: alice
  roles:
    - admin
  # on leave
- username: bob
  password_hash: "$2a$10$x"
  roles: [admin]

# Settings
other: 1
`},
		{"entries with blank lines between them", `users:
  - username: alice

  # The second
  - username: carol
  # - username: dave
`, `users:
  - username: alice

  # The second
  - username: carol

  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
  # - username: dave
`},
		{"no line end at the end", "users:\n  - username: alice", `users:
  - username: alice
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
`},
		{"empty list", "users: [] # nobody\nother: 1\n", `users: # nobody
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
other: 1
`},
		{"empty list without a line end", "users: [ ]", onlyItem},
		{"null for a list", "users: null\n", onlyItem},
		{"nothing behind the key", "users:\n  # - username: example\n", `users:
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]
  # - username: example
`},
		{"no such key", "---\nother: 1\n\n# end\n", `---
other: 1
users:
  - username: bob
    password_hash: "$2a$10$x"
    roles: [admin]

# end
`},
		{"Windows line ends", "users:\r\n  - username: alice\r\n", "users:\r\n  - username: alice\r\n" +
			"  - username: bob\r\n    password_hash: \"$2a$10$x\"\r\n    roles: [admin]\r\n"},
		{"byte order mark", "\ufeffusers:\n  - username: alice\n", "\ufeffusers:\n  - username: alice\n" +
			"  - username: bob\n    password_hash: \"$2a$10$x\"\n    roles: [admin]\n"},
		{"anchors", "users:\n  - &a {username: alice}\n  - *a\n...\n", "users:\n  - &a {username: alice}\n  - *a\n" +
			"  - username: bob\n    password_hash: \"$2a$10$x\"\n    roles: [admin]\n...\n"},
		{"an anchor on the list", "users: &u\n  - username: alice\nmore: *u\n", "users: &u\n  - username: alice\n" +
			"  - username: bob\n    password_hash: \"$2a$10$x\"\n    roles: [admin]\nmore: *u\n"},
		{"text over several lines", "users:\n  - username: \"ali\n\n      ce\"\n    plan: |\n      a\n      b\n", "users:\n  - username: \"ali\n\n      ce\"\n    plan: |\n      a\n      b\n" +
			"  - username: bob\n    password_hash: \"$2a$10$x\"\n    roles: [admin]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AppendItem([]byte(tt.in), testList, testItem)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// Whatever a value looks like, it is read back as the text it was.
func TestAppendItem_Values(t *testing.T) {
	for _, v := range []string{
		"bob", "bob@example.com", "true", "null", "~", "yes", "no", "on", "y", "123", "1e5", "0x10", "1_000", "12:30:45", "2026-01-01", "",
		"a: b", "a #b", "#a", "- a", "*a", "&a", "!a", "%a", "@a", "`a", "[a]", "{a}", "a,b", `a"b`, "a'b", " a ", "Jörg", "日本", "a\tb", "a\nb", "a\u2028b", "\U0001f600", "<<", "off", "-1:20.5",
	} {
		item := []Field{{testName, v}, {testHash, Quoted(v)}, {"roles", []string{v, "x"}}}
		got, err := AppendItem([]byte("users:\n  - username: alice\n"), testList, item)
		if err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		var file struct {
			Users []struct {
				Username     string
				PasswordHash string `yaml:"password_hash"`
				Roles        []string
			}
		}
		if err := yaml.Unmarshal(got, &file); err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		if len(file.Users) != 2 || file.Users[1].Username != v || file.Users[1].PasswordHash != v || len(file.Users[1].Roles) != 2 || file.Users[1].Roles[0] != v {
			t.Errorf("%q is read back as %+v from\n%s", v, file.Users, got)
		}
	}
	// Other programs read these as something else when they are not quoted.
	for _, v := range []string{"yes", "Off", "n", "12:30:45", "<<"} {
		if got, err := AppendItem(nil, testList, []Field{{testName, v}}); err != nil || !strings.Contains(string(got), `"`+v+`"`) {
			t.Errorf("%s is written without quotes: %s, %v", v, got, err)
		}
	}
	if _, err := AppendItem(nil, testList, []Field{{"n", 1}}); err == nil {
		t.Error("a value of a type nobody writes is accepted")
	}
}

func TestRemoveItem(t *testing.T) {
	const three = `users:
  # The boss
  - username: alice
    roles: [admin]
    # may do everything

  # Our second
  - username: bob
    roles:
      - ops

  - username: carol # the last

# Settings
other: 1
`
	tests := []struct {
		name, in string
		item     int
		want     string
		comment  int
	}{
		{"the first", three, 0, `users:
  # The boss

  # Our second
  - username: bob
    roles:
      - ops

  - username: carol # the last

# Settings
other: 1
`, 2},
		{"one in the middle", three, 1, `users:
  # The boss
  - username: alice
    roles: [admin]
    # may do everything

  # Our second

  - username: carol # the last

# Settings
other: 1
`, 7},
		{"the last", three, 2, `users:
  # The boss
  - username: alice
    roles: [admin]
    # may do everything

  # Our second
  - username: bob
    roles:
      - ops

# Settings
other: 1
`, 0},
		{"the only one", "users: # the team\n- username: alice\n  # on leave\nother: 1\n", 0, "users: [] # the team\nother: 1\n", 0},
		{"another entry behind it, commented out", "users:\n- username: alice\n  # on leave\n  # - username: example\n  #   plan: free\n- username: bob\n", 0,
			"users:\n  # on leave\n  # - username: example\n  #   plan: free\n- username: bob\n", 0},
		{"another one commented out, its keys below the dash", "users:\n- username: alice\n  #-\n  #  username: example\n- username: bob\n", 0,
			"users:\n  #-\n  #  username: example\n- username: bob\n", 0},
		{"the only one, key in quotes", "\"users\" :\n- username: alice", 0, "\"users\" : []\n", 0},
		{"positions count mappings only", "users:\n  -\n  - username: alice\n  - text\n  - username: bob\n", 1, "users:\n  -\n  - username: alice\n  - text\n", 0},
		{"dash on a line of its own", "users:\n  - username: alice\n  -\n    username: bob\n", 1, "users:\n  - username: alice\n", 0},
		{"Windows line ends", "users:\r\n  - username: alice\r\n  - username: bob\r\n", 0, "users:\r\n  - username: bob\r\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, comment, err := RemoveItem([]byte(tt.in), testList, tt.item)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want || comment != tt.comment {
				t.Errorf("comment above in line %d, want %d, got\n%s\nwant\n%s", comment, tt.comment, got, tt.want)
			}
		})
	}
}

func TestSetText(t *testing.T) {
	tests := []struct {
		name, in string
		item     int
		want     string
	}{
		{"in double quotes", "users:\n  - username: a\n    password_hash: \"x \\\" y\" # old\n    plan: pro\n", 0, "users:\n  - username: a\n    password_hash: \"new\" # old\n    plan: pro\n"},
		{"in single quotes", "users:\n  - username: a\n    password_hash: 'it''s'\n", 0, "users:\n  - username: a\n    password_hash: \"new\"\n"},
		{"plain", "users:\n  - username: a\n  - username: b\n    password_hash: $2a$10$x # old\n", 1, "users:\n  - username: a\n  - username: b\n    password_hash: \"new\" # old\n"},
		{"behind letters of several bytes", "users:\n  - {username: jörg, password_hash: x}\n", 0, "users:\n  - {username: jörg, password_hash: \"new\"}\n"},
		{"nothing behind the key", "users:\n  - password_hash: # none\n    username: a\n", 0, "users:\n  - password_hash: \"new\" # none\n    username: a\n"},
		{"a tilde", "users:\n  - password_hash: ~\n    username: a\n", 0, "users:\n  - password_hash: \"new\"\n    username: a\n"},
		{"not there", "users:\n  - username: a\n    roles:\n      - x\n\n  - username: b\n", 0, "users:\n  - username: a\n    roles:\n      - x\n    password_hash: \"new\"\n\n  - username: b\n"},
		{"not there, no line end", "users:\n  - username: a", 0, "users:\n  - username: a\n    password_hash: \"new\"\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SetText([]byte(tt.in), testList, tt.item, testHash, "new")
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// What cannot be edited without touching something else is refused, with the
// line it is about.
func TestEdit_Refused(t *testing.T) {
	const (
		noEntry    = "the list users has no entry 1"
		notOneLine = "is not written on one line"
	)
	appendItem := func(in string) error {
		_, err := AppendItem([]byte(in), testList, testItem)
		return err
	}
	remove := func(in string) error {
		_, _, err := RemoveItem([]byte(in), testList, 0)
		return err
	}
	set := func(in string) error {
		_, err := SetText([]byte(in), testList, 0, testHash, "new")
		return err
	}
	tests := []struct {
		name string
		edit func(string) error
		in   string
		want string
	}{
		{"entries in brackets", appendItem, "users: [{username: a}]\n", "line 1: the list users is written in brackets"},
		{"a list that is merged in", appendItem, "x: &x\n  users:\n    - username: alice\n<<: *x\n", "no key users of its own and takes over other keys"},
		{"no list", appendItem, "users: alice\n", "line 1: users is no list"},
		{"a mapping", appendItem, "x: 1\nusers:\n  alice: {}\n", "line 2: users is no list"},
		{"a list at the top", appendItem, "- username: a\n", "line 1: the file is not written as keys"},
		{"braces at the top", appendItem, "{users: []}\n", "line 1: the file is not written as keys"},
		{"an alias", appendItem, "x: &x []\nusers: *x\n", "users is no list"},
		{"an empty list over two lines", appendItem, "users: [\n]\n", "line 1: the empty list is not written as []"},
		{"the key twice", appendItem, "users: []\nusers: []\n", "is already set in line 1"},
		{"two documents", appendItem, "users: []\n---\nusers: []\n", "a second YAML document"},
		{"not YAML", appendItem, "users: [\n", "the file is not valid YAML"},
		{"not UTF-8", appendItem, "users: [] # J\xf6rg\n", "not UTF-8"},
		{"a text that ends like a comment", appendItem, "users:\n  - username: |\n      a\n\n      # b\n", "cannot change without touching something else"},
		{"no such entry", remove, "users:\n  - text\n", noEntry},
		{"no such list", remove, "other: 1\n", noEntry},
		{"no file", remove, "", noEntry},
		{"others refer to the entry", remove, "users:\n  - &a {username: a}\n  - *a\n", "cannot change without touching something else"},
		{"the entry is an alias", set, "x: &x {username: a}\nusers:\n  - *x\n", "line 3: the entry refers to another one"},
		{"the value is an alias", set, "x: &x y\nusers:\n  - password_hash: *x\n", "password_hash: line 3: the value is no plain text"},
		{"others refer to the value", set, "users:\n  - password_hash: &x y\n    username: *x\n", "password_hash: line 2: the value is no plain text"},
		{"a value over several lines", set, "users:\n  - password_hash: >\n      a\n", notOneLine},
		{"a quoted value over several lines", set, "users:\n  - password_hash: \"a\n      b\"\n", notOneLine},
		{"a value with a tag", set, "users:\n  - password_hash: !!str x\n", notOneLine},
		{"not there, in braces", set, "users:\n  - {username: a}\n", "line 2: the entry is written in braces and has no password_hash"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.edit(tt.in)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one with %q", err, tt.want)
			}
		})
	}
}

// The example files are what most installations start from.
func TestEdit_ExampleFiles(t *testing.T) {
	for file, list := range map[string]string{"users.yaml.example": testList, "apikeys.yaml.example": "keys", "backends.yaml.example": "backends"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "config", file)) //nolint:gosec // a file of the repository
		if err != nil {
			t.Fatal(err)
		}
		added, err := AppendItem(data, list, []Field{{"name", "new"}})
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		assertKept(t, file, string(data), string(added))
		n := strings.Count(string(added), "\n") - strings.Count(string(data), "\n")
		if n < 1 || n > 2 {
			t.Errorf("%s: %d lines added", file, n)
		}
		root, err := rootOf(string(added))
		if err != nil {
			t.Fatal(err)
		}
		last, _ := value(root, list)
		back, _, err := RemoveItem(added, list, len(last.Content)-1)
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		// A key with nothing behind it is an empty list afterwards.
		if want := strings.Replace(string(data), "\n"+list+":\n  #", "\n"+list+": []\n  #", 1); string(back) != want {
			t.Errorf("%s: adding an entry and removing it changed the file:\n%s", file, back)
		}
	}
}

// assertKept checks that all lines of short are in long, in their order.
func assertKept(t *testing.T, name, short, long string) {
	t.Helper()
	rest := strings.SplitAfter(long, "\n")
	for _, line := range strings.SplitAfter(short, "\n") {
		found := false
		for len(rest) > 0 && !found {
			found = rest[0] == line
			rest = rest[1:]
		}
		if !found {
			t.Errorf("%s: the line %q is gone", name, line)
			return
		}
	}
}

// FuzzAppendItem looks for a document an edit damages: whatever is accepted
// has all of its lines afterwards and one entry more.
func FuzzAppendItem(f *testing.F) {
	for _, s := range []string{"", "users:\n  - username: a\n", "users: []\n", "users:\n- a: |\n    # x\n# y\nz: 1\n", "users: &a\n  - *b\n", "# x\r\nusers:\r\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := AppendItem([]byte(in), testList, testItem)
		if err != nil {
			return
		}
		before, err := rootOf(strings.TrimPrefix(in, utf8BOM))
		if err != nil {
			t.Fatalf("a document that does not parse was changed: %q", in)
		}
		after, err := rootOf(strings.TrimPrefix(string(got), utf8BOM))
		if err != nil {
			t.Fatalf("%q became %q, which does not parse: %v", in, got, err)
		}
		n := 0
		if before != nil {
			if list, _ := value(before, testList); list != nil {
				n = len(list.Content)
			}
		}
		list, _ := value(after, testList)
		if list == nil || len(list.Content) != n+1 {
			t.Fatalf("%q became %q", in, got)
		}
		back, _, err := RemoveItem(got, testList, mappings(list)-1)
		if err != nil {
			t.Fatalf("%q became %q, from which the entry cannot be removed: %v", in, got, err)
		}
		if _, err := rootOf(strings.TrimPrefix(string(back), utf8BOM)); err != nil {
			t.Fatalf("%q became %q and then %q: %v", in, got, back, err)
		}
	})
}

func mappings(list *yaml.Node) int {
	n := 0
	for _, c := range list.Content {
		if resolve(c).Kind == yaml.MappingNode {
			n++
		}
	}
	return n
}
