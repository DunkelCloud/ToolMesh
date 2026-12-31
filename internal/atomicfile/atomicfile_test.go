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

package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const (
	testContent = "new"
	onWindows   = "windows"
)

// only checks that the directory holds one file with the content.
func only(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // a file below t.TempDir()
	if err != nil || string(data) != want {
		t.Errorf("content %q, %v, want %q", data, err, want)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Errorf("%d files in the directory, %v", len(entries), err)
	}
}

func TestWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	for _, want := range []string{"old", testContent} {
		if err := Write(path, []byte(want), Hooks{}); err != nil {
			t.Fatal(err)
		}
		only(t, path, want)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != onWindows && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info, err)
	}
}

func TestWrite_Hooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := Write(path, []byte("old"), Hooks{}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	for name, hooks := range map[string]Hooks{
		"Prepare": {Prepare: func(f *os.File) error {
			if data, err := os.ReadFile(f.Name()); err != nil || string(data) != testContent {
				t.Errorf("the new file holds %q, %v", data, err)
			}
			return refused
		}},
		"Last": {Last: func() error { return refused }},
	} {
		if err := Write(path, []byte(testContent), hooks); !errors.Is(err, refused) {
			t.Errorf("%s: error %v", name, err)
		}
		only(t, path, "old")
	}
	if err := Write(path, []byte(testContent), Hooks{Prepare: func(f *os.File) error { return f.Chmod(0o640) }}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != onWindows && info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, %v", info, err)
	}
	only(t, path, testContent)
}

// Who can write to the directory can put a link in the place of the new file.
// What the hooks do must not reach the file behind it, and the link must not
// become the file.
func TestWrite_Replaced(t *testing.T) {
	dir := t.TempDir()
	path, victim := filepath.Join(dir, "file"), filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probe")
	if err := os.Symlink(victim, probe); err != nil {
		t.Skipf("no links here: %v", err)
	}
	_ = os.Remove(probe)
	swap := func() error {
		tmp, err := filepath.Glob(path + ".*.tmp")
		if err != nil || len(tmp) != 1 {
			t.Fatalf("%q, %v", tmp, err)
		}
		return errors.Join(os.Remove(tmp[0]), os.Symlink(victim, tmp[0]))
	}
	tests := map[string]Hooks{"at the end": {Last: swap}}
	if runtime.GOOS != onWindows { // which keeps an open file from being removed
		tests["while it is open"] = Hooks{Prepare: func(f *os.File) error {
			return errors.Join(swap(), f.Chmod(0o644))
		}}
	}
	for name, hooks := range tests {
		if err := Write(path, []byte(testContent), hooks); !errors.Is(err, errReplaced) {
			t.Errorf("%s: error %v", name, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("%s: %d files in the directory, %v", name, len(entries), err)
		}
	}
	info, err := os.Stat(victim)
	if err != nil || runtime.GOOS != onWindows && info.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the other file is %v, %v", info, err)
	}
}

func TestWrite_Fails(t *testing.T) {
	dir := t.TempDir()
	if err := Write(filepath.Join(dir, "gone", "file"), nil, Hooks{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("without the directory: %v", err)
	}
	// A directory with something in it cannot be replaced.
	path := filepath.Join(dir, "file")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, nil, Hooks{}); err == nil {
		t.Error("a directory was replaced")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("%d files in the directory, %v", len(entries), err)
	}
}

// A closed file shows whether CopyOwner asks the system at all where the test
// is not root and can give nothing away.
func TestCopyOwner(t *testing.T) {
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "file")) //nolint:gosec // a file below t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := CopyOwner(f, info); err != nil {
		t.Errorf("the owner of the directory: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CopyOwner(f, info); err == nil && runtime.GOOS != onWindows {
		t.Error("no error for a closed file")
	}
}

func TestLock(t *testing.T) {
	dir := t.TempDir()
	unlock, err := Lock(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		if _, err := Lock(dir, 30*time.Millisecond); !errors.Is(err, ErrLocked) {
			t.Errorf("a second lock: %v", err)
		}
	}
	time.AfterFunc(50*time.Millisecond, unlock)
	again, err := Lock(dir, 10*time.Second)
	if err != nil {
		t.Fatalf("after the first one is gone: %v", err)
	}
	again()
	if unlock, err := Lock(filepath.Join(dir, "gone"), 0); err != nil {
		t.Errorf("without the directory: %v", err)
	} else {
		unlock()
	}
}
