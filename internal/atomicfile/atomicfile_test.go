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
)

const testContent = "new"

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
		if err := Write(path, []byte(want), nil); err != nil {
			t.Fatal(err)
		}
		only(t, path, want)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info, err)
	}
}

func TestWrite_Before(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := Write(path, []byte("old"), nil); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	err := Write(path, []byte(testContent), func(tmp string) error {
		if data, err := os.ReadFile(tmp); err != nil || string(data) != testContent { //nolint:gosec // a file below t.TempDir()
			t.Errorf("the new file holds %q, %v", data, err)
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Errorf("error %v", err)
	}
	only(t, path, "old")
}

func TestWrite_Fails(t *testing.T) {
	dir := t.TempDir()
	if err := Write(filepath.Join(dir, "gone", "file"), nil, nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("without the directory: %v", err)
	}
	// A directory with something in it cannot be replaced.
	path := filepath.Join(dir, "file")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, nil, nil); err == nil {
		t.Error("a directory was replaced")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("%d files in the directory, %v", len(entries), err)
	}
}

func TestCopyOwner(t *testing.T) {
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "file")
	if err := Write(path, nil, func(tmp string) error { return CopyOwner(tmp, info) }); err != nil {
		t.Errorf("the owner of the directory: %v", err)
	}
	if err := CopyOwner(filepath.Join(dir, "gone"), info); err == nil && runtime.GOOS != "windows" {
		t.Error("no error for a file that is not there")
	}
}
