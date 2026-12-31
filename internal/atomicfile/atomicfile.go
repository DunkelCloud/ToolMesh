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

// Package atomicfile replaces files in one step: whoever reads one finds the
// earlier content or the new one, also after a crash, and never a part.
package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Hooks take part in a Write. With an error of one of them, the file stays as
// it is.
type Hooks struct {
	// Prepare gets the new file once its content is in it, for the owner and
	// the mode. It is the open file and not its path on purpose: whoever can
	// write to the directory can put a link in the place of the path, and
	// root would then change a file somewhere else.
	Prepare func(f *os.File) error
	// Last runs right before the new file takes the place of the old one.
	Last func() error
}

// ErrLocked says that another process holds the lock of a directory.
var ErrLocked = errors.New("another process is changing a file in this directory")

// errReplaced says that the new file is not at its path anymore.
var errReplaced = errors.New("somebody else replaced the new file while it was written")

// Write puts data into a new file next to path and renames it to path. The
// new file can be read and written by its owner only, unless a hook changes
// that.
func Write(path string, data []byte, hooks Hooks) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	// The file stays open until it is in place: as long as it is, no other
	// file can get its number, by which isStill knows it.
	defer func() { _ = tmp.Close() }()
	name := tmp.Name()
	info, err := fill(tmp, data, hooks.Prepare)
	if err == nil && runtime.GOOS == "windows" { // which renames closed files only
		err = tmp.Close()
	}
	if err == nil && hooks.Last != nil {
		err = hooks.Last()
	}
	if err == nil && !isStill(name, info) {
		err = errReplaced
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	syncDir(dir)
	return nil
}

// isStill reports whether the file at path is the one info is about.
func isStill(path string, info os.FileInfo) bool {
	now, err := os.Lstat(path)
	return err == nil && os.SameFile(info, now)
}

// fill writes data to the disk and returns which file it is in.
func fill(f *os.File, data []byte, prepare func(*os.File) error) (os.FileInfo, error) {
	info, err := f.Stat()
	if err == nil {
		_, err = f.Write(data)
	}
	if err != nil {
		return nil, fmt.Errorf("write %s: %w", f.Name(), err)
	}
	if prepare != nil {
		if err := prepare(f); err != nil {
			return nil, err
		}
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("write %s: %w", f.Name(), err)
	}
	return info, nil
}

// syncDir asks the operating system to write the directory itself to disk,
// so that a rename in it holds through a power loss. Without it the file
// can be the earlier one after a crash. Not every system can do this for a
// directory; the file is in place either way, so a failure changes nothing.
func syncDir(dir string) {
	d, err := os.Open(dir) //nolint:gosec // the directory of a file the caller names
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
