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
	"fmt"
	"os"
	"path/filepath"
)

// Write puts data into a new file next to path and renames it to path. The
// new file can be read and written by its owner only. before, when it is not
// nil, runs with the complete new file right before the rename, for the owner
// and the mode or a last check; with an error of it, path stays as it is.
func Write(path string, data []byte, before func(tmp string) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := fill(tmp, data); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write %s: %w", name, err)
	}
	if before != nil {
		if err := before(name); err != nil {
			_ = os.Remove(name)
			return err
		}
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	syncDir(dir)
	return nil
}

// fill writes data to the disk and closes the file.
func fill(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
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
