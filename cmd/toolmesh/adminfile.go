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

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/DunkelCloud/ToolMesh/internal/atomicfile"
)

// configFile is a configuration file a command changes.
type configFile struct {
	// path is the file as the settings name it, target the one behind it when
	// path is a link.
	path, target string
	// data is what it held when the command read it, and info its owner and
	// mode; info is nil when there was no file.
	data []byte
	info os.FileInfo
}

// The mode of a file a command creates. An existing file keeps its own.
const (
	modeSecretFile os.FileMode = 0o600 // hashes of passwords and keys
	modeConfigFile os.FileMode = 0o644
)

// errChangedMeanwhile keeps a command from writing over a change somebody
// else made after it read the file.
var errChangedMeanwhile = errors.New("the file was changed while this command ran; nothing was written, run the command again")

// openConfigFile reads a configuration file. One that does not exist is no
// error: the command creates it.
func openConfigFile(path string) (*configFile, error) {
	f := &configFile{path: path, target: path}
	if link, err := os.Lstat(path); err == nil && link.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("%s is a link that leads to no file: %s", path, reasonOf(err))
		}
		f.target = target
	}
	if err := f.read(); err != nil {
		return nil, fmt.Errorf("%s cannot be read: %s", path, reasonOf(err))
	}
	return f, nil
}

func (f *configFile) read() error {
	info, err := os.Stat(f.target)
	if errors.Is(err, os.ErrNotExist) {
		f.data, f.info = nil, nil
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("it is no regular file")
	}
	data, err := os.ReadFile(f.target)
	if err != nil {
		return err
	}
	f.data, f.info = data, info
	return nil
}

// replace writes the file in one step. It keeps the owner and the mode the
// file had; a new file gets mode and the owner of its directory, so that the
// administrator of a mounted directory can edit what a container created.
func (f *configFile) replace(data []byte, mode os.FileMode) error {
	err := atomicfile.Write(f.target, data, func(tmp string) error {
		if f.info != nil {
			mode = f.info.Mode().Perm()
			if err := atomicfile.CopyOwner(tmp, f.info); err != nil {
				return err
			}
		} else if dir, err := os.Stat(filepath.Dir(f.target)); err == nil {
			_ = atomicfile.CopyOwner(tmp, dir) // only root can, and only root has to
		}
		if err := os.Chmod(tmp, mode); err != nil {
			return err
		}
		now := configFile{target: f.target}
		if err := now.read(); err != nil {
			return err
		}
		if (now.info == nil) != (f.info == nil) || !bytes.Equal(now.data, f.data) {
			return errChangedMeanwhile
		}
		return nil
	})
	if err == nil || errors.Is(err, errChangedMeanwhile) {
		return err
	}
	return fmt.Errorf("%s cannot be written: %w%s", f.path, err, f.writeHint(err))
}

// writeHint says what to do about an error in writing the file.
func (f *configFile) writeHint(err error) string {
	switch {
	case errors.Is(err, syscall.EROFS):
		return "; the directory is mounted read-only here, as it is for the toolmesh service: with Compose, run the command with the service toolmesh-admin"
	case errors.Is(err, syscall.EBUSY):
		return "; the file is a mount of its own, which cannot be replaced: mount the directory instead"
	case errors.Is(err, os.ErrNotExist):
		return "; create the directory " + filepath.Dir(f.target) + " first"
	}
	return ""
}

// checkedChange compares the configuration before a change of one file with
// the one after it.
type checkedChange struct {
	// refused are the errors the change brings into the file, or into a file
	// of the entry it adds. With one, the change is not written.
	refused []finding
	// noticed is what else the change brings, in other files or as a warning.
	// What is about the environment is left out.
	noticed []finding
	// broken counts the errors the file had before.
	broken int
	// check is what the configuration after the change was checked with.
	check *configCheck
}

// checkChange checks the configuration with data in the place of the file at
// path, as "toolmesh check" does, and returns what is new in it. What was
// wrong before is no reason to refuse the change. also is another file whose
// errors are the change's own.
func checkChange(ctx context.Context, path string, data []byte, also string) checkedChange {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	_, before := checkConfigurationWith(ctx, nil)
	check, after := checkConfigurationWith(ctx, map[string][]byte{path: data})

	// The report can hide a part of a path.
	path, also = check.secrets.applyToPath(path), check.secrets.applyToPath(also)
	change := checkedChange{check: check}
	known := map[finding]int{}
	for _, f := range before.Findings {
		known[withoutPlace(f)]++
		if f.Severity == severityError && f.File == path {
			change.broken++
		}
	}
	for _, f := range after.Findings {
		if key := withoutPlace(f); known[key] > 0 {
			known[key]--
			continue
		}
		switch {
		case f.Severity == severityError && (f.File == path || also != "" && f.File == also):
			change.refused = append(change.refused, f)
		case f.File == "":
			// The command can run without the environment of the server, as
			// in the service toolmesh-admin.
		case f.Severity != severityInfo:
			change.noticed = append(change.noticed, f)
		}
	}
	return change
}

// withoutPlace returns a finding without what an edit in front of it changes:
// its line, and the numbers in its text, which can be lines and positions.
func withoutPlace(f finding) finding {
	f.Line = 0
	f.Message = numbers.ReplaceAllString(f.Message, "0")
	return f
}

var numbers = regexp.MustCompile(`\d+`)
