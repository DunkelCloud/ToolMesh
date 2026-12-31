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
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"syscall"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/atomicfile"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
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

// lockWait is how long a command waits for another one that replaces a file,
// which takes that one a moment.
const lockWait = 5 * time.Second

// openConfigFile reads a configuration file. One that does not exist is no
// error: the command creates it. A link is followed within its directory
// only: whoever can write there could otherwise have a command that runs as
// root change a file somewhere else.
func openConfigFile(path string) (*configFile, error) {
	f := &configFile{path: path, target: path}
	if link, err := os.Lstat(path); err == nil && link.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("%s is a link that leads to no file: %s", path, reasonOf(err))
		}
		if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err != nil || filepath.Dir(target) != dir {
			return nil, fmt.Errorf("%s is a link into another directory, which this command does not follow; run it with the path of the file itself, %s, in the setting", path, target)
		}
		f.target = target
	}
	if err := f.read(); err != nil {
		return nil, fmt.Errorf("%s cannot be read: %s", path, reasonOf(err))
	}
	return f, nil
}

var errNoFile = errors.New("it is no regular file")

func (f *configFile) read() error {
	f.data, f.info = nil, nil
	info, err := os.Stat(f.target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !info.Mode().IsRegular(): // opening a pipe would wait for its other end
		return errNoFile
	}
	file, err := os.Open(f.target)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	// The owner and the mode are those of the file the content is from, also
	// when another one has taken its place since.
	if info, err = file.Stat(); err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errNoFile
	}
	data, err := io.ReadAll(file)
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
	dir := filepath.Dir(f.target)
	var unlock func()
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	err := atomicfile.Write(f.target, data, atomicfile.Hooks{
		Prepare: func(tmp *os.File) error {
			if f.info != nil {
				mode = f.info.Mode().Perm()
				if err := atomicfile.CopyOwner(tmp, f.info); err != nil {
					return err
				}
			} else if info, err := os.Stat(dir); err == nil {
				_ = atomicfile.CopyOwner(tmp, info) // only root can, and only root has to
			}
			return tmp.Chmod(mode)
		},
		Last: func() error {
			// From this look at the file to its replacement, no other command
			// may replace it.
			unlock = atomicfile.Lock(dir, lockWait)
			now := configFile{target: f.target}
			if err := now.read(); err != nil {
				return err
			}
			if (now.info == nil) != (f.info == nil) || !bytes.Equal(now.data, f.data) {
				return errChangedMeanwhile
			}
			return nil
		},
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

// edit is a change of one configuration file a command has prepared.
type edit struct {
	file *configFile
	data []byte
	// mode is the mode of the file when the command creates it.
	mode os.FileMode
	// also is a file the new entry needs: with an error in it, also one from
	// before, the change is refused.
	also string
	// done says what the command did, and inForce when a running ToolMesh
	// takes it up.
	done, inForce string
	// after says what else there is to say about the change, also with
	// --dry-run.
	after func(checkedChange) error
}

// sameEntries returns an error unless a loader of the server reads the
// entries want from the new content of a file. The edit itself compares the
// YAML; this compares what ToolMesh makes of it.
func sameEntries[T any](f *configFile, data []byte, read func([]byte) ([]T, error), want []T) error {
	got, err := read(data)
	if err != nil || len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
		return fmt.Errorf("%s is written in a way this command cannot change without touching something else; edit the file by hand", f.path)
	}
	return nil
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
	// errors counts the errors the file has with the change, all of them from
	// before unless the change is refused.
	errors int
	// notReloaded says that a running ToolMesh does not put the file in
	// force, although it would start with it.
	notReloaded bool
	// check is what the configuration after the change was checked with.
	check *configCheck
}

// checkChange checks the configuration with an edit, as "toolmesh check"
// does, and returns what is new in it. What was wrong before is no reason to
// refuse the change.
func (a *admin) checkChange(e *edit) checkedChange {
	ctx, cancel := context.WithTimeout(a.ctx, checkTimeout)
	defer cancel()
	path := e.file.path
	_, before := checkConfigurationWith(ctx, checkInput{openStore: a.store.open})
	check, after := checkConfigurationWith(ctx, checkInput{openStore: a.store.open, instead: map[string][]byte{path: e.data}})
	change := checkedChange{check: check, notReloaded: check.notReloaded[path]}

	// The report can hide a part of a path.
	path, also := check.secrets.applyToPath(path), check.secrets.applyToPath(e.also)
	change.errors = errorsIn(after, path)
	more := change.errors > errorsIn(before, path)
	known := map[finding]int{}
	for _, f := range before.Findings {
		known[withoutPlace(f)]++
	}
	for _, f := range after.Findings {
		if also != "" && f.File == also && f.Severity == severityError {
			change.refused = append(change.refused, f)
			continue
		}
		if key := withoutPlace(f); known[key] > 0 {
			known[key]--
			continue
		}
		switch {
		case f.File == "":
			// The command can run without the environment of the server, as
			// in the service toolmesh-admin.
		case f.Severity == severityError && f.File == path:
			// Not more of them than before is an old mistake that now reads
			// differently, such as an entry that is there twice and was
			// there three times.
			if more {
				change.refused = append(change.refused, f)
			}
		case f.Severity != severityInfo:
			change.noticed = append(change.noticed, f)
		}
	}
	return change
}

// errorsIn counts the errors in a file.
func errorsIn(r checkReport, path string) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity == severityError && f.File == path {
			n++
		}
	}
	return n
}

// onceStore opens the credential store once for all checks of a command:
// with CREDENTIAL_STORE=command that runs a program, which can take its time
// or issue something new at every run.
type onceStore struct {
	opened bool
	store  credentials.CredentialStore
	err    error
}

func (s *onceStore) open(cfg *config.Config) (credentials.CredentialStore, error) {
	if !s.opened {
		s.opened = true
		s.store, _, s.err = openCredentialStore(cfg)
	} else if keys, ok := s.store.(credentials.KeyLookup); ok {
		cfg.ApplySecrets(keys.LookupKey)
	}
	return s.store, s.err
}

// withoutPlace returns a finding without what an edit in front of it changes:
// its line, and the numbers in its text, which can be lines and positions.
func withoutPlace(f finding) finding {
	f.Line = 0
	f.Message = numbers.ReplaceAllString(f.Message, "0")
	return f
}

var numbers = regexp.MustCompile(`\d+`)
