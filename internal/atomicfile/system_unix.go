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

//go:build !windows

package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// CopyOwner gives an open file the owner and the group of the file like
// describes. A process that is not root can do that only for a file it owns
// anyway.
func CopyOwner(f *os.File, like os.FileInfo) error {
	want, ok := like.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if has, ok := info.Sys().(*syscall.Stat_t); ok && has.Uid == want.Uid && has.Gid == want.Gid {
		return nil
	}
	if err := f.Chown(int(want.Uid), int(want.Gid)); err != nil {
		return fmt.Errorf("keep the owner %d:%d of the file: %w", want.Uid, want.Gid, err)
	}
	return nil
}

// Lock keeps other processes that call Lock for the same directory waiting
// until unlock is called or this process ends, but no longer than their wait:
// everybody who can read the directory can take the lock and keep it, and
// must not stop anybody with it. Not every file system has locks, and not
// every directory can be read; Lock does nothing then.
func Lock(dir string, wait time.Duration) (unlock func()) {
	d, err := os.Open(dir) //nolint:gosec // the directory of a file the caller names
	if err != nil {
		return func() {}
	}
	unlock = func() { _ = d.Close() }
	for deadline := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // G115: a file descriptor is small
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case !errors.Is(err, syscall.EWOULDBLOCK):
			return unlock // with the lock, or on a file system that has none
		case time.Now().After(deadline):
			return unlock
		}
	}
}
