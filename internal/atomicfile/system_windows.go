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
	"os"
	"time"
)

// CopyOwner does nothing on Windows, where a new file gets its rights from
// the directory.
func CopyOwner(*os.File, os.FileInfo) error { return nil }

// Lock does nothing on Windows, where a directory cannot be locked.
func Lock(string, time.Duration) (unlock func(), err error) { return func() {}, nil }
