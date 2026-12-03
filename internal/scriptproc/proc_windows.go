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

//go:build windows

package scriptproc

import (
	"os"
	"path/filepath"
)

// workerDir is the working directory of a worker: the root of the system
// drive.
func workerDir() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return filepath.VolumeName(root) + string(filepath.Separator)
	}
	return os.TempDir()
}

// killedBySystem reports false: Windows has no signal that tells an ending
// by the system from any other.
func killedBySystem(*os.ProcessState) bool { return false }
