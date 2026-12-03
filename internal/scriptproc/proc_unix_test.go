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

package scriptproc

import (
	"context"
	"encoding/json"
	"os"
	"syscall"
	"testing"
)

func init() {
	// The job ends its own process as the out-of-memory killer would.
	Register("test.sigkill", func(_ *Worker, _ json.RawMessage) (any, error) {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	})
}

func TestRunNamesWorkerEndedBySystem(t *testing.T) {
	_, err := Run(context.Background(), "test.sigkill", nil, Host{})
	assertExit(t, err, ErrKilled)
}
