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

package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/userlimit"
)

const (
	// maxUserSearches is how many searches of discover_tools run at once for
	// one user. One may take a CPU for maxDiscoverMatchTime.
	maxUserSearches = 2
	// searchWait is how long a search waits for the others of its user.
	searchWait = 5 * time.Second
)

// errSearchesRunning refuses a search after searchWait.
var errSearchesRunning = errors.New("your other searches are still running; try again when they have ended")

func newSearchLimit() *userlimit.Limit { return userlimit.New(maxUserSearches, 0, 0) }

// startSearch waits until a search of the user of ctx may run, for no longer
// than searchWait, and returns the function that ends it.
func startSearch(ctx context.Context, l *userlimit.Limit) (release func(), err error) {
	wait, cancel := context.WithTimeout(ctx, searchWait)
	defer cancel()
	release, err = l.Acquire(wait, 1)
	if err != nil && ctx.Err() == nil {
		err = errSearchesRunning
	}
	return release, err
}
