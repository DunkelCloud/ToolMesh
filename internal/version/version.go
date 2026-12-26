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

// Package version holds build-time version information.
// Values are injected via -ldflags during compilation:
//
//	go build -ldflags "-X github.com/DunkelCloud/ToolMesh/internal/version.Version=1.0.0 ..."
package version

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// These variables are set at build time via -ldflags.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Number is the version of a release: major, minor and patch.
type Number [3]int

// literalRe matches the version of a release: optional v prefix,
// MAJOR.MINOR with optional .PATCH.
var literalRe = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?$`)

// Parse parses the version of a release. A missing patch component defaults
// to 0. Prerelease and build suffixes are not supported and report ok=false,
// and so do the versions of builds that are no release, such as "dev", the
// name of a branch, or what git describe says between two releases.
func Parse(s string) (n Number, ok bool) {
	m := literalRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Number{}, false
	}
	for i, part := range m[1:] {
		if part == "" {
			continue // optional patch
		}
		v, err := strconv.Atoi(part)
		if err != nil {
			return Number{}, false // digits only per regexp; guards absurd lengths
		}
		n[i] = v
	}
	return n, true
}

// Compare returns -1, 0, or 1 as n is less than, equal to, or greater than m.
func (n Number) Compare(m Number) int {
	return slices.Compare(n[:], m[:])
}
