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

package config

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// envAccessAnnotations is the variable read by loadAccessAnnotations.
const envAccessAnnotations = "TOOLMESH_ACCESS_ANNOTATIONS"

// The hints TOOLMESH_ACCESS_ANNOTATIONS can give the tools of an access
// class under expose_tools. read, write, admin and dangerous are the hints
// tools/list gives those four classes by default.
const (
	// AccessHintsRead is readOnlyHint true: a client may call the tools
	// without asking its user.
	AccessHintsRead = "read"
	// AccessHintsAdditive is readOnlyHint false and destructiveHint false:
	// the tools change something but only add, they never delete or
	// overwrite.
	AccessHintsAdditive = "additive"
	// AccessHintsWrite is readOnlyHint false; destructiveHint keeps the
	// protocol's default, destructive.
	AccessHintsWrite = "write"
	// AccessHintsAdmin is readOnlyHint false and destructiveHint true, the
	// same hints as AccessHintsDangerous.
	AccessHintsAdmin = "admin"
	// AccessHintsDangerous is readOnlyHint false and destructiveHint true.
	AccessHintsDangerous = "dangerous"
	// AccessHintsNone states no hints: the protocol's defaults apply, not
	// read-only and destructive.
	AccessHintsNone = "none"
)

// AccessHintsValues lists the values an access class can be given with
// TOOLMESH_ACCESS_ANNOTATIONS.
func AccessHintsValues() []string {
	return []string{AccessHintsRead, AccessHintsAdditive, AccessHintsWrite, AccessHintsAdmin, AccessHintsDangerous, AccessHintsNone}
}

// loadAccessAnnotations reads TOOLMESH_ACCESS_ANNOTATIONS: comma-separated
// entries <class>=<hints> that give the tools of an access class under
// expose_tools other MCP hints than the default ones of the class. The
// class is matched as written, as the access field of a DADL or unit
// gives it; the hints value is one of AccessHintsValues, in any case.
// Unset or blank leaves AccessAnnotations nil.
//
// A malformed entry, an unknown hints value or a class named twice stops
// the start: the setting decides whether a client asks its user before a
// call, and a typo must not leave the operator on hints other than the
// ones they believe they set.
func (c *Config) loadAccessAnnotations() error {
	c.AccessAnnotations = nil
	raw := strings.TrimSpace(envStr(envAccessAnnotations, ""))
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		class, hints, ok := strings.Cut(item, "=")
		class = strings.TrimSpace(class)
		hints = strings.ToLower(strings.TrimSpace(hints))
		if !ok || class == "" || strings.ContainsAny(class, " \t") {
			return fmt.Errorf("invalid %s entry %q: must be <access class>=<hints>", envAccessAnnotations, item)
		}
		if !slices.Contains(AccessHintsValues(), hints) {
			return fmt.Errorf("invalid %s entry %q: hints must be one of %s", envAccessAnnotations, item, strings.Join(AccessHintsValues(), ", "))
		}
		if _, dup := out[class]; dup {
			return fmt.Errorf("invalid %s: access class %q is named twice", envAccessAnnotations, class)
		}
		out[class] = hints
	}
	if len(out) > 0 {
		c.AccessAnnotations = out
	}
	return nil
}

// AccessClassesMarkedReadOnly returns, sorted, the access classes other
// than read that TOOLMESH_ACCESS_ANNOTATIONS gives the hints of read. A
// client may call their tools under expose_tools without asking its user.
func (c *Config) AccessClassesMarkedReadOnly() []string {
	var out []string
	for class, hints := range c.AccessAnnotations {
		if hints == AccessHintsRead && class != AccessHintsRead {
			out = append(out, class)
		}
	}
	sort.Strings(out)
	return out
}
