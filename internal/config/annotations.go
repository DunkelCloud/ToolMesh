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
	"unicode"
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

// specAccessClasses are the access classes the DADL specification defines.
// Their names are also the hints values that stand for their default hints.
var specAccessClasses = []string{AccessHintsRead, AccessHintsWrite, AccessHintsAdmin, AccessHintsDangerous}

// loadAccessAnnotations reads TOOLMESH_ACCESS_ANNOTATIONS: comma-separated
// entries <class>=<hints> that give the tools of an access class under
// expose_tools other MCP hints than the default ones of the class. The
// class is matched as written, as the access field of a DADL or unit
// gives it; the hints value is one of AccessHintsValues, in any case of
// its ASCII letters. Unset or blank leaves AccessAnnotations nil.
//
// What stops the start: a malformed entry, a class with a character other
// than printable ASCII (a space, a letter outside ASCII, an invisible
// character), a class that differs from one of the specification's
// classes only in case, an unknown hints value, a class named twice, and
// a value without any entry. The setting decides whether a client asks
// its user before a call, and an entry whose class matches no tool keeps
// the defaults in force. These refusals catch the typos that look right;
// any other misspelled class, which the parser cannot tell from a class
// of a DADL's own, is named in a warning at startup
// (Handler.SetAccessAnnotations).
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
		hints = strings.TrimSpace(hints)
		if !ok || class == "" {
			return fmt.Errorf("invalid %s entry %q: must be <access class>=<hints>", envAccessAnnotations, item)
		}
		// Printable ASCII only: an invisible character or a look-alike
		// letter (Cyrillic, a variation selector) would make a class that
		// matches no tool but prints like one that does.
		if strings.IndexFunc(class, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			return fmt.Errorf("invalid %s entry %q: the access class contains a space or a character other than printable ASCII; such a class cannot be named here", envAccessAnnotations, item)
		}
		for _, spec := range specAccessClasses {
			if class != spec && strings.EqualFold(class, spec) {
				return fmt.Errorf("invalid %s entry %q: access class %q differs from %q only in case; classes are matched as written", envAccessAnnotations, item, class, spec)
			}
		}
		if !isASCII(hints) || !slices.Contains(AccessHintsValues(), strings.ToLower(hints)) {
			return fmt.Errorf("invalid %s entry %q: hints must be one of %s", envAccessAnnotations, item, strings.Join(AccessHintsValues(), ", "))
		}
		if _, dup := out[class]; dup {
			return fmt.Errorf("invalid %s: access class %q is named twice", envAccessAnnotations, class)
		}
		out[class] = strings.ToLower(hints)
	}
	if len(out) == 0 {
		return fmt.Errorf("invalid %s: %q holds no <access class>=<hints> entry", envAccessAnnotations, raw)
	}
	c.AccessAnnotations = out
	return nil
}

// isASCII reports whether s holds only ASCII characters.
func isASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) < 0
}

// AccessClassesGiven returns, sorted, the access classes that
// TOOLMESH_ACCESS_ANNOTATIONS gives the hints value hints, other than a
// class of the specification given its own default hints (read=read).
// For AccessHintsRead these are the classes whose tools under
// expose_tools a client may call without asking its user; for
// AccessHintsAdditive those whose tools it is told only add.
func (c *Config) AccessClassesGiven(hints string) []string {
	var out []string
	for class, h := range c.AccessAnnotations {
		if h == hints && (class != hints || !slices.Contains(specAccessClasses, class)) {
			out = append(out, class)
		}
	}
	sort.Strings(out)
	return out
}
