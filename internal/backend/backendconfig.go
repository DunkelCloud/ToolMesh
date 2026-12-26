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

package backend

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// ErrDuplicateBackendName is the error CheckBackendNames, and with it
// UnmarshalBackendConfig, wraps when two entries of a backends list have
// the same name.
var ErrDuplicateBackendName = errors.New("entries share a name")

// ErrBackendNameSpaces is the error CheckBackendNames, and with it
// UnmarshalBackendConfig, wraps when the name of an entry starts or ends
// with white space. The unit loader wraps it for such a unit name.
var ErrBackendNameSpaces = errors.New("name has spaces around it")

// entryNameKey is the key of a backends entry that holds its name.
const entryNameKey = "name"

// CheckBackendNames refuses a document with a backends list, a
// backends.yaml or a unit.yaml, in which two entries have the same name,
// whatever their transports, or in which a name starts or ends with white
// space. The error names every shared name with the lines of all its
// entries, or the line of the name with white space around it.
//
// The loaders key the backends by name, and so do the health monitor and
// the telemetry. Of two REST or two MCP entries with one name, the later one
// would replace the earlier one, and a restriction written in the earlier
// entry (include_tools, allowed_hosts, credentials) would read as in force
// while it is not; of a REST and an MCP entry, calls of the MCP server's
// tools would be routed to the REST backend.
//
// Names are compared as written, as tool calls are routed. Names that
// differ in case or in "-" and "_" are distinct backends with distinct tool
// names, each with its own settings in force. Where such names meet, neither
// replaces the other: a credential in the namespace they share belongs to
// neither of them (dadl.CredentialOwners), and of two tools with one
// execute_code name a fixed rule picks one and the log warns about the
// other. White space around a name is the one difference the credential
// namespaces ignore: "api" and "api " would be two backends that both own
// the credentials of "api", each with only its own restrictions. Such a
// name is refused; a tool name should not contain white space anyway.
//
// The check covers one list. A backend of a unit.yaml may have the name of
// a backends.yaml entry or of a backend of another unit: it is a backend of
// its own, private to its unit, so neither replaces the other. It shares the
// credential namespace of that name, though: both read its credentials,
// each with only the restrictions of its own entry. That is how a unit uses
// the credentials of a backend; a unit backend with a name of its own reads
// them only where its entry lists them.
//
// The caller has decoded the document already, so a document this function
// cannot read is not expected. It is refused rather than passed, so that no
// entry escapes the check.
func CheckBackendNames(data []byte) error {
	problems, shared := backendNameProblems(data)
	if len(problems) > 0 {
		return yamlfile.First(problems)
	}
	if len(shared) == 0 {
		return nil
	}
	return sharedNamesError(shared)
}

// sharedName is a name that several entries have, and where they have it.
type sharedName struct {
	name string
	at   []position
}

// sharedNamesError is the error about names that entries share.
func sharedNamesError(shared []sharedName) error {
	parts := make([]string, len(shared))
	for i, s := range shared {
		parts[i] = fmt.Sprintf("%q in lines %s", s.name, joinPositions(s.at))
	}
	return fmt.Errorf("%w: %s; every entry needs a name of its own, so remove or rename all but one of them",
		ErrDuplicateBackendName, strings.Join(parts, ", "))
}

// backendNameProblems reads the names of a backends list for
// CheckBackendNames. It returns the names that cannot be read or have white
// space around them, and the names that entries share, both in the order of
// the document.
func backendNameProblems(data []byte) (problems []yamlfile.Problem, shared []sharedName) {
	var doc struct {
		Backends []yaml.Node `yaml:"backends"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return []yamlfile.Problem{{Line: yamlfile.LineOf(err), Err: fmt.Errorf("read the names of the backends: %w", err)}}, nil
	}
	at := make(map[string][]position)
	var names []string // in the order of their first entry
	for i := range doc.Backends {
		item := &doc.Backends[i]
		// Decoding the item, rather than reading its scalar, gives the name
		// exactly as the loaders see it, also from an alias or a merge key.
		var entry struct {
			Name string `yaml:"name"`
		}
		if err := item.Decode(&entry); err != nil {
			problems = append(problems, yamlfile.Problem{Line: item.Line, Err: fmt.Errorf("line %d: read the name of the backend: %w", item.Line, err)})
			continue
		}
		if entry.Name == "" {
			continue // an entry without a name is refused by its loader
		}
		pos := entryNamePosition(item)
		if strings.TrimSpace(entry.Name) != entry.Name {
			problems = append(problems, yamlfile.Problem{Line: pos.line, Err: fmt.Errorf("line %d: %w: %q; remove them (credential namespaces ignore them, and tool names should not contain them)",
				pos.line, ErrBackendNameSpaces, entry.Name)})
			continue
		}
		if _, seen := at[entry.Name]; !seen {
			names = append(names, entry.Name)
		}
		at[entry.Name] = append(at[entry.Name], pos)
	}
	for _, n := range names {
		if p := at[n]; len(p) > 1 {
			shared = append(shared, sharedName{name: n, at: p})
		}
	}
	return problems, shared
}

// position is where the name of an entry is written.
type position struct {
	line, column int
}

// entryNamePosition returns the position of an entry's name key, or that of
// the entry itself when it takes its name from an alias or a merge key.
func entryNamePosition(item *yaml.Node) position {
	if item.Kind == yaml.MappingNode {
		for j := 0; j+1 < len(item.Content); j += 2 {
			if k := item.Content[j]; k.Value == entryNameKey {
				return position{line: k.Line, column: k.Column}
			}
		}
	}
	return position{line: item.Line, column: item.Column}
}

// joinPositions lists the positions of a name for a message by their lines,
// "4 and 9" or "4, 9 and 13", and with their columns when two of them share
// a line, as in a flow-style list: "1 (column 13) and 1 (column 57)".
func joinPositions(ps []position) string {
	withColumns := false
	lines := make(map[int]bool, len(ps))
	for _, p := range ps {
		withColumns = withColumns || lines[p.line]
		lines[p.line] = true
	}
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p.line)
		if withColumns {
			s[i] += " (column " + strconv.Itoa(p.column) + ")"
		}
	}
	if len(s) == 1 {
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}
