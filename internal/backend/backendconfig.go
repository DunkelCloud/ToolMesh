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
)

// ErrDuplicateBackendName is the error UnmarshalBackendConfig wraps when two
// entries of a backends.yaml have the same name.
var ErrDuplicateBackendName = errors.New("entries share a name")

// entryNameKey is the key of a backends.yaml entry that holds its name.
const entryNameKey = "name"

// checkUniqueBackendNames refuses a backends document in which two entries
// have the same name, whatever their transports. The error names every
// shared name with the lines of all its entries.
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
// other.
//
// The caller has decoded the document already, so errors of syntax and of
// keys are left to its decoder.
func checkUniqueBackendNames(data []byte) error {
	var doc struct {
		Backends []yaml.Node `yaml:"backends"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return nil
	}
	lines := make(map[string][]int)
	var names []string // in the order of their first entry
	for i := range doc.Backends {
		item := &doc.Backends[i]
		// Decoding the item, rather than reading its scalar, gives the name
		// exactly as the loaders see it, also from an alias or a merge key.
		var entry struct {
			Name string `yaml:"name"`
		}
		if item.Decode(&entry) != nil || entry.Name == "" {
			continue // an entry without a name is refused by its loader
		}
		if _, seen := lines[entry.Name]; !seen {
			names = append(names, entry.Name)
		}
		lines[entry.Name] = append(lines[entry.Name], entryNameLine(item))
	}
	var shared []string
	for _, n := range names {
		if l := lines[n]; len(l) > 1 {
			shared = append(shared, fmt.Sprintf("%q in lines %s", n, joinLines(l)))
		}
	}
	if len(shared) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s; every entry needs a name of its own, so remove or rename all but one of them",
		ErrDuplicateBackendName, strings.Join(shared, ", "))
}

// entryNameLine returns the line of an entry's name key, or the line of the
// entry itself when it takes its name from an alias or a merge key.
func entryNameLine(item *yaml.Node) int {
	if item.Kind == yaml.MappingNode {
		for j := 0; j+1 < len(item.Content); j += 2 {
			if item.Content[j].Value == entryNameKey {
				return item.Content[j].Line
			}
		}
	}
	return item.Line
}

// joinLines lists line numbers for a message: "4 and 9", "4, 9 and 13".
func joinLines(lines []int) string {
	s := make([]string, len(lines))
	for i, l := range lines {
		s[i] = strconv.Itoa(l)
	}
	if len(s) == 1 {
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}
