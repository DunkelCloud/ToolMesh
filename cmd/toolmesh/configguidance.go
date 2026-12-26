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

package main

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// checkGuidance loads the instructions and the skills as the server does.
func (c *configCheck) checkGuidance() {
	source := guidanceSource(c.cfg)
	for _, named := range []struct{ setting, path string }{
		{"TOOLMESH_INSTRUCTIONS_FILE", source.InstructionsPath}, {"TOOLMESH_SKILLS_DIR", source.SkillsDir},
	} {
		if _, err := os.Stat(named.path); os.Getenv(named.setting) != "" && errors.Is(err, fs.ErrNotExist) {
			c.add(severityWarning, named.path, 0, codeFileMissing, named.setting+" names it, and it does not exist")
		}
	}
	snap := source.Look()
	c.files = append(c.files, snap.Files()...)
	_, problems := snap.Load(nil)
	for _, p := range problems {
		// The YAML parser quotes the frontmatter.
		if _, quoted, ok := strings.Cut(p.Text, "not valid YAML: "); ok {
			c.misplaced.hideMisplaced(quoted)
		}
		switch {
		case p.Unread:
			c.add(severityError, p.Path, p.Line, codeFileUnreadable, p.Text)
		case p.Warning:
			c.add(severityWarning, p.Path, p.Line, codeEntryDoubtful, p.Text)
		default:
			c.add(severityError, p.Path, p.Line, codeEntryInvalid, p.Text)
		}
	}
}
