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

package dadl

import (
	"fmt"
	"regexp"
	"slices"
)

// FeatureGreedyPath is the requires.features identifier a file must list
// when a tool path has a greedy label, {name+}: a path parameter whose "/"
// stay separators (as AWS writes S3 object keys: /{Bucket}/{Key+}). A
// ToolMesh extension that DADL spec v0.2 does not define.
const FeatureGreedyPath = "greedy_path"

// greedyLabelRe matches a greedy label in a tool path.
var greedyLabelRe = regexp.MustCompile(`\{([^{}]+)\+\}`)

// CheckGreedyLabels checks where a tool path places greedy labels: at most
// one, as a whole segment, so "/" stands before it and "/", "?" or the end
// of the path after it. Two greedy labels would let the values choose where
// one ends and the other begins, and text next to the label could join a
// "/" of the value into a dot segment ("{key+}.." with "x/").
func CheckGreedyLabels(path string) error {
	labels := greedyLabelRe.FindAllStringIndex(path, -1)
	if len(labels) == 0 {
		return nil
	}
	if len(labels) > 1 {
		return fmt.Errorf("path %q has %d greedy labels; at most one is allowed", path, len(labels))
	}
	start, end := labels[0][0], labels[0][1]
	if start == 0 || path[start-1] != '/' || (end < len(path) && path[end] != '/' && path[end] != '?') {
		return fmt.Errorf("path %q: the greedy label %s must be a whole segment, between \"/\" and \"/\", \"?\" or the end of the path", path, path[start:end])
	}
	return nil
}

// validateGreedyLabels checks the greedy labels of the tool paths: each is
// placed as CheckGreedyLabels requires and names a path parameter of its
// tool, and the file lists FeatureGreedyPath in requires.features. Without
// the entry a runtime that does not know the notation would send the
// placeholder as it stands, so a request for one object would read or
// write another.
func validateGreedyLabels(spec *Spec) error {
	names := make([]string, 0, len(spec.Backend.Tools))
	for name := range spec.Backend.Tools {
		names = append(names, name)
	}
	slices.Sort(names)
	first := ""
	for _, name := range names {
		tool := spec.Backend.Tools[name]
		if err := CheckGreedyLabels(tool.Path); err != nil {
			return fmt.Errorf("tool %q: %w", name, err)
		}
		for _, m := range greedyLabelRe.FindAllStringSubmatch(tool.Path, -1) {
			if p, ok := tool.Params[m[1]]; !ok || p.In != paramInPath {
				return fmt.Errorf("tool %q: the greedy label %s names no parameter declared with in: path", name, m[0])
			}
			if first == "" {
				first = name
			}
		}
	}
	if first == "" || (spec.Requires != nil && slices.Contains(spec.Requires.Features, FeatureGreedyPath)) {
		return nil
	}
	return fmt.Errorf("tool %q has a greedy label ({name+}) in its path, so requires.features must list %q", first, FeatureGreedyPath)
}
