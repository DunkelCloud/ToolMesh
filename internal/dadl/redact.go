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
	"slices"
)

// RedactedPlaceholder replaces every value matched by a response.redact
// path (DADL spec §9.3).
const RedactedPlaceholder = "[REDACTED]"

// validateInheritedRedact refuses a tool whose own response block makes
// its answer binary or a file_url download while defaults.response declares
// redact. Such an answer is stored as it came and bypasses the pipeline, so
// the redact list it inherits could never apply; validateResponse already
// refuses the combination within one block.
func validateInheritedRedact(spec *Spec) error {
	defaults := spec.Backend.Defaults.Response
	if defaults == nil || len(defaults.Redact) == 0 {
		return nil
	}
	names := make([]string, 0, len(spec.Backend.Tools))
	for name := range spec.Backend.Tools {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if rc := spec.Backend.Tools[name].Response; rc != nil && (rc.Binary || rc.IsFileURL()) {
			return fmt.Errorf("tool %q: a binary or file_url response cannot take defaults.response.redact, which could never apply to it", name)
		}
	}
	return nil
}

// RedactResult applies response.redact paths to a JSON response body
// (DADL spec §9.3): every value matched by a path is replaced with
// RedactedPlaceholder. A path that is valid but absent from the data is a
// no-op; a path the engine cannot parse is an error — the caller must fail
// the call rather than return unredacted data (§9.4). An empty path list
// returns the body unchanged.
func RedactResult(body []byte, paths []string) ([]byte, error) {
	return redactResult(body, paths, false)
}

// RedactXMLResult applies response.redact paths to the result of a tool
// whose answers are converted from XML (response.format: xml). It works as
// RedactResult, except that a path matches the same elements whether an
// element occurs once or several times, since the converter makes an
// element an array only when it repeats (or is listed in xml_arrays): a
// name selector that meets an array applies to each of its items, and an
// index or [*] after a name that holds a single value selects that value as
// if it were a list of one. A path thus never fails to match because of how
// often an element occurred; it can only match more.
func RedactXMLResult(body []byte, paths []string) ([]byte, error) {
	return redactResult(body, paths, true)
}

// redactResult is RedactResult, and with lists RedactXMLResult.
func redactResult(body []byte, paths []string, lists bool) ([]byte, error) {
	if len(paths) == 0 {
		return body, nil
	}

	parsed := make([]*JSONPath, 0, len(paths))
	for _, p := range paths {
		jp, err := NewJSONPath(p)
		if err != nil {
			return nil, fmt.Errorf("parse redact path %q: %w", p, err)
		}
		parsed = append(parsed, jp)
	}

	var data any
	if err := jsonUnmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse json for redact: %w", err)
	}

	for _, jp := range parsed {
		data = redactValue(data, jp.segments, lists)
	}

	out, err := jsonMarshal(data)
	if err != nil {
		return nil, fmt.Errorf("marshal redacted result: %w", err)
	}
	return out, nil
}

// redactValue walks data along segs and replaces every matched node with
// RedactedPlaceholder, returning the (possibly replaced) value. Maps and
// slices are mutated in place; the return value matters for the root and
// for scalar replacement. Branches where the path does not apply are left
// untouched (§9.3: valid-but-absent is a no-op). With lists, a name
// selector applies to every item of an array it meets (see RedactXMLResult).
func redactValue(data any, segs []pathSegment, lists bool) any {
	if len(segs) == 0 {
		return RedactedPlaceholder
	}
	seg, rest := segs[0], segs[1:]

	current := data
	if arr, ok := current.([]any); ok && lists && seg.field != "" {
		for i := range arr {
			arr[i] = redactValue(arr[i], segs, lists)
		}
		return data
	}
	if seg.field != "" {
		m, ok := current.(map[string]any)
		if !ok {
			return data
		}
		val, exists := m[seg.field]
		if !exists {
			return data
		}
		if seg.index == nil && !seg.wildcard {
			m[seg.field] = redactValue(val, rest, lists)
			return data
		}
		m[seg.field] = redactSelected(val, seg, rest, lists)
		return data
	}
	return redactSelected(current, seg, rest, lists)
}

// redactSelected applies a bracket selector (wildcard or index) of seg to
// val and recurses with the remaining segments. With lists, a value under a
// name that is not an array also stands for a list of one: [*], [0] and
// [-1] select it (see RedactXMLResult).
func redactSelected(val any, seg pathSegment, rest []pathSegment, lists bool) any {
	_, isArray := val.([]any)
	single := lists && seg.field != "" && !isArray
	if seg.wildcard {
		switch v := val.(type) {
		case []any:
			for i := range v {
				v[i] = redactValue(v[i], rest, lists)
			}
		case map[string]any:
			for k := range v {
				v[k] = redactValue(v[k], rest, lists)
			}
		}
		if single {
			return redactValue(val, rest, lists)
		}
		return val
	}
	if seg.index != nil {
		arr, ok := val.([]any)
		if !ok {
			if single && (*seg.index == 0 || *seg.index == -1) {
				return redactValue(val, rest, lists)
			}
			return val
		}
		idx := *seg.index
		if idx < 0 {
			idx = len(arr) + idx
		}
		if idx < 0 || idx >= len(arr) {
			return val
		}
		arr[idx] = redactValue(arr[idx], rest, lists)
		return val
	}
	// Plain name segment: already resolved by the caller.
	return redactValue(val, rest, lists)
}
