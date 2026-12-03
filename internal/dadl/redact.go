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
// element an array only when it repeats (or is listed in xml_arrays). Every
// value a path step reaches stands for the occurrences of an element: the
// items of an array, or the value itself when it is not an array. So
//
//   - a name selector that meets an array applies to each of its items;
//   - [0] and [-1] select a value that is not an array as a list of one;
//   - [*] and .* select each occurrence and each member of an occurrence
//     that is an object: what [*] selects in a list of elements and what
//     .* selects in a single one.
//
// This holds wherever the selector stands: after a name, as in
// $.R.Keys.Key[*].Secret or $.R.Keys.Key.*.Secret, and at the start of a
// path that is applied after result_path, as in $[*].Secret or
// $[0].Secret (ExtractXMLResult keeps the elements it selects whole, so
// their members keep their names). Likewise "#text" selects an element
// that is a plain string: the converter keeps the text under "#text" only
// when the element also has attributes or child elements. And a name with
// dots, which an XML name may have, is matched written as several name
// steps: $.R.Secret.Key matches <Secret.Key> (see redactDottedMembers). A
// path thus never fails to match because of how often an element
// occurred, whether it carried attributes or how it is named; it can only
// match more.
//
// A jq transform is not held to these rules: it sees the converted answer
// as it is, and iterating an element that occurs once (.Key[], map(.))
// yields the values of its members without their names, which no redact
// path can then name. An element a transform iterates must be listed in
// xml_arrays for a redact path after the transform to match its members
// however often it occurs.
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
// selector applies to every item of an array it meets, and "#text" to a
// string (see RedactXMLResult).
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
	if s, ok := current.(string); ok && lists && seg.field == XMLTextKey {
		// The text of an element without attributes and child elements:
		// the element is the string itself.
		return redactSelected(s, seg, rest, lists)
	}
	if seg.field != "" {
		m, ok := current.(map[string]any)
		if !ok {
			return data
		}
		if lists {
			redactDottedMembers(m, segs)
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

// redactDottedMembers applies segs, whose first step is a name, to the
// members of m whose names contain dots, as the names of XML elements and
// attributes may. A path cannot write such a name as one step, since the
// dot separates the steps; it writes it as several, $.R.Secret.Key for
// <Secret.Key>. So each run of name steps at the start of segs is tried
// joined with dots, up to the first step with a selector, whose selector
// then applies to the member the joined name finds. The member Secret, if
// any, is left to the caller; matching <Secret><Key> as well as
// <Secret.Key> only redacts more.
func redactDottedMembers(m map[string]any, segs []pathSegment) {
	name := segs[0].field
	for j := 1; j < len(segs); j++ {
		if segs[j-1].index != nil || segs[j-1].wildcard || segs[j].field == "" {
			return
		}
		name += "." + segs[j].field
		if val, ok := m[name]; ok {
			joined := pathSegment{field: name, index: segs[j].index, wildcard: segs[j].wildcard}
			m[name] = redactSelected(val, joined, segs[j+1:], true)
		}
	}
}

// redactSelected applies a bracket selector (wildcard or index) of seg to
// val and recurses with the remaining segments. With lists, val stands for
// the occurrences of an element, with or without a name before the
// selector: [*] and .* select as redactOccurrences does, and [0] and [-1]
// select a value that is not an array as a list of one (see
// RedactXMLResult).
func redactSelected(val any, seg pathSegment, rest []pathSegment, lists bool) any {
	if seg.wildcard {
		if lists {
			return redactOccurrences(val, rest)
		}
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
		return val
	}
	if seg.index != nil {
		arr, ok := val.([]any)
		if !ok {
			if lists && (*seg.index == 0 || *seg.index == -1) {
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

// redactOccurrences is the wildcard of RedactXMLResult. val stands for the
// occurrences of an element: the items of an array, or val itself when it
// is not one. The wildcard selects each occurrence, as [*] does in a list,
// and each member of an occurrence that is an object, as .* does in an
// object, so that it selects the same elements whether the element
// occurred once or several times. Selecting more only redacts more.
//
// As an occurrence and its members are both selected, a run of k wildcards
// in a row (.*.*) reaches a value on up to 2^k routes. The paths come from
// the DADL and name the elements they mean, so such runs stay short; the
// size of the answer only scales the work, as for any path.
func redactOccurrences(val any, rest []pathSegment) any {
	occurrences, isArray := val.([]any)
	if !isArray {
		occurrences = []any{val}
	}
	for i, occurrence := range occurrences {
		if members, ok := occurrence.(map[string]any); ok {
			for k := range members {
				members[k] = redactValue(members[k], rest, true)
			}
		}
		// A map was changed in place above; the occurrence itself is
		// walked last, so that an empty rest replaces it whole.
		occurrences[i] = redactValue(occurrence, rest, true)
	}
	if !isArray {
		return occurrences[0]
	}
	return val
}
