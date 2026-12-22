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
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// defaultSchemaPath is where the canonical schema lives in this repository.
// Resolved relative to the working directory, so running the linter from the
// repository root picks it up with no flag.
const defaultSchemaPath = "docs/schema/dadl-v0.2.schema.json"

// unknownKeyRe pulls the offending key and its place out of a §15.3 warning,
// whose shape is fixed by the dadl package:
// `unknown key "<name>" in <context> (<line>): …`.
var unknownKeyRe = regexp.MustCompile(`^unknown key "([^"]+)" in ([^(]+) \(`)

// contextSchemaPaths maps each place a §15.3 warning can name to the node of
// the canonical schema that describes it, as a slash-separated path from the
// root. A place that is missing here is one the spec does not define
// (scoping, upload, body), so no key in it can be a spec-defined one.
var contextSchemaPaths = map[string]string{
	"top level":             "",
	"requires":              "properties/requires",
	"backend":               "definitions/Backend",
	"auth":                  "definitions/Auth",
	"auth.login":            "definitions/Auth/properties/login",
	"auth.inject":           "definitions/Auth/properties/inject/items",
	"auth.refresh":          "definitions/Auth/properties/refresh",
	"defaults":              "definitions/Defaults",
	"pagination":            "definitions/Pagination",
	"pagination.request":    "definitions/Pagination/properties/request",
	"pagination.response":   "definitions/Pagination/properties/response",
	"errors":                "definitions/Errors",
	"errors.rate_limit":     "definitions/Errors/properties/rate_limit",
	"errors.retry_strategy": "definitions/Errors/properties/retry_strategy",
	"response":              "definitions/Response",
	"tool definition":       "definitions/Tool",
	"idempotency":           "definitions/Idempotency",
	"parameter definition":  "definitions/Param",
	"composite definition":  "definitions/Composite",
	"health":                "definitions/Health",
}

// specKeys holds the property names the canonical DADL schema defines, by
// the place in the document and, under anywhere, in all places together. It
// answers one question about a key the runtime did not implement: is this
// something the spec defines, or something the author invented?
//
// The two look identical in a runtime warning and call for opposite fixes. A
// spec-defined key means the file is correct and the runtime is behind — that
// is a ToolMesh task, and failing the author's build for it would be wrong.
// An invented key means the file is wrong, and nothing will ever honor it.
// `max_body_size` was the former for months; `next_link_header` is the latter.
//
// The place counts as well: `redact` directly under a tool is a key the spec
// defines, but not there. Nothing will read it at that place in any version,
// so it is the author's error like an invented key.
type specKeys struct {
	byContext map[string]map[string]bool
	anywhere  map[string]bool
}

// loadSpecKeys reads the canonical schema and collects the property names it
// declares. A nil result (with no error) means classification is unavailable
// and every unimplemented key stays an error — the fail-closed reading.
func loadSpecKeys(path string) (*specKeys, error) {
	explicit := path != ""
	if !explicit {
		path = defaultSchemaPath
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied path to a local schema file
	if err != nil {
		if !explicit && os.IsNotExist(err) {
			return nil, nil // no schema at hand; caller degrades to strict
		}
		return nil, fmt.Errorf("read schema %q: %w", path, err)
	}

	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse schema %q: %w", path, err)
	}

	keys := &specKeys{
		byContext: make(map[string]map[string]bool, len(contextSchemaPaths)),
		anywhere:  make(map[string]bool),
	}
	collectPropertyNames(root, keys.anywhere)
	if len(keys.anywhere) == 0 {
		return nil, fmt.Errorf("schema %q declares no properties", path)
	}
	for context, nodePath := range contextSchemaPaths {
		node, ok := schemaNode(root, nodePath)
		if !ok {
			return nil, fmt.Errorf("schema %q has no %s, which describes the keys in %s",
				path, nodePath, context)
		}
		names := make(map[string]bool)
		collectOwnPropertyNames(node, names)
		keys.byContext[context] = names
	}
	return keys, nil
}

// schemaNode descends from root along a slash-separated path; the empty path
// is root itself.
func schemaNode(root any, path string) (any, bool) {
	node := root
	if path == "" {
		return node, true
	}
	for step := range strings.SplitSeq(path, "/") {
		m, ok := node.(map[string]any)
		if !ok {
			return nil, false
		}
		if node, ok = m[step]; !ok {
			return nil, false
		}
	}
	return node, true
}

// collectOwnPropertyNames records the names a schema node declares for the
// object it describes itself, in its alternatives too, but not those of the
// objects below it.
func collectOwnPropertyNames(node any, into map[string]bool) {
	n, ok := node.(map[string]any)
	if !ok {
		return
	}
	if props, ok := n["properties"].(map[string]any); ok {
		for name := range props {
			into[name] = true
		}
	}
	for _, combinator := range []string{"oneOf", "anyOf", "allOf"} {
		if alternatives, ok := n[combinator].([]any); ok {
			for _, alternative := range alternatives {
				collectOwnPropertyNames(alternative, into)
			}
		}
	}
}

// collectPropertyNames walks a decoded JSON Schema and records the name of
// every entry under a "properties" object, at any depth.
func collectPropertyNames(node any, into map[string]bool) {
	switch n := node.(type) {
	case map[string]any:
		for key, value := range n {
			if key == "properties" {
				if props, ok := value.(map[string]any); ok {
					for name := range props {
						into[name] = true
					}
				}
			}
			collectPropertyNames(value, into)
		}
	case []any:
		for _, item := range n {
			collectPropertyNames(item, into)
		}
	}
}

// keyOrigin says how the spec relates to a key this runtime ignored.
type keyOrigin int

const (
	keyInvented  keyOrigin = iota // the spec has no such key, or it is unknown whether it has
	keyMisplaced                  // the spec has the key, but not at this place
	keyDefined                    // the spec has the key at this place
)

// origin classifies the key a §15.3 unknown-key warning names. It is
// keyInvented when the warning is not of that shape, or when no schema was
// loaded.
func (s *specKeys) origin(warning string) (origin keyOrigin, context string) {
	m := unknownKeyRe.FindStringSubmatch(warning)
	if s == nil || m == nil {
		return keyInvented, ""
	}
	name, context := m[1], m[2]
	switch {
	case s.byContext[context][name]:
		return keyDefined, context
	case s.anywhere[name]:
		return keyMisplaced, context
	default:
		return keyInvented, context
	}
}
