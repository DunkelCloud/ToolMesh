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

package openapi2dadl

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Profile says how one API's OpenAPI document becomes a DADL: the hand-written
// part of the file (auth, defaults, setup), which operations to drop, how to
// name tools and how to recognize pagination and the response envelope.
type Profile struct {
	// Header is copied into the output as written, comments and key order
	// included: spec, credits, source_*, and the backend object without
	// tools and coverage, which the converter writes.
	Header yaml.Node `yaml:"header"`
	// Notice is put at the top of the output as a comment, e.g. the license
	// notice of the API description the tools are derived from.
	Notice string `yaml:"notice"`
	// SourceLabel names the converted document in the output and the
	// report, e.g. its repository and commit. The command line's
	// -source-name overrides it; without both, the file name is used.
	SourceLabel string `yaml:"source_label"`
	// Filters drop operations before conversion.
	Filters Filters `yaml:"filters"`
	// Scope keeps only the operations that match one of its rules. Empty
	// keeps every operation the filters leave.
	Scope []ScopeRule `yaml:"scope"`
	// ScopeExclude leaves out operations that match one of its rules even
	// when a scope rule keeps them.
	ScopeExclude []ScopeRule `yaml:"scope_exclude"`
	// Naming names the extensions that carry SDK names.
	Naming Naming `yaml:"naming"`
	// EnvelopeProperty is the top-level property of a success body that the
	// backend's default response.result_path reads ("result" for an API
	// that answers {"success": …, "result": …}). An operation whose success
	// body lacks it gets a response block of its own. Empty: every
	// operation keeps the defaults.
	EnvelopeProperty string `yaml:"envelope_property"`
	// Pagination rules, tried in order; the first whose query parameters an
	// operation has decides. An operation no rule matches gets
	// `pagination: none` when the header declares default pagination.
	Pagination []PaginationRule `yaml:"pagination"`
	// Access maps an upper-case HTTP method to the tool's access class.
	// Missing methods use [DefaultAccess].
	Access map[string]string `yaml:"access"`
	// ReportExtensions names operation extensions whose presence the
	// coverage report counts on the generated tools, e.g. signals for a
	// later access rule.
	ReportExtensions []string `yaml:"report_extensions"`
}

// Filters lists the reasons an operation is left out.
type Filters struct {
	// Deprecated drops operations marked `deprecated: true`.
	Deprecated bool `yaml:"deprecated"`
	// Extensions drops an operation when the named extension holds one of
	// the listed values (compared as YAML scalars: true, "beta").
	Extensions map[string][]any `yaml:"extensions"`
	// Paths drops the operations of every path that matches one of these
	// globs (`*` stands for any run of characters).
	Paths []string `yaml:"paths"`
	// Only, when set, keeps just the operations where one of the named
	// extensions holds one of the listed values, e.g. a build of the beta
	// operations alone: {x-fern-availability: [beta], x-stability: [beta]}.
	Only map[string][]any `yaml:"only"`
}

// ScopeRule matches an operation by its SDK group or by its path. Both
// are globs in which `*` stands for any run of characters. Methods, when
// set, limits the rule to these upper-case HTTP methods.
type ScopeRule struct {
	Group   string   `yaml:"group"`
	Path    string   `yaml:"path"`
	Methods []string `yaml:"methods"`
}

// Naming says which operation extensions carry the SDK group and method
// names that tool names are built from.
type Naming struct {
	GroupExtension  string `yaml:"group_extension"`
	MethodExtension string `yaml:"method_extension"`
}

// PaginationRule recognizes one pagination scheme by the query parameters
// an operation declares.
type PaginationRule struct {
	// WhenQuery lists query parameters that must all be present.
	WhenQuery []string `yaml:"when_query"`
	// Inherit keeps the backend's default pagination: no pagination key is
	// written for the tool.
	Inherit bool `yaml:"inherit"`
	// Config is written as the tool's pagination object.
	Config yaml.Node `yaml:"config"`
	// KeepEnvelope gives matching tools `response: {result_path: "$"}`, so
	// the caller sees the page metadata (a next cursor, the page count)
	// that the default result_path would cut off. It applies with Inherit
	// as well as with Config.
	KeepEnvelope bool `yaml:"keep_envelope"`
}

// DefaultAccess is the access class per HTTP method when the profile names
// none. It follows the well-known values of the DADL spec and is only a
// first approximation: it knows nothing of the operation's effect.
var DefaultAccess = map[string]string{
	methodGet:     accessRead,
	methodHead:    accessRead,
	methodOptions: accessRead,
	methodPost:    accessWrite,
	methodPut:     accessWrite,
	methodPatch:   accessWrite,
	methodDelete:  accessDangerous,
	methodTrace:   accessRead,
}

// LoadProfile decodes and checks a profile. Unknown keys are errors, so a
// misspelled filter does not silently keep operations it was meant to drop.
func LoadProfile(data []byte) (*Profile, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p Profile
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("profile is empty")
		}
		return nil, fmt.Errorf("decode profile: %w", err)
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Profile) check() error {
	if p.Header.Kind != yaml.MappingNode {
		return fmt.Errorf("profile: header must be a mapping (spec, backend, …)")
	}
	backend := mappingValue(&p.Header, "backend")
	if backend == nil || backend.Kind != yaml.MappingNode {
		return fmt.Errorf("profile: header.backend must be a mapping")
	}
	for _, owned := range []string{"tools", "coverage"} {
		if mappingValue(backend, owned) != nil {
			return fmt.Errorf("profile: header.backend.%s is written by the converter and must not be set", owned)
		}
	}
	if mappingValue(backend, "composites") != nil {
		return fmt.Errorf("profile: header.backend.composites is not supported: a generated file has tools only; hand-written parts are merged in a later step")
	}
	if (p.Naming.GroupExtension == "") != (p.Naming.MethodExtension == "") {
		return fmt.Errorf("profile: naming needs both group_extension and method_extension, or neither")
	}
	for _, list := range []struct {
		name  string
		rules []ScopeRule
	}{{"scope", p.Scope}, {"scope_exclude", p.ScopeExclude}} {
		for i, r := range list.rules {
			if (r.Group == "") == (r.Path == "") {
				return fmt.Errorf("profile: %s rule %d needs exactly one of group and path", list.name, i+1)
			}
			for _, m := range r.Methods {
				if DefaultAccess[m] == "" {
					return fmt.Errorf("profile: %s rule %d: %q is not an upper-case HTTP method", list.name, i+1, m)
				}
			}
		}
	}
	for m, a := range p.Access {
		if m != strings.ToUpper(m) || DefaultAccess[m] == "" {
			return fmt.Errorf("profile: access key %q is not an upper-case HTTP method", m)
		}
		if a == "" {
			return fmt.Errorf("profile: access for %s is empty", m)
		}
	}
	for i, r := range p.Pagination {
		if len(r.WhenQuery) == 0 {
			return fmt.Errorf("profile: pagination rule %d has no when_query", i+1)
		}
		hasConfig := r.Config.Kind != 0
		if r.Inherit == hasConfig {
			return fmt.Errorf("profile: pagination rule %d needs exactly one of inherit: true and config", i+1)
		}
		if hasConfig {
			if err := checkPaginationConfig(&r.Config); err != nil {
				return fmt.Errorf("profile: pagination rule %d: %w", i+1, err)
			}
		}
	}
	return nil
}

// checkPaginationConfig decodes a rule's pagination object into the type
// ToolMesh reads, so that a misspelled key or an unknown strategy is
// caught here and not by the first API call.
func checkPaginationConfig(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("config must be a mapping")
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(n); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	_ = enc.Close()
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	var pc dadl.PaginationConfig
	if err := dec.Decode(&pc); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	switch pc.Strategy {
	case "cursor", "offset", "page", "link_header":
	default:
		return fmt.Errorf("config: unknown strategy %q", pc.Strategy)
	}
	switch pc.Behavior {
	case "", "auto", "expose":
	default:
		return fmt.Errorf("config: unknown behavior %q", pc.Behavior)
	}
	return nil
}

// accessFor returns the access class of an upper-case HTTP method.
func (p *Profile) accessFor(method string) string {
	if a, ok := p.Access[method]; ok {
		return a
	}
	return DefaultAccess[method]
}

// headerDefaultsPagination reports whether the header declares
// backend.defaults.pagination.
func (p *Profile) headerDefaultsPagination() bool {
	backend := mappingValue(&p.Header, "backend")
	defaults := mappingValue(backend, "defaults")
	return mappingValue(defaults, "pagination") != nil
}

// extensionNames returns the filter's extension names sorted, so that the
// first matching reason does not depend on map order.
func (f Filters) extensionNames() []string {
	names := make([]string, 0, len(f.Extensions))
	for n := range f.Extensions {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// mappingValue returns the value node of key in a mapping node, or nil.
func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
