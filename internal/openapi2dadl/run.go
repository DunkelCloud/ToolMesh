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

// Package openapi2dadl converts an OpenAPI 3.x document into a DADL file.
//
// The conversion is deterministic: the same document and profile give the
// same bytes, whatever the order of the document's maps. A profile holds
// what a document cannot say: the hand-written head of the DADL (auth,
// defaults, setup), which operations to drop and keep, where SDK names
// are, and how pagination and the response envelope look. The output is
// checked with the same parser ToolMesh loads DADL files with; a file it
// would reject is never returned.
package openapi2dadl

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Options are the inputs of a conversion besides document and profile.
type Options struct {
	// SourceName names the converted document in the output's head
	// comment and the report, e.g. its file name.
	SourceName string
	// SourceSHA256 is the hex SHA-256 of the document's bytes.
	SourceSHA256 string
}

// Result is the outcome of a conversion.
type Result struct {
	// DADL is the generated file.
	DADL []byte
	// Report is the coverage report in Markdown.
	Report []byte
	// Stats are the numbers behind the report.
	Stats *Stats
	// Warnings are the parser's warnings about the generated file that do
	// not concern its content, such as a `requires.toolmesh` range a
	// development build cannot check.
	Warnings []string
}

// Convert turns doc into a DADL as prof says.
func Convert(doc *Document, prof *Profile, opts Options) (*Result, error) {
	doc.cache = nil
	c := newConverter(doc, prof)
	st := newStats(doc, prof, opts)

	// Every operation of the document is named, the filtered ones
	// included, so that a tool's name does not depend on the scope; a
	// filtered operation yields to every kept one.
	ops := doc.operations()
	named := make([]*namedOp, len(ops))
	for i, o := range ops {
		st.Total++
		reason := prof.filterReason(o)
		if reason != "" {
			st.Filtered[reason]++
		}
		group, verb := prof.sdkNames(o.Op)
		named[i] = &namedOp{
			Key: o.key(), Method: o.Method, Path: o.Path,
			Group: group, SDKVerb: verb,
			Filtered: reason != "",
			Returns:  c.returns(o.Op, o.Method),
		}
	}
	if doc.memo().exhausted {
		return nil, errDocumentTooComplex
	}
	if err := assignNames(named); err != nil {
		return nil, err
	}

	var tools []*tool
	for i, o := range ops {
		n := named[i]
		if n.Filtered {
			continue
		}
		in := prof.inScope(n)
		t, err := c.convertOp(o, n)
		if doc.memo().exhausted {
			return nil, errDocumentTooComplex
		}
		if err != nil {
			var u *unsupportedError
			if !errors.As(err, &u) {
				return nil, fmt.Errorf("%s: %w", o.key(), err)
			}
			st.addUnsupported(o.key(), u.reason, in)
			continue
		}
		st.addConverted(t, o.Op, in)
		if in {
			tools = append(tools, t)
		} else {
			st.OutOfScope++
		}
	}
	if len(tools) == 0 {
		return nil, fmt.Errorf("no operation is left to convert: check filters and scope")
	}
	st.finish(tools, named)

	out, err := emit(prof, tools, st)
	if err != nil {
		return nil, err
	}
	warnings, err := checkDADL(out, c.backendName, c.baseURL, tools)
	if err != nil {
		return nil, err
	}
	return &Result{DADL: out, Report: st.markdown(), Stats: st, Warnings: warnings}, nil
}

// checkDADL loads the generated file with ToolMesh's own parser. An error,
// or a key the parser does not know, fails the conversion: a converter must
// not write a file the gateway rejects or only half understands. Other
// warnings come from the profile's header and are passed on.
//
// The file must also be the one that was meant: one YAML document, the
// profile's backend name and base_url, exactly the generated tools. Text
// from the converted document that slipped past the escaping could
// otherwise add a document of its own, and the parser reads only the
// first.
func checkDADL(data []byte, backendName, baseURL string, tools []*tool) ([]string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var first yaml.Node
	if err := dec.Decode(&first); err != nil {
		return nil, fmt.Errorf("generated DADL does not decode: %w", err)
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("generated DADL is more than one YAML document")
	}
	spec, err := dadl.ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("generated DADL does not load: %w", err)
	}
	if spec.Backend.Name != backendName || spec.Backend.BaseURL != baseURL {
		return nil, fmt.Errorf("generated DADL names backend %q at %q, the profile %q at %q",
			spec.Backend.Name, spec.Backend.BaseURL, backendName, baseURL)
	}
	if len(spec.Backend.Tools) != len(tools) || len(spec.Backend.Composites) != 0 {
		return nil, fmt.Errorf("generated DADL has %d tools and %d composites, %d tools were generated",
			len(spec.Backend.Tools), len(spec.Backend.Composites), len(tools))
	}
	for _, t := range tools {
		got, ok := spec.Backend.Tools[t.Name]
		if !ok || got.Method != t.Method || got.Path != t.Path {
			return nil, fmt.Errorf("generated DADL does not carry tool %s as %s %s", t.Name, t.Method, t.Path)
		}
	}
	var unknown, other []string
	for _, w := range spec.Warnings {
		if dadl.IsUnknownKeyWarning(w) {
			unknown = append(unknown, w)
		} else {
			other = append(other, w)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("generated DADL has keys ToolMesh does not know: %v", unknown)
	}
	return other, nil
}
