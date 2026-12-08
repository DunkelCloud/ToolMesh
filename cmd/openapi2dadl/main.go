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

// Command openapi2dadl converts an OpenAPI 3.x document into a DADL file
// and a coverage report.
//
// It is meant for APIs too large to describe by hand: thousands of
// operations, a spec far beyond a model's context. The output is an
// ordinary DADL that ToolMesh loads like any other, so it can be reviewed
// and diffed like a hand-written one. The same document and profile always
// give the same bytes.
//
// A profile (YAML) holds what the document cannot say: the head of the DADL
// (auth, defaults, setup), filters for deprecated or beta operations, the
// scope to convert, the extensions that carry SDK names, and the rules that
// recognize pagination and the response envelope. See
// cmd/openapi2dadl/examples for a profile.
//
// Before anything is written, the generated file is loaded with the parser
// ToolMesh itself uses; a file it rejects, or one with keys it does not
// know, is not written. Other parser warnings, which come from the
// profile's header, are printed.
//
// Usage:
//
//	openapi2dadl -profile PROFILE -spec SPEC -out OUT.dadl [-report REPORT.md]
//
// Exit codes: 0 written, 1 conversion failed, 2 usage or I/O error. With
// -check nothing is written; the exit code is 1 when OUT (or REPORT) differs
// from what the conversion gives.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/DunkelCloud/ToolMesh/internal/openapi2dadl"
)

const (
	exitFailed = 1
	exitUsage  = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("openapi2dadl", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "conversion profile (YAML)")
	specPath := fs.String("spec", "", "OpenAPI 3.x document (JSON or YAML)")
	outPath := fs.String("out", "", "DADL file to write")
	reportPath := fs.String("report", "", "coverage report to write (Markdown, optional)")
	sourceName := fs.String("source-name", "", "name of the document in the output (default: the profile's source_label, else the file name of -spec)")
	check := fs.Bool("check", false, "write nothing; fail when -out or -report differ from the conversion")
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), `openapi2dadl converts an OpenAPI 3.x document into a DADL file.

Usage:
  openapi2dadl -profile PROFILE -spec SPEC -out OUT.dadl [-report REPORT.md]

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *profilePath == "" || *specPath == "" || *outPath == "" || fs.NArg() > 0 {
		fs.Usage()
		return exitUsage
	}

	profData, err := os.ReadFile(*profilePath) //nolint:gosec // G304: the operator names the profile on the command line
	if err != nil {
		fmt.Fprintf(os.Stderr, "openapi2dadl: %v\n", err)
		return exitUsage
	}
	specData, err := os.ReadFile(*specPath) //nolint:gosec // G304: the operator names the document on the command line
	if err != nil {
		fmt.Fprintf(os.Stderr, "openapi2dadl: %v\n", err)
		return exitUsage
	}

	prof, err := openapi2dadl.LoadProfile(profData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openapi2dadl: %s: %v\n", *profilePath, err)
		return exitFailed
	}
	doc, err := openapi2dadl.LoadDocument(specData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openapi2dadl: %s: %v\n", *specPath, err)
		return exitFailed
	}
	name := *sourceName
	if name == "" {
		name = prof.SourceLabel
	}
	if name == "" {
		name = filepath.Base(*specPath)
	}
	sum := sha256.Sum256(specData)
	res, err := openapi2dadl.Convert(doc, prof, openapi2dadl.Options{
		SourceName:   name,
		SourceSHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "openapi2dadl: %v\n", err)
		return exitFailed
	}

	outputs := []struct {
		path string
		data []byte
	}{{*outPath, res.DADL}}
	if *reportPath != "" {
		outputs = append(outputs, struct {
			path string
			data []byte
		}{*reportPath, res.Report})
	}

	if *check {
		stale := false
		for _, o := range outputs {
			have, err := os.ReadFile(o.path)
			if err != nil || !bytes.Equal(have, o.data) {
				fmt.Fprintf(os.Stderr, "openapi2dadl: %s is not up to date\n", o.path)
				stale = true
			}
		}
		if stale {
			return exitFailed
		}
		return 0
	}

	for _, o := range outputs {
		if err := os.WriteFile(o.path, o.data, 0o644); err != nil { //nolint:gosec // G306: a DADL file is not secret
			fmt.Fprintf(os.Stderr, "openapi2dadl: %v\n", err)
			return exitUsage
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "openapi2dadl: warning: %s\n", w)
	}
	st := res.Stats
	fmt.Fprintf(os.Stderr, "openapi2dadl: %d of %d operations written as tools to %s\n", st.Generated, st.Total, *outPath)
	return 0
}
