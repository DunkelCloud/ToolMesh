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
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// implementedFeatures lists the DADL feature identifiers (spec §15.3) this
// ToolMesh build implements. checkRequires matches requires.features entries
// against this set at load time — extend it as features land in the runtime.
var implementedFeatures = map[string]bool{
	"refresh_token":   true, // §5.3: oauth2 flow refresh_token
	"composites":      true, // §12: composite tools
	"file_url":        true, // §6.2: file handling (input params + response type)
	"redact":          true, // §9.3: response.redact masking
	"semantic_errors": true, // §8.2: errors.map semantic codes + code_path
	"idempotency":     true, // §6.6: idempotency-key header + §8 retry safety
	"jwt_bearer":      true, // §5.3: RFC 7523 service-account flow
	// §5.3: runtime renewal for setup-driven three-legged OAuth
	"authorization_code": true,
	// §5.3: a refresh token the API replaces with every token request
	FeatureRefreshTokenRotation: true,
	"returns":                   true, // §6.5: typed results in TS generation + descriptors
	"deprecation":               true, // §6.7: deprecated/replaced_by markers
	"health":                    true, // §4.6: health check + synthetic health tool
	// ToolMesh extension: tool-level upload (resumable file uploads)
	FeatureResumableUpload: true,
	// ToolMesh extension: greedy path labels ({name+})
	FeatureGreedyPath: true,
	// ToolMesh extension: array query params as one pair per element
	FeatureArrayQuery: true,
	// ToolMesh extension: XML answers converted to JSON (response.format)
	FeatureXMLResponse: true,
}

// FeatureArrayQuery is the requires.features identifier for the form an
// `in: query` parameter of type array goes out in: one pair per element
// under the declared name (ids=1&ids=2, tags[]=a&tags[]=b). A ToolMesh
// version without it sent the array as one value in Go notation
// (tags[]=[a b]), which an API takes for a single, wrong value without an
// error. Listing it is optional, so files with array query params load
// either way; a file lists it to make such a version refuse it. A ToolMesh
// extension: DADL spec v0.2 does not say how an array goes into a query.
const FeatureArrayQuery = "array_query"

// FeatureRefreshTokenRotation is the requires.features identifier a file
// must list when its auth block declares rotates_refresh_token (spec §5.3,
// §15.3). A runtime that did not know the declaration would go on sending
// the stored refresh token after the API has replaced it, and lose the
// credential with the first token request.
const FeatureRefreshTokenRotation = "refresh_token_rotation"

// listsRefreshTokenRotation reports whether the file lists
// FeatureRefreshTokenRotation in requires.features.
func listsRefreshTokenRotation(spec *Spec) bool {
	return spec.Requires != nil && slices.Contains(spec.Requires.Features, FeatureRefreshTokenRotation)
}

// validateRefreshTokenRotation checks a declared rotates_refresh_token: it
// belongs to the oauth2 flows that send a refresh token, and the file lists
// FeatureRefreshTokenRotation in requires.features (spec §15.3: a feature
// that is used is listed).
func validateRefreshTokenRotation(spec *Spec) error {
	auth := spec.Backend.Auth
	if !auth.RotatesRefreshToken {
		return nil
	}
	if !auth.sendsRefreshToken() {
		return fmt.Errorf("auth.rotates_refresh_token needs auth.type oauth2 with flow %q or %q: no other auth sends a refresh token",
			oauth2FlowRefreshToken, oauth2FlowAuthorizationCode)
	}
	if !listsRefreshTokenRotation(spec) {
		return fmt.Errorf("auth declares rotates_refresh_token, so requires.features must list %q", FeatureRefreshTokenRotation)
	}
	return nil
}

// refreshTokenRotationWarnings reports a file that lists
// FeatureRefreshTokenRotation without declaring rotates_refresh_token: true.
// The spec allows that, so the file loads. But its author most likely meant
// an API that replaces the refresh token, and a key that is misspelled or
// has no value leaves the token treated as one that stays: the backend
// then works until its first token request.
func refreshTokenRotationWarnings(spec *Spec) []string {
	if spec.Backend.Auth.RotatesRefreshToken || !listsRefreshTokenRotation(spec) {
		return nil
	}
	return []string{fmt.Sprintf("requires.features lists %q, but auth does not declare rotates_refresh_token: true: "+
		"the refresh token is treated as one the API does not replace", FeatureRefreshTokenRotation)}
}

// checkRequires enforces the file's requires block (DADL spec §15.3,
// ADR-0003): a runtime that cannot satisfy every entry refuses to load the
// file, naming the missing capability. Feature identifiers are matched
// against implementedFeatures; the toolmesh clause is matched against
// runtimeVersion.
//
// A runtimeVersion that is not a semver literal (e.g. the default "dev" of
// a build without ldflags) cannot be compared: the version clause is then
// skipped with a warning instead of refusing every requires-carrying file
// in development builds. The range syntax is still validated.
//
// The gate applies regardless of the declared spec URL — honoring a load
// restriction is always safe, even from a file claiming spec v0.1.
func checkRequires(spec *Spec, runtimeVersion string) error {
	req := spec.Requires
	if req == nil {
		return nil
	}

	for _, feature := range req.Features {
		if feature == "" {
			return fmt.Errorf("requires.features contains an empty feature identifier")
		}
		if !implementedFeatures[feature] {
			return fmt.Errorf("file requires feature %q, which this ToolMesh build does not implement (implemented: %s)",
				feature, strings.Join(slices.Sorted(maps.Keys(implementedFeatures)), ", "))
		}
	}

	if req.ToolMesh == "" {
		return nil
	}
	clauses, err := parseVersionRange(req.ToolMesh)
	if err != nil {
		return fmt.Errorf("requires.toolmesh: %w", err)
	}
	current, ok := parseVersion(runtimeVersion)
	if !ok {
		spec.Warnings = append(spec.Warnings, fmt.Sprintf(
			"requires.toolmesh %q not checked: running version %q is not a semver literal",
			req.ToolMesh, runtimeVersion))
		return nil
	}
	for _, c := range clauses {
		if !c.satisfiedBy(current) {
			return fmt.Errorf("file requires toolmesh %q, running version is %s", req.ToolMesh, runtimeVersion)
		}
	}
	return nil
}

// versionLiteralRe matches a version literal: optional v prefix,
// MAJOR.MINOR with optional .PATCH.
var versionLiteralRe = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?$`)

// parseVersion parses a semver literal into a comparable [major, minor,
// patch] triple. A missing patch component defaults to 0. Prerelease and
// build suffixes are not supported and report ok=false.
func parseVersion(s string) (v [3]int, ok bool) {
	m := versionLiteralRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return v, false
	}
	for i, part := range m[1:] {
		if part == "" {
			continue // optional patch
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return v, false // digits only per regexp; guards absurd lengths
		}
		v[i] = n
	}
	return v, true
}

// compareVersions returns -1, 0, or 1 as a is less than, equal to, or
// greater than b.
func compareVersions(a, b [3]int) int {
	for i := range a {
		switch {
		case a[i] < b[i]:
			return -1
		case a[i] > b[i]:
			return 1
		}
	}
	return 0
}

// versionClause is one comparison of a requires.toolmesh range.
type versionClause struct {
	op string // ">=", ">", "<=", "<", "="
	v  [3]int
}

// satisfiedBy reports whether version cur fulfills the clause.
func (c versionClause) satisfiedBy(cur [3]int) bool {
	cmp := compareVersions(cur, c.v)
	switch c.op {
	case ">=":
		return cmp >= 0
	case ">":
		return cmp > 0
	case "<=":
		return cmp <= 0
	case "<":
		return cmp < 0
	default: // "="
		return cmp == 0
	}
}

// rangeOperators in match order — two-character operators first so ">=" is
// not consumed as ">".
var rangeOperators = []string{">=", "<=", ">", "<", "="}

// parseVersionRange parses a requires.toolmesh range (spec §15.3):
// comma-separated AND clauses, each a comparison operator followed by a
// version literal. A bare version means exact match.
func parseVersionRange(rangeExpr string) ([]versionClause, error) {
	parts := strings.Split(rangeExpr, ",")
	clauses := make([]versionClause, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty clause in version range %q", rangeExpr)
		}
		op := "="
		rest := part
		for _, candidate := range rangeOperators {
			if strings.HasPrefix(part, candidate) {
				op = candidate
				rest = strings.TrimSpace(part[len(candidate):])
				break
			}
		}
		v, ok := parseVersion(rest)
		if !ok {
			return nil, fmt.Errorf("invalid version %q in range %q (expected MAJOR.MINOR[.PATCH])", rest, rangeExpr)
		}
		clauses = append(clauses, versionClause{op: op, v: v})
	}
	return clauses, nil
}
