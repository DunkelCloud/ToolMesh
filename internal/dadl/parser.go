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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/version"
)

// pathParamRe matches {param} placeholders in URL paths.
var pathParamRe = regexp.MustCompile(`\{(\w+)\}`)

// dadlSpecV01URL is the canonical URL of the DADL v0.1 specification.
const dadlSpecV01URL = "https://dadl.ai/spec/dadl-spec-v0.1.md"

// dadlSpecV02URL is the canonical URL of the DADL v0.2 specification.
// v0.2 is an additive superset of v0.1; features introduced with it
// (oauth2 flow refresh_token) require the file to declare this spec.
const dadlSpecV02URL = "https://dadl.ai/spec/dadl-spec-v0.2.md"

// Pagination strategy values used in DADL specs.
const (
	paginationStrategyCursor     = "cursor"
	paginationStrategyOffset     = "offset"
	paginationStrategyPage       = "page"
	paginationStrategyLinkHeader = "link_header"
)

// Pagination behavior values (spec §7): auto-fetch all pages, or expose the
// paging parameter to the caller.
const (
	paginationBehaviorAuto   = "auto"
	paginationBehaviorExpose = "expose"
)

// Streaming response handling values (spec §6.3).
const (
	streamHandlingCollect = "collect"
	streamHandlingSkip    = "skip"
)

// HTTP method literals used in DADL tool definitions.
const (
	httpMethodGET    = "GET"
	httpMethodPOST   = "POST"
	httpMethodPUT    = "PUT"
	httpMethodPATCH  = "PATCH"
	httpMethodDELETE = "DELETE"
	httpMethodHEAD   = "HEAD"
)

// Backend transport / param-location literals used in DADL specs.
const (
	backendTypeREST = "rest"
	paramInPath     = "path"
	paramInQuery    = "query"
	paramInBody     = "body"
	paramInHeader   = "header"
)

// supportedSpecs lists spec URLs accepted by this version of ToolMesh.
// Add new entries when a new DADL spec version is released.
var supportedSpecs = map[string]bool{
	dadlSpecV01URL: true,
	dadlSpecV02URL: true,
}

// specVersionRe extracts the version from a DADL spec URL.
var specVersionRe = regexp.MustCompile(`^https://dadl\.ai/spec/dadl-spec-v(\d+\.\d+)\.md$`)

// backendVersionRe matches the optional backend.version field — MAJOR.MINOR
// or MAJOR.MINOR.PATCH, both forms appear in the registry.
var backendVersionRe = regexp.MustCompile(`^\d+\.\d+(\.\d+)?$`)

// Parse reads and validates a .dadl file, returning the parsed Spec.
func Parse(path string) (*Spec, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path from trusted config
	if err != nil {
		return nil, fmt.Errorf("read dadl file %s: %w", path, err)
	}
	return ParseBytes(data)
}

// ParseBytes parses DADL content from bytes.
//
// Keys the runtime does not implement are collected into Spec.Warnings and
// otherwise ignored (DADL spec §15.3 warn-and-ignore) — except when the
// file's requires block names a missing capability, or lists redact and the
// file's masking may not take effect as written (see checkRequiredRedact).
// Both refuse the load entirely (fail-closed, ADR-0003).
func ParseBytes(data []byte) (*Spec, error) {
	var spec Spec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("parse dadl: %w", err)
	}
	if err := Validate(&spec); err != nil {
		return nil, fmt.Errorf("validate dadl: %w", err)
	}
	unknown, others := unknownKeys(data)
	spec.Warnings = slices.Concat(others, unknownKeyWarnings(unknown),
		healthWarnings(&spec.Backend), refreshTokenRotationWarnings(&spec))
	if err := checkRequires(&spec, version.Version); err != nil {
		return nil, fmt.Errorf("refusing to load dadl: %w", err)
	}
	if err := checkRequiredRedact(&spec, data, unknown); err != nil {
		return nil, fmt.Errorf("refusing to load dadl: %w", err)
	}
	// Normalize CRLF to LF so the same file produces the same hash on Windows and Linux.
	normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	hash := sha256.Sum256(normalized)
	spec.ContentHash = hex.EncodeToString(hash[:])
	return &spec, nil
}

// yamlFieldErrRe matches the unknown-field messages gopkg.in/yaml.v3 emits
// under Decoder.KnownFields(true): "line N: field F not found in type T".
var yamlFieldErrRe = regexp.MustCompile(`^line (\d+): field (\S+) not found in type (\S+)$`)

// typeResponseConfig is the name yaml.v3 gives [ResponseConfig] in its
// unknown-field messages.
const typeResponseConfig = "dadl.ResponseConfig"

// yamlTypeContext maps the Go struct names appearing in yaml.v3 unknown-field
// messages to the DADL document location they represent, so warnings speak
// spec language instead of Go type names.
var yamlTypeContext = map[string]string{
	"dadl.Spec":                "top level",
	"dadl.RequiresConfig":      "requires",
	"dadl.BackendDef":          "backend",
	"dadl.AuthConfig":          "auth",
	"dadl.SessionLogin":        "auth.login",
	"dadl.InjectRule":          "auth.inject",
	"dadl.RefreshConfig":       "auth.refresh",
	"dadl.DefaultsConfig":      "defaults",
	"dadl.PaginationConfig":    "pagination",
	"dadl.PaginationRequest":   "pagination.request",
	"dadl.PaginationResponse":  "pagination.response",
	"dadl.ErrorConfig":         "errors",
	"dadl.RateLimitConfig":     "errors.rate_limit",
	"dadl.RetryStrategyConfig": "errors.retry_strategy",
	typeResponseConfig:         "response",
	"dadl.ToolDef":             "tool definition",
	"dadl.IdempotencyConfig":   "idempotency",
	"dadl.ParamDef":            "parameter definition",
	"dadl.BodyDef":             "body",
	"dadl.CompositeDef":        "composite definition",
	"dadl.ScopingConfig":       "scoping",
	"dadl.ScopeDef":            "scoping.scopes",
	"dadl.DiscoveryConfig":     "scoping.discovery",
	"dadl.HealthConfig":        "health",
	"dadl.UploadConfig":        "upload",
}

// unknownKey is a key that this runtime does not know, at one place of a
// DADL document.
type unknownKey struct {
	field  string
	goType string // the struct the key was met in, as yaml.v3 names it
	line   int
}

// context names the document location of the key in spec language.
func (k unknownKey) context() string {
	if context, ok := yamlTypeContext[k.goType]; ok {
		return context
	}
	return strings.TrimPrefix(k.goType, "dadl.")
}

// unknownKeys re-decodes data strictly and returns every key this runtime
// does not know, in document order. Underscore-prefixed keys are the spec's
// YAML anchor workspace and are left out. A message of the decoder that is
// not about an unknown field is returned in others as it is.
//
// It relies on the lenient decode in ParseBytes having succeeded: the only
// errors the strict re-decode can add are unknown-field errors.
func unknownKeys(data []byte) (keys []unknownKey, others []string) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var strict Spec
	err := dec.Decode(&strict)
	if err == nil {
		return nil, nil
	}
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		// Unexpected given the lenient decode succeeded — surface rather than drop.
		return nil, []string{fmt.Sprintf("strict re-parse failed: %v", err)}
	}
	for _, msg := range typeErr.Errors {
		m := yamlFieldErrRe.FindStringSubmatch(msg)
		if m == nil {
			others = append(others, msg)
			continue
		}
		line, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			others = append(others, msg)
			continue
		}
		if strings.HasPrefix(m[2], "_") {
			continue
		}
		keys = append(keys, unknownKey{field: m[2], goType: m[3], line: line})
	}
	return keys, others
}

// unknownKeyWarnings words the spec §15.3 runtime policy for keys: warn and
// ignore, so a file using only additive newer features keeps working —
// degraded but visibly.
//
// It aggregates per key and location kind: a key repeated across many tools
// (e.g. max_body_size on every upload tool) yields one warning with a
// count, not one per occurrence.
func unknownKeyWarnings(keys []unknownKey) []string {
	type kind struct{ field, goType string }
	counts := make(map[kind]int)
	var order []unknownKey
	for _, k := range keys {
		id := kind{k.field, k.goType}
		if counts[id] == 0 {
			order = append(order, k)
		}
		counts[id]++
	}
	warnings := make([]string, 0, len(order))
	for _, k := range order {
		location := fmt.Sprintf("line %d", k.line)
		if n := counts[kind{k.field, k.goType}]; n > 1 {
			location = fmt.Sprintf("%d occurrences, first at line %d", n, k.line)
		}
		warnings = append(warnings, fmt.Sprintf(
			"%s%q in %s (%s): not implemented by this ToolMesh version, ignored (DADL spec 15.3)",
			unknownKeyWarningPrefix, k.field, k.context(), location))
	}
	return warnings
}

// unknownKeyWarningPrefix opens every §15.3 unknown-key warning. It is a
// constant so [IsUnknownKeyWarning] and the message above cannot drift apart.
const unknownKeyWarningPrefix = "unknown key "

// IsUnknownKeyWarning reports whether a [Spec.Warnings] entry is a §15.3
// unknown-key finding rather than one of the other notes parsing can leave
// (currently: a requires.toolmesh range that a non-semver build could not
// check).
//
// The two classes call for opposite handling and the caller has to tell them
// apart. §15.3 gives runtimes and publish-time validators different duties for
// the same file — a runtime MUST warn and ignore, a linter MUST reject — so a
// tool acting in the linter role needs to know which findings that rule covers.
func IsUnknownKeyWarning(warning string) bool {
	return strings.HasPrefix(warning, unknownKeyWarningPrefix)
}

// validAuthTypes lists the supported authentication types.
var validAuthTypes = map[string]bool{
	authTypeBearer:  true,
	authTypeOAuth2:  true,
	authTypeSession: true,
	authTypeAPIKey:  true,
	authTypeBasic:   true,
	authTypeSigV4:   true,
}

// validPaginationStrategies lists the supported pagination strategies.
var validPaginationStrategies = map[string]bool{
	paginationStrategyCursor:     true,
	paginationStrategyOffset:     true,
	paginationStrategyPage:       true,
	paginationStrategyLinkHeader: true,
}

// validMethods lists the supported HTTP methods.
var validMethods = map[string]bool{
	httpMethodGET:    true,
	httpMethodPOST:   true,
	httpMethodPUT:    true,
	httpMethodPATCH:  true,
	httpMethodDELETE: true,
	httpMethodHEAD:   true,
}

// Validate checks a Spec for structural correctness.
func Validate(spec *Spec) error {
	if !supportedSpecs[spec.Spec] {
		supported := make([]string, 0, len(supportedSpecs))
		for s := range supportedSpecs {
			supported = append(supported, s)
		}
		return fmt.Errorf("unsupported spec %q (supported: %s)", spec.Spec, strings.Join(supported, ", "))
	}

	b := &spec.Backend
	if b.Type != backendTypeREST {
		return fmt.Errorf("backend.type must be \"rest\", got %q", b.Type)
	}
	// base_url is optional in the DADL — can be provided via backends.yaml at runtime
	if b.Name == "" {
		return fmt.Errorf("backend.name must not be empty")
	}

	// Validate optional backend.version — accept MAJOR.MINOR or MAJOR.MINOR.PATCH.
	if b.Version != "" && !backendVersionRe.MatchString(b.Version) {
		return fmt.Errorf("backend.version %q must be MAJOR.MINOR or MAJOR.MINOR.PATCH (e.g. \"1.0\", \"1.2.1\")", b.Version)
	}

	// Validate auth
	if b.Auth.Type == authTypeAPIKeyAlias {
		// Core Runtimes MUST accept api_key as an alias for apikey
		// (spec §15.4); normalize so the rest of the runtime sees one value.
		b.Auth.Type = authTypeAPIKey
	}
	if b.Auth.Type != "" {
		if !validAuthTypes[b.Auth.Type] {
			return fmt.Errorf("auth.type must be one of bearer, oauth2, session, apikey, basic, sigv4; got %q", b.Auth.Type)
		}
		if b.Auth.Type == authTypeSigV4 {
			if err := validateSigV4(b.Auth); err != nil {
				return err
			}
		}
		if b.Auth.Type == authTypeOAuth2 {
			// The v0.2 flows are rejected under a v0.1 declaration: this
			// keeps the spec URL an honest capability contract — pre-v0.2
			// runtimes fail such files at load time instead of sending the
			// wrong grant at call time.
			requireV02 := func(flow string) error {
				if spec.Spec == dadlSpecV01URL {
					return fmt.Errorf("auth.flow %q requires spec v0.2 (%s)", flow, dadlSpecV02URL)
				}
				return nil
			}
			switch b.Auth.Flow {
			case "", oauth2FlowClientCredentials:
			case oauth2FlowRefreshToken:
				if err := requireV02(oauth2FlowRefreshToken); err != nil {
					return err
				}
				if b.Auth.RefreshTokenCredential == "" {
					return fmt.Errorf("auth.flow %q requires auth.refresh_token_credential", oauth2FlowRefreshToken)
				}
			case oauth2FlowJWTBearer:
				if err := requireV02(oauth2FlowJWTBearer); err != nil {
					return err
				}
				if b.Auth.ServiceAccountCredential == "" {
					return fmt.Errorf("auth.flow %q requires auth.service_account_credential", oauth2FlowJWTBearer)
				}
			case oauth2FlowAuthorizationCode:
				if err := requireV02(oauth2FlowAuthorizationCode); err != nil {
					return err
				}
				if b.Auth.RefreshTokenCredential == "" {
					return fmt.Errorf("auth.flow %q requires auth.refresh_token_credential (populated by the setup flow)", oauth2FlowAuthorizationCode)
				}
				if b.Auth.AuthorizeURL == "" {
					return fmt.Errorf("auth.flow %q requires auth.authorize_url", oauth2FlowAuthorizationCode)
				}
			default:
				return fmt.Errorf("auth.flow must be one of client_credentials, refresh_token, jwt_bearer, authorization_code; got %q", b.Auth.Flow)
			}
		}
	}

	// Credential names reach environment variable names, error messages and
	// suggested backends.yaml lines, so they are plain identifiers.
	if err := validateCredentialNames(b.Auth); err != nil {
		return err
	}
	if err := validateLoginOptional(b.Auth); err != nil {
		return err
	}
	if err := validateRefreshTokenRotation(spec); err != nil {
		return err
	}

	// Validate default pagination
	if b.Defaults.Pagination != nil {
		if err := validatePagination(b.Defaults.Pagination, "defaults.pagination"); err != nil {
			return err
		}
	}

	// Validate default response config
	if err := validateResponse(b.Defaults.Response, "defaults.response"); err != nil {
		return err
	}

	// Validate default error config
	if err := validateErrors(b.Defaults.Errors, "defaults.errors"); err != nil {
		return err
	}

	// Validate tools
	if len(b.Tools) == 0 {
		return fmt.Errorf("backend must define at least one tool")
	}

	for name, tool := range b.Tools {
		if err := validateTool(name, &tool, &b.Defaults); err != nil {
			return err
		}
	}
	if err := validateUploadFeature(spec); err != nil {
		return err
	}
	if err := validateGreedyLabels(spec); err != nil {
		return err
	}
	if err := validateXMLResponse(spec); err != nil {
		return err
	}
	if err := validateInheritedRedact(spec); err != nil {
		return err
	}

	// Validate composites
	for name, comp := range b.Composites {
		if err := validateComposite(name, &comp, b.Tools, b.Composites); err != nil {
			return err
		}
	}

	// Validate the health check (spec §4.6) — a form-1 check references a
	// tool, so it runs after the per-tool pass.
	if err := validateHealth(b); err != nil {
		return err
	}

	// Validate v0.2 tool metadata (spec §6.5/§6.7) — needs the full tool
	// and composite maps for replaced_by resolution, so it runs after the
	// per-tool pass.
	for name := range b.Types {
		if !typeNameRe.MatchString(name) {
			return fmt.Errorf("types name %q is not a valid identifier", name)
		}
	}
	for name, tool := range b.Tools {
		if tool.Deprecated != nil {
			switch tool.Deprecated.(type) {
			case bool, string:
			default:
				return fmt.Errorf("tool %q: deprecated must be true/false or a reason string, got %T", name, tool.Deprecated)
			}
		}
		if tool.ReplacedBy != "" {
			_, isTool := b.Tools[tool.ReplacedBy]
			_, isComp := b.Composites[tool.ReplacedBy]
			if !isTool && !isComp {
				return fmt.Errorf("tool %q: replaced_by %q does not name a tool or composite in this file", name, tool.ReplacedBy)
			}
		}
		if tool.Returns != nil {
			if _, err := ReturnsToTS(tool.Returns, b.Types); err != nil {
				return fmt.Errorf("tool %q: returns: %w", name, err)
			}
		}
	}

	return nil
}

func validateTool(name string, tool *ToolDef, defaults *DefaultsConfig) error {
	if tool.Method == "" {
		return fmt.Errorf("tool %q: method is required", name)
	}
	if !validMethods[strings.ToUpper(tool.Method)] {
		return fmt.Errorf("tool %q: unsupported method %q", name, tool.Method)
	}
	if tool.Path == "" {
		return fmt.Errorf("tool %q: path is required", name)
	}
	if err := CheckToolPathAuthority(tool.Path); err != nil {
		return fmt.Errorf("tool %q: %w", name, err)
	}
	if err := CheckToolPathQuery(tool.Path); err != nil {
		return fmt.Errorf("tool %q: %w", name, err)
	}

	// Check that path params referenced in the path template are declared in params
	pathParams := pathParamRe.FindAllStringSubmatch(tool.Path, -1)
	for _, match := range pathParams {
		paramName := match[1]
		param, exists := tool.Params[paramName]
		if !exists {
			return fmt.Errorf("tool %q: path parameter {%s} not declared in params", name, paramName)
		}
		if param.In != "" && param.In != paramInPath {
			return fmt.Errorf("tool %q: parameter %q is used in path but declared as in=%q", name, paramName, param.In)
		}
	}

	if err := refuseCredentialDefaults(fmt.Sprintf("tool %q", name), tool.Params); err != nil {
		return err
	}
	if err := validateParamDecls(fmt.Sprintf("tool %q", name), tool.Params); err != nil {
		return err
	}

	if err := validateFileURLParams(name, tool); err != nil {
		return err
	}

	if err := validateIdempotency(name, tool, defaults); err != nil {
		return err
	}

	if err := validateErrors(tool.Errors, fmt.Sprintf("tool %q: errors", name)); err != nil {
		return err
	}

	if err := validateNotReadyOn(name, tool, defaults); err != nil {
		return err
	}

	if err := validateUpload(name, tool); err != nil {
		return err
	}

	return validateResponse(tool.Response, fmt.Sprintf("tool %q: response", name))
}

// validateNotReadyOn checks a tool's not_ready_on list. Sending a request
// again is harmless only for a read, so the list is limited to GET and HEAD
// tools: on a write, a 202 usually says the operation was accepted, and a
// second request would start it again. The statuses are 2xx other than 200;
// a non-2xx status that should be retried belongs in errors.retry_on. A
// streamed binary response is piped to the file broker without passing the
// retry logic, so the list could not take effect there.
func validateNotReadyOn(name string, tool *ToolDef, defaults *DefaultsConfig) error {
	if len(tool.NotReadyOn) == 0 {
		return nil
	}
	method := strings.ToUpper(tool.Method)
	if method != httpMethodGET && method != httpMethodHEAD {
		return fmt.Errorf("tool %q: not_ready_on is only allowed on GET and HEAD tools, this one is %s", name, method)
	}
	for _, status := range tool.NotReadyOn {
		if status <= 200 || status > 299 {
			return fmt.Errorf("tool %q: not_ready_on status %d must be a 2xx status other than 200; a non-2xx status to retry belongs in errors.retry_on", name, status)
		}
	}
	rc := tool.Response
	if rc == nil {
		rc = defaults.Response
	}
	if rc != nil && rc.Streaming && rc.StreamHandling == streamHandlingCollect && (rc.Binary || rc.IsFileURL()) {
		return fmt.Errorf("tool %q: not_ready_on cannot be combined with a streamed binary response", name)
	}
	return nil
}

// CheckToolPathAuthority returns an error when an absolute tool path has a
// {placeholder} in its scheme, host or port. A parameter value there would
// let the caller choose the host the request goes to, with the backend's
// credentials; a path parameter is escaped as a path segment, which keeps
// "@" and ":", so even a placeholder inside a host name
// ("{region}.example.com") can turn into userinfo or a port. Placeholders
// belong in the path and query only.
func CheckToolPathAuthority(path string) error {
	i := strings.Index(path, "://")
	if i < 0 {
		return nil
	}
	authority := path[i+3:]
	if j := strings.IndexAny(authority, "/?#"); j >= 0 {
		authority = authority[:j]
	}
	if strings.Contains(path[:i], "{") || strings.Contains(authority, "{") {
		return fmt.Errorf("path %q has a placeholder in its scheme, host or port; only the path and query may hold parameters", path)
	}
	return nil
}

// CheckToolPathQuery returns an error when a tool path has a {placeholder}
// in its query or fragment, that is after its first "?" or "#". A path
// parameter is escaped as a path segment, which leaves "&" and "=" as they
// are: in the query part of a template such as "/search?q={q}", the value
// "x&admin=true" would add a query parameter of its own, one that no
// declaration names and no policy sees. A parameter that belongs in the
// query is declared with "in: query"; its value is then escaped as one.
func CheckToolPathQuery(path string) error {
	i := strings.IndexAny(path, "?#")
	if i < 0 || !strings.Contains(path[i:], "{") {
		return nil
	}
	return fmt.Errorf("path %q has a placeholder in its query or fragment; declare the parameter with in: query and leave it out of the path", path)
}

// validateIdempotency checks a tool's idempotency block (spec §6.6): the
// header name is required and must not collide — case-insensitively, as
// HTTP header names compare — with an `in: header` param or a
// defaults.headers key, and the generator must be one this runtime
// implements (behavior-determining enum, fail-closed per §15.3).
func validateIdempotency(name string, tool *ToolDef, defaults *DefaultsConfig) error {
	idem := tool.Idempotency
	if idem == nil {
		return nil
	}
	if idem.Header == "" {
		return fmt.Errorf("tool %q: idempotency.header is required", name)
	}
	switch idem.Generate {
	case "", generateUUIDv4:
	default:
		return fmt.Errorf("tool %q: idempotency.generate %q is not implemented (defined in v0.2: %s)", name, idem.Generate, generateUUIDv4)
	}
	for pname, p := range tool.Params {
		if p.In == paramInHeader && strings.EqualFold(pname, idem.Header) {
			return fmt.Errorf("tool %q: idempotency.header %q collides with header param %q", name, idem.Header, pname)
		}
	}
	for hname := range defaults.Headers {
		if strings.EqualFold(hname, idem.Header) {
			return fmt.Errorf("tool %q: idempotency.header %q collides with defaults.headers key %q", name, idem.Header, hname)
		}
	}
	return nil
}

// validateErrors checks an errors block (tool-level or backend defaults):
// errors.map keys must be 4xx/5xx with non-empty codes (spec §8.2), and the
// message_path / code_path JSONPaths must parse in the §9.4 dialect.
func validateErrors(ec *ErrorConfig, prefix string) error {
	if ec == nil {
		return nil
	}
	for status, code := range ec.Map {
		if status < 400 || status > 599 {
			return fmt.Errorf("%s.map: status %d cannot be mapped — only 4xx/5xx statuses enter error mapping", prefix, status)
		}
		if code == "" {
			return fmt.Errorf("%s.map: status %d maps to an empty code", prefix, status)
		}
	}
	// A status must not appear in both retry_on and terminal (spec §8/§15.2).
	retryable := make(map[int]bool, len(ec.RetryOn))
	for _, s := range ec.RetryOn {
		retryable[s] = true
	}
	for _, s := range ec.Terminal {
		if retryable[s] {
			return fmt.Errorf("%s: status %d appears in both retry_on and terminal", prefix, s)
		}
	}
	if ec.MessagePath != "" {
		if _, err := NewJSONPath(ec.MessagePath); err != nil {
			return fmt.Errorf("%s.message_path: %w", prefix, err)
		}
	}
	if ec.CodePath != "" {
		if _, err := NewJSONPath(ec.CodePath); err != nil {
			return fmt.Errorf("%s.code_path: %w", prefix, err)
		}
	}
	return nil
}

// validateFileURLParams enforces the file_url constraints of DADL spec §6.2.1:
// file_url params carry the request payload, so they must be `in: body`, and
// outside multipart/form-data mode the fetched bytes ARE the raw request body —
// a second body param would have nowhere to go.
func validateFileURLParams(name string, tool *ToolDef) error {
	fileURLCount := 0
	otherBodyCount := 0
	for pname, p := range tool.Params {
		if p.Type == ParamTypeFileURL {
			if p.In != paramInBody {
				return fmt.Errorf("tool %q: file_url parameter %q must be in: body, got in: %q", name, pname, p.In)
			}
			fileURLCount++
		} else if p.In == paramInBody {
			otherBodyCount++
		}
	}
	// An upload tool sends its other body parameters as the metadata of the
	// session request and the file on its own; validateUpload checks it.
	if fileURLCount > 0 && tool.ContentType != ContentTypeMultipartForm && tool.Upload == nil {
		if fileURLCount > 1 {
			return fmt.Errorf("tool %q: multiple file_url parameters require content_type: %s", name, ContentTypeMultipartForm)
		}
		if otherBodyCount > 0 {
			return fmt.Errorf("tool %q: a file_url parameter must be the only body parameter unless content_type is %s", name, ContentTypeMultipartForm)
		}
	}
	return nil
}

// validateResponse checks the response block of a tool or the backend defaults.
func validateResponse(rc *ResponseConfig, prefix string) error {
	if rc == nil {
		return nil
	}
	if rc.Type != "" && rc.Type != ResponseTypeFileURL {
		return fmt.Errorf("%s.type must be %q or empty, got %q", prefix, ResponseTypeFileURL, rc.Type)
	}
	if rc.TTL != "" {
		if rc.Type != ResponseTypeFileURL {
			return fmt.Errorf("%s.ttl requires type: %s", prefix, ResponseTypeFileURL)
		}
		d, err := time.ParseDuration(rc.TTL)
		if err != nil {
			return fmt.Errorf("%s.ttl %q is not a valid duration (e.g. \"24h\"): %w", prefix, rc.TTL, err)
		}
		if d <= 0 {
			return fmt.Errorf("%s.ttl must be positive, got %q", prefix, rc.TTL)
		}
	}
	// stream_handling is a behavior-determining enum (spec §15.3).
	switch rc.StreamHandling {
	case "", streamHandlingCollect, streamHandlingSkip:
	default:
		return fmt.Errorf("%s.stream_handling must be collect or skip; got %q", prefix, rc.StreamHandling)
	}
	if err := validateResponseFormat(rc, prefix); err != nil {
		return err
	}
	if len(rc.Redact) > 0 {
		// Binary and file_url responses bypass the transform pipeline, so a
		// redact list in the same block could never apply — reject the
		// contradiction instead of silently skipping a security control.
		if rc.Binary || rc.IsFileURL() {
			return fmt.Errorf("%s.redact cannot be combined with binary or file_url responses", prefix)
		}
		for _, p := range rc.Redact {
			if _, err := NewJSONPath(p); err != nil {
				return fmt.Errorf("%s.redact path %q: %w", prefix, p, err)
			}
		}
	}
	return nil
}

func validatePagination(p *PaginationConfig, prefix string) error {
	if p.Strategy != "" && !validPaginationStrategies[p.Strategy] {
		return fmt.Errorf("%s.strategy must be one of cursor, offset, page, link_header; got %q", prefix, p.Strategy)
	}
	// behavior is a behavior-determining enum (spec §15.3): an
	// unimplemented value must be rejected fail-closed, not guessed.
	switch p.Behavior {
	case "", paginationBehaviorAuto, paginationBehaviorExpose:
	default:
		return fmt.Errorf("%s.behavior must be auto or expose; got %q", prefix, p.Behavior)
	}
	return nil
}

func validateComposite(name string, comp *CompositeDef, tools map[string]ToolDef, composites map[string]CompositeDef) error {
	if comp.Description == "" {
		return fmt.Errorf("composite %q: description is required", name)
	}
	if strings.TrimSpace(comp.Code) == "" {
		return fmt.Errorf("composite %q: code must not be empty", name)
	}
	if err := refuseCredentialDefaults(fmt.Sprintf("composite %q", name), comp.Params); err != nil {
		return err
	}
	if err := validateParamDecls(fmt.Sprintf("composite %q", name), comp.Params); err != nil {
		return err
	}

	// Validate timeout
	if comp.Timeout != "" {
		d, err := time.ParseDuration(comp.Timeout)
		if err != nil {
			return fmt.Errorf("composite %q: invalid timeout %q: %w", name, comp.Timeout, err)
		}
		if d > MaxCompositeTimeout {
			return fmt.Errorf("composite %q: timeout %s exceeds maximum %s", name, comp.Timeout, MaxCompositeTimeout)
		}
		if d <= 0 {
			return fmt.Errorf("composite %q: timeout must be positive", name)
		}
	}

	// Validate depends_on references — must be primitive tools, not other composites
	for _, dep := range comp.DependsOn {
		if _, ok := tools[dep]; !ok {
			return fmt.Errorf("composite %q: depends_on references unknown tool %q", name, dep)
		}
		if _, ok := composites[dep]; ok {
			return fmt.Errorf("composite %q: depends_on must reference primitive tools, not composite %q", name, dep)
		}
	}

	// Composite name must not collide with primitive tools
	if _, ok := tools[name]; ok {
		return fmt.Errorf("composite %q: name conflicts with a primitive tool", name)
	}

	return nil
}
