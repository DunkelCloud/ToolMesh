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

// Package dadl implements parsing and validation of DADL (Dunkel API Description Language) files.
package dadl

import "time"

// Spec represents a parsed .dadl file.
type Spec struct {
	Spec       string          `yaml:"spec"`
	Requires   *RequiresConfig `yaml:"requires"`
	Credits    []string        `yaml:"credits"`
	SourceName string          `yaml:"source_name"`
	SourceURL  string          `yaml:"source_url"`
	Date       string          `yaml:"date"`
	Backend    BackendDef      `yaml:"backend"`

	// ContentHash is the hex-encoded SHA-256 digest of the DADL file content
	// with CRLF line endings normalized to LF, so the value is identical on
	// Windows and Linux for the same logical file.
	// Populated by ParseBytes; not part of the YAML schema.
	ContentHash string `yaml:"-"`

	// Warnings collects non-fatal findings from parsing: every key the
	// runtime does not implement (DADL spec §15.3 warn-and-ignore) and a
	// note when requires.toolmesh cannot be checked because the build
	// carries no semver version. Populated by ParseBytes; callers decide
	// where to log them.
	Warnings []string `yaml:"-"`
}

// RequiresConfig is the top-level requires block (DADL spec §15.3): hard
// requirements the loading runtime must satisfy — otherwise it refuses to
// load the file (fail-closed, ADR-0003).
type RequiresConfig struct {
	// ToolMesh is a semver range the running ToolMesh version must satisfy,
	// e.g. ">=0.9.0" or ">=0.9.0, <2.0.0" — comparison operators >=, >, <=,
	// <, = joined by comma-separated AND.
	ToolMesh string `yaml:"toolmesh"`
	// Features lists spec-defined feature identifiers the runtime must
	// implement, e.g. "redact", "jwt_bearer" (see the spec §15.3 table).
	Features []string `yaml:"features"`
}

// ContainsCode returns true if the spec has composite tools (inline JavaScript).
// Used by CI/CD pipelines to gate on AST-based static analysis.
func (s *Spec) ContainsCode() bool {
	return len(s.Backend.Composites) > 0
}

// BackendDef describes a REST API backend with its tools, auth, and behavior.
type BackendDef struct {
	Name        string                  `yaml:"name"`
	Type        string                  `yaml:"type"`    // must be "rest"
	Version     string                  `yaml:"version"` // optional, MAJOR.MINOR or MAJOR.MINOR.PATCH
	BaseURL     string                  `yaml:"base_url"`
	Description string                  `yaml:"description"`
	Auth        AuthConfig              `yaml:"auth"`
	Defaults    DefaultsConfig          `yaml:"defaults"`
	Tools       map[string]ToolDef      `yaml:"tools"`
	Types       map[string]any          `yaml:"types"`          // JSON Schema subset for TS generation
	Composites  map[string]CompositeDef `yaml:"composites"`     // server-side JS functions combining tools
	Scoping     *ScopingConfig          `yaml:"scoping"`        // nil = expose all tools
	OpenAPI     string                  `yaml:"openapi_source"` // optional path to OpenAPI spec
	// Health declares the backend health check (spec §4.6). nil means no
	// check exists and nothing runs.
	Health *HealthConfig `yaml:"health"`

	// Documentation-oriented fields (spec §§3–4), parsed so spec-conformant
	// files do not trip the §15.3 unknown-key warning. The request pipeline
	// does not interpret them; they are read by registry tooling and future
	// interface generation.
	ArazzoSource string `yaml:"arazzo_source"` // §4: Arazzo workflow doc context
	Coverage     any    `yaml:"coverage"`      // §4.1: API coverage metadata
	Hints        any    `yaml:"hints"`         // §4.2: per-tool domain knowledge
	Setup        any    `yaml:"setup"`         // §4.3: credential/setup instructions
	Examples     any    `yaml:"examples"`      // §4.4: multi-step code examples
}

// DefaultsConfig provides default settings inherited by all tools unless overridden.
type DefaultsConfig struct {
	Headers    map[string]string `yaml:"headers"`
	Pagination *PaginationConfig `yaml:"pagination"`
	Errors     *ErrorConfig      `yaml:"errors"`
	Response   *ResponseConfig   `yaml:"response"`
	// ContentType is the request-body Content-Type applied to every tool that
	// does not set its own `content_type`. It both selects the body encoding
	// (e.g. "application/x-www-form-urlencoded" → form encoding) and is sent as
	// the Content-Type header on requests that carry a body. This lets a backend
	// whose API uniformly expects one encoding — e.g. OPNsense, which reads PHP
	// $_POST and ignores JSON bodies — declare it once instead of on every tool.
	// Per-tool ToolDef.ContentType overrides this default.
	ContentType string `yaml:"content_type"`
	// NestBodyKeys, when true, makes the backend treat a dot in an `in: body`
	// parameter name as a nesting separator: `gateway.monitor` is marshaled as
	// {"gateway":{"monitor":…}} (JSON) or gateway[monitor] (form-urlencoded)
	// instead of the literal flat key "gateway.monitor". This matches PHP/Phalcon
	// model backends (e.g. OPNsense set_*/add_*) that read nested $_POST nodes.
	// It is opt-in because other backends — notably RouterOS/MikroTik REST — use
	// dotted property names as literal flat keys, where nesting would corrupt the
	// request. Per-tool ToolDef.NestBodyKeys overrides this default.
	NestBodyKeys bool `yaml:"nest_body_keys"`
}

// ToolDef describes a single REST API tool (endpoint).
type ToolDef struct {
	Method      string `yaml:"method"` // GET, POST, PUT, PATCH, DELETE
	Path        string `yaml:"path"`   // /resource/{id}
	Description string `yaml:"description"`
	// Access classifies the operation for downstream policy decisions.
	// Well-known values: "read", "write", "admin", "dangerous". DADL authors
	// may use any custom string (e.g. "billing", "pii"). Empty means
	// unclassified — policies that require an explicit value should reject
	// such tools when running in strict mode.
	Access      string              `yaml:"access"`
	Params      map[string]ParamDef `yaml:"params"`
	Body        *BodyDef            `yaml:"body"`
	Response    *ResponseConfig     `yaml:"response"`
	Pagination  any                 `yaml:"pagination"` // *PaginationConfig, "none", or nil (inherit defaults)
	Errors      *ErrorConfig        `yaml:"errors"`     // nil = inherit defaults
	ContentType string              `yaml:"content_type"`
	// NestBodyKeys overrides DefaultsConfig.NestBodyKeys for this tool. nil
	// inherits the backend default; a non-nil value forces nesting on or off.
	NestBodyKeys *bool `yaml:"nest_body_keys"`
	// MaxBodySize caps this tool's request body (spec §6), written as a size
	// string: "50MB", "128 KiB", or a bare byte count. Empty means the
	// runtime's own ceiling applies. See [ParseByteSize] for the grammar and
	// RESTAdapter for how the declared value combines with that ceiling.
	MaxBodySize string `yaml:"max_body_size"`
	// DependsOn is informational (spec §6): tools that should be called
	// first, surfaced as a JSDoc hint. Not enforced by the runtime.
	DependsOn []string `yaml:"depends_on"`
	// Idempotency declares the idempotency-key header for safe write
	// retries (spec §6.6). nil = the tool has no key support.
	Idempotency *IdempotencyConfig `yaml:"idempotency"`
	// RetryUnsafe opts a non-idempotent write into automatic retries
	// although it declares no idempotency — the author accepts duplicate
	// execution (spec §8 retry safety). Default false.
	RetryUnsafe bool `yaml:"retry_unsafe"`
	// NotReadyOn lists the 2xx statuses with which the API answers a read
	// whose result it is still preparing — GitHub's repository statistics
	// send 202 with an empty body while they fill their cache. A response
	// with one of these statuses is not the result: the request is sent
	// again under the effective errors.retry_strategy, and a status that
	// outlasts the retries fails the call with the not_ready code instead of
	// passing the empty body on as a success. Only GET and HEAD tools may
	// declare it, and only 2xx statuses other than 200; a non-2xx status
	// that should be retried belongs in errors.retry_on. A ToolMesh
	// extension: DADL spec v0.2 does not define the key.
	NotReadyOn []int `yaml:"not_ready_on"`
	// Upload makes the tool a resumable upload of its file_url parameter
	// (see UploadConfig). nil = an ordinary request. A ToolMesh extension:
	// DADL spec v0.2 does not define the key, and a file that uses it must
	// list FeatureResumableUpload in requires.features.
	Upload *UploadConfig `yaml:"upload"`
	// Returns types the result for TypeScript generation (spec §6.5):
	// either the name of a `types` entry (string) or an inline schema
	// (map). Describes the value after the response pipeline; never
	// validated against at runtime.
	Returns any `yaml:"returns"`
	// Deprecated marks the tool deprecated (spec §6.7): true, or a string
	// carrying the reason. The tool stays fully functional.
	Deprecated any `yaml:"deprecated"`
	// ReplacedBy names the successor tool or composite in this file
	// (spec §6.7).
	ReplacedBy string `yaml:"replaced_by"`
}

// DeprecationInfo reports whether the tool is deprecated and the optional
// reason string (spec §6.7). A bare `deprecated: true` yields ("", true);
// `deprecated: false` and absence yield ("", false).
func (t *ToolDef) DeprecationInfo() (reason string, deprecated bool) {
	switch v := t.Deprecated.(type) {
	case bool:
		return "", v
	case string:
		return v, true
	default:
		return "", false
	}
}

// IdempotencyConfig describes the idempotency-key header of a tool
// (spec §6.6): ToolMesh generates the key before the first attempt and
// replays it on every retry of the same logical call.
type IdempotencyConfig struct {
	// Header is the header name the API expects (e.g. "Idempotency-Key").
	Header string `yaml:"header"`
	// Generate selects the key generator. "uuid_v4" (default when empty)
	// is the only generator defined in v0.2.
	Generate string `yaml:"generate"`
}

// ParamDef describes a single parameter for a tool.
type ParamDef struct {
	Type     string `yaml:"type"` // string, integer, number, boolean, array, object, file_url, file
	In       string `yaml:"in"`   // path, query, header, body
	Required bool   `yaml:"required"`
	Default  any    `yaml:"default"`
	// Description documents the parameter (spec §6.1). Not yet emitted into
	// the generated TypeScript interface.
	Description string `yaml:"description"`
	// gateway marks a parameter ToolMesh declares for its own use (see
	// GatewayParam). A DADL cannot set it.
	gateway bool
}

// ParamInGateway is the location of a parameter ToolMesh consumes itself:
// it is declared, checked and shown like any other and never sent to the
// API.
const ParamInGateway = "gateway"

// GatewayParam returns a string parameter that ToolMesh adds to a tool for
// its own use.
func GatewayParam(description string) ParamDef {
	return ParamDef{Type: "string", In: ParamInGateway, Description: description, gateway: true}
}

// Gateway reports whether the parameter was added by ToolMesh with
// GatewayParam, as opposed to declared by the DADL.
func (p ParamDef) Gateway() bool { return p.gateway }

// ParamTypeFileURL is the ParamDef.Type for file inputs referenced by URL
// (DADL spec §6.2.1). The caller provides a URL; ToolMesh fetches the bytes
// and builds the backend request from them.
const ParamTypeFileURL = "file_url"

// ResponseTypeFileURL is the ResponseConfig.Type for binary responses that
// are stored in the file broker / blob store and returned as a download URL
// (DADL spec §6.2.2).
const ResponseTypeFileURL = "file_url"

// ContentTypeMultipartForm is the tool content_type that switches file_url
// parameters from raw-body mode to multipart/form-data upload mode.
const ContentTypeMultipartForm = "multipart/form-data"

// BodyDef describes a request body schema.
type BodyDef struct {
	Schema map[string]any `yaml:"schema"` // JSON Schema subset or $ref
}

// ResponseConfig controls how API responses are processed.
type ResponseConfig struct {
	Type            string `yaml:"type"`          // "" (inline) or "file_url" (store + return download URL)
	TTL             string `yaml:"ttl"`           // Go duration for file_url downloads, e.g. "24h"
	ResultPath      string `yaml:"result_path"`   // JSONPath, e.g. "$.data"
	MetadataPath    string `yaml:"metadata_path"` // JSONPath for metadata
	Transform       string `yaml:"transform"`     // jq expression
	MaxItems        int    `yaml:"max_items"`
	AllowJQOverride bool   `yaml:"allow_jq_override"`
	// Redact lists JSONPaths (§9.4 dialect) whose matches are replaced with
	// "[REDACTED]" before the result becomes visible anywhere (spec §9.3).
	// Unlike the rest of this struct, redact merges additively across
	// defaults and tool level; it cannot be disabled by the caller.
	Redact         []string `yaml:"redact"`
	Binary         bool     `yaml:"binary"`
	Streaming      bool     `yaml:"streaming"`
	StreamHandling string   `yaml:"stream_handling"` // collect, skip
	MaxDuration    string   `yaml:"max_duration"`
	MaxStreamItems int      `yaml:"max_stream_items"`
	ContentType    string   `yaml:"content_type"`
	// Format is the wire format of the API's answers: "" or "json" passes
	// the body on as sent, "xml" converts it to JSON before the rest of the
	// pipeline (ToolMesh extension, see xmlresponse.go). Format and
	// XMLArrays are taken from the defaults also when a tool has a response
	// block of its own (see EffectiveXMLOptions).
	Format string `yaml:"format"`
	// XMLArrays names the elements that always become arrays in the JSON
	// form of an XML answer, also when they occur only once.
	XMLArrays []string `yaml:"xml_arrays"`
}

// IsFileURL reports whether the response is stored in the file broker / blob
// store and returned to the caller as a download URL (DADL spec §6.2.2).
func (r *ResponseConfig) IsFileURL() bool {
	return r != nil && r.Type == ResponseTypeFileURL
}

// FileURLTTL returns the parsed download-URL TTL, or 0 when unset or invalid.
// Validation rejects invalid TTLs at parse time; the zero fallback here only
// guards against specs constructed programmatically without validation.
func (r *ResponseConfig) FileURLTTL() time.Duration {
	if r == nil || r.TTL == "" {
		return 0
	}
	d, err := time.ParseDuration(r.TTL)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// AuthConfig describes how to authenticate with the REST API.
type AuthConfig struct {
	Type       string `yaml:"type"`        // bearer, oauth2, session, apikey, basic, sigv4
	Credential string `yaml:"credential"`  // logical name for CredentialStore
	InjectInto string `yaml:"inject_into"` // header, query
	HeaderName string `yaml:"header_name"` // e.g. "Authorization"
	Prefix     string `yaml:"prefix"`      // e.g. "Bearer "
	QueryParam string `yaml:"query_param"` // for apikey in query
	// Basic
	UsernameCredential string `yaml:"username_credential"` // credential ref for username
	PasswordCredential string `yaml:"password_credential"` // credential ref for password (optional, default "")
	// OAuth2
	Flow                   string `yaml:"flow"` // client_credentials (default), refresh_token, jwt_bearer, authorization_code
	TokenURL               string `yaml:"token_url"`
	ClientIDCredential     string `yaml:"client_id_credential"`
	ClientSecretCredential string `yaml:"client_secret_credential"` // optional for refresh_token/authorization_code (public clients)
	RefreshTokenCredential string `yaml:"refresh_token_credential"` // required for flows refresh_token and authorization_code
	// RotatesRefreshToken says that the API issues a new refresh token with
	// every token request and no longer accepts the one that was sent (spec
	// §5.3). The runtime then stores the new one in place of the old before
	// it uses the access token, and a backend whose refresh token lies in a
	// store that cannot be written is not loaded.
	RotatesRefreshToken bool     `yaml:"rotates_refresh_token"`
	Scopes              []string `yaml:"scopes"`
	TokenCacheKey       string   `yaml:"token_cache_key"`
	RefreshBeforeExpiry string   `yaml:"refresh_before_expiry"`
	// jwt_bearer (spec §5.3, RFC 7523): the credential resolves to the
	// complete service-account key JSON (client_email, private_key,
	// token_uri). Subject optionally impersonates a user (Google Workspace
	// domain-wide delegation).
	ServiceAccountCredential string `yaml:"service_account_credential"`
	Subject                  string `yaml:"subject"`
	// authorization_code (spec §5.3): consent configuration driven by the
	// setup tooling. At runtime the flow renews silently like refresh_token;
	// these fields exist so one DADL declares the whole flow.
	AuthorizeURL        string            `yaml:"authorize_url"`
	AuthorizationParams map[string]string `yaml:"authorization_params"`
	RedirectURI         string            `yaml:"redirect_uri"`
	// sigv4 (AWS Signature Version 4, a ToolMesh extension that DADL spec
	// v0.2 does not define): the access key and secret key sign every
	// request for Region and Service (the signing name: s3, iam, sts, ...).
	// SessionTokenCredential is optional and holds the token of temporary
	// credentials.
	AccessKeyCredential    string `yaml:"access_key_credential"`
	SecretKeyCredential    string `yaml:"secret_key_credential"`
	SessionTokenCredential string `yaml:"session_token_credential"`
	Region                 string `yaml:"region"`
	Service                string `yaml:"service"`
	// Session
	Login   *SessionLogin  `yaml:"login"`
	Inject  []InjectRule   `yaml:"inject"`
	Refresh *RefreshConfig `yaml:"refresh"`
}

// SessionLogin describes a session-based login flow.
type SessionLogin struct {
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Body    map[string]any    `yaml:"body"`    // values (any depth) can be credential refs
	Extract map[string]string `yaml:"extract"` // token name → JSONPath
	// Optional names fields of Body, at its top level, that the login may
	// go without: each has a credential reference as its value, and the
	// field is left out of the request when that credential has no value.
	// A ToolMesh extension that DADL spec v0.2 does not define.
	Optional []string `yaml:"optional"`
}

// InjectRule describes how to inject a session token into requests.
type InjectRule struct {
	Header string `yaml:"header"`
	Value  string `yaml:"value"` // template with {{token}}, {{csrf}}
}

// RefreshConfig describes session refresh behavior.
type RefreshConfig struct {
	Trigger string `yaml:"trigger"` // e.g. "status_code_401"
	Action  string `yaml:"action"`  // e.g. "re_login"
}

// PaginationConfig describes how to paginate through API results.
type PaginationConfig struct {
	Strategy string             `yaml:"strategy"` // cursor, offset, page, link_header
	Request  PaginationRequest  `yaml:"request"`
	Response PaginationResponse `yaml:"response"`
	Behavior string             `yaml:"behavior"` // auto, expose
	MaxPages int                `yaml:"max_pages"`
}

// PaginationRequest describes how to request the next page.
type PaginationRequest struct {
	CursorParam  string `yaml:"cursor_param"`
	LimitParam   string `yaml:"limit_param"`
	LimitDefault int    `yaml:"limit_default"`
	OffsetParam  string `yaml:"offset_param"`
	PageParam    string `yaml:"page_param"`
}

// PaginationResponse describes how to detect pagination state from a response.
type PaginationResponse struct {
	NextCursor       string `yaml:"next_cursor"`        // JSONPath
	HasMore          string `yaml:"has_more"`           // JSONPath
	TotalPagesHeader string `yaml:"total_pages_header"` // HTTP header name
	TotalCountHeader string `yaml:"total_count_header"` // HTTP header name
}

// ErrorConfig describes how to handle API errors.
type ErrorConfig struct {
	Format        string               `yaml:"format"`       // json
	MessagePath   string               `yaml:"message_path"` // JSONPath
	CodePath      string               `yaml:"code_path"`    // JSONPath to the API's own error code
	RetryOn       []int                `yaml:"retry_on"`     // HTTP status codes
	Terminal      []int                `yaml:"terminal"`     // HTTP status codes (no retry)
	RateLimit     *RateLimitConfig     `yaml:"rate_limit"`
	RetryStrategy *RetryStrategyConfig `yaml:"retry_strategy"`
	// Map assigns semantic error codes to HTTP statuses (spec §8.2),
	// overriding the well-known default mapping selectively — declare it only
	// for statuses the API uses in a non-standard way (e.g. 400 for missing
	// resources). Keys must be 4xx/5xx. Values are opaque strings; the
	// spec's well-known codes are preferred for portability.
	Map map[int]string `yaml:"map"`
}

// RateLimitConfig describes rate limit header handling.
type RateLimitConfig struct {
	Header           string `yaml:"header"`             // e.g. "X-RateLimit-Remaining"
	RetryAfterHeader string `yaml:"retry_after_header"` // e.g. "Retry-After"
}

// RetryStrategyConfig describes retry behavior on transient errors.
type RetryStrategyConfig struct {
	MaxRetries   int    `yaml:"max_retries"`
	Backoff      string `yaml:"backoff"` // exponential, linear, fixed
	InitialDelay string `yaml:"initial_delay"`
}

// ScopingConfig controls tool visibility for large APIs.
type ScopingConfig struct {
	Strategy  string              `yaml:"strategy"` // static, progressive, dynamic, code_mode, auto
	Threshold int                 `yaml:"threshold"`
	Fallback  string              `yaml:"fallback"`
	Scopes    map[string]ScopeDef `yaml:"scopes"`
	Discovery *DiscoveryConfig    `yaml:"discovery"`
}

// ScopeDef describes a named scope of tools.
type ScopeDef struct {
	Description    string   `yaml:"description"`
	Tools          []string `yaml:"tools"`
	DefaultExposed bool     `yaml:"default_exposed"`
	RequiresPlan   string   `yaml:"requires_plan"`
}

// DiscoveryConfig describes on-demand tool discovery.
type DiscoveryConfig struct {
	ToolName        string   `yaml:"tool_name"`
	Description     string   `yaml:"description"`
	ExposeFields    []string `yaml:"expose_fields"`
	LoadOnDemand    bool     `yaml:"load_on_demand"`
	MaxToolsPerLoad int      `yaml:"max_tools_per_load"`
}

// CompositeDef describes a server-side JavaScript function that combines
// multiple primitive REST tools into a higher-level operation.
// Composites run in a sandboxed goja runtime with access only to api.* calls.
type CompositeDef struct {
	Description string `yaml:"description"` // required
	Code        string `yaml:"code"`        // required — JavaScript source
	// Access classifies the composite for policy decisions. Same semantics
	// as ToolDef.Access. Composites typically inherit the highest access
	// level of their primitive dependencies; the DADL author sets this
	// explicitly because static analysis cannot reliably infer it.
	Access    string              `yaml:"access"`
	Params    map[string]ParamDef `yaml:"params"`     // optional input parameters
	Timeout   string              `yaml:"timeout"`    // optional, default "30s", max "120s"
	DependsOn []string            `yaml:"depends_on"` // optional — primitive tools used
}

// MaxCompositeTimeout is the maximum allowed timeout for a composite tool.
const MaxCompositeTimeout = 120 * time.Second

// DefaultCompositeTimeout is the default timeout for a composite tool.
const DefaultCompositeTimeout = 30 * time.Second

// CompositeTimeout parses the timeout string and returns the duration,
// clamped to [0, MaxCompositeTimeout]. Returns DefaultCompositeTimeout if empty.
func (c *CompositeDef) CompositeTimeout() time.Duration {
	if c.Timeout == "" {
		return DefaultCompositeTimeout
	}
	d, err := time.ParseDuration(c.Timeout)
	if err != nil {
		return DefaultCompositeTimeout
	}
	if d <= 0 {
		return DefaultCompositeTimeout
	}
	if d > MaxCompositeTimeout {
		return MaxCompositeTimeout
	}
	return d
}
