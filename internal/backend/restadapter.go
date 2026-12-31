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

package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/composite"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// defaultAllowedUploadDir is the directory under which file uploads must reside.
const defaultAllowedUploadDir = "/tmp/toolmesh-uploads"

// maxResponseBytes is the default limit on a non-binary response body. A
// backend sets its own with backends.yaml options.max_response_size, up to
// maxResponseBytesCeiling. A body over the limit fails the call with
// dadl.ErrCodeResponseTooLarge.
const maxResponseBytes = 10 * 1024 * 1024 // 10 MB

// maxStreamingBytes is the maximum number of bytes for streaming binary responses.
const maxStreamingBytes = 100 * 1024 * 1024 // 100 MB

// maxResponseBytesCeiling bounds options.max_response_size. A non-binary
// body is held in memory whole, and parsed again for result_path and
// transform, so the ceiling is that of a binary response, which is buffered
// the same way.
const maxResponseBytesCeiling = maxStreamingBytes

// OptionMaxResponseSize is the backends.yaml options key that sets the limit
// on a non-binary response body of a REST backend.
const OptionMaxResponseSize = "max_response_size"

// defaultHTTPTimeout is the default timeout for non-streaming REST API requests.
const defaultHTTPTimeout = 30 * time.Second

// connectTimeout bounds the name resolution and the TCP connect of a request
// to a REST backend. It is well below defaultHTTPTimeout, so that a host
// nobody reaches fails as such and not as a call that took too long.
const connectTimeout = 10 * time.Second

// defaultStreamingHTTPTimeout is the default timeout for streaming REST API requests
// (e.g., SSE, chunked responses from LLM APIs). Streaming responses may take minutes
// for complex prompts, so the overall timeout is much longer and read progress is
// governed by the context deadline from the executor.
const defaultStreamingHTTPTimeout = 10 * time.Minute

// RESTAdapter implements ToolBackend for REST APIs described by DADL files.
type RESTAdapter struct {
	spec                *dadl.Spec
	httpClient          *http.Client
	streamingHTTPClient *http.Client // separate client with longer timeout for streaming responses
	uploadHTTPClient    *http.Client // requests of resumable uploads: long timeout, no redirects
	fileFetchClient     *http.Client // dedicated client for file_url input fetches (no backend cookies/auth)
	auth                *dadl.RestAuth
	creds               credentials.CredentialStore
	logger              *slog.Logger
	allowedUploadDir    string
	fileBroker          *FileBrokerClient             // nil = use blob store or error
	blobStore           *blob.Store                   // embedded blob store for binary responses
	blobTTL             time.Duration                 // TTL for blob URLs (from backends.yaml options.blob_ttl)
	maxResponseSize     int64                         // limit on a non-binary response body (backends.yaml options.max_response_size); 0 = maxResponseBytes
	exposeTools         []string                      // bare tool names to promote as direct MCP tools (from backends.yaml expose_tools)
	includeTools        map[string]bool               // when non-nil, the only tools/composites this backend exposes (from backends.yaml include_tools)
	fileURLAllowedHosts map[string]bool               // optional allowlist of lowercase hostnames for caller file_url fetches; nil/empty = no restriction
	maxBodySizes        map[string]int64              // declared max_body_size string → effective byte ceiling; see resolveMaxBodySizes
	childGuard          atomic.Pointer[childGuardRef] // authorizes composite child api.* calls; nil = child calls are refused (fail closed)
	hint                string                        // operator guidance from backends.yaml hint:; empty = none configured
	hintRequiredFor     []string                      // access classes that need a hint proof (backends.yaml hint_required_for)
	syntheticHealth     bool                          // the DADL's health check is offered as the synthetic health tool (spec §4.6)
	authExpiresAt       time.Time                     // operator-recorded credential expiry from backends.yaml; zero = unknown
	healthObserver      atomic.Pointer[HealthObserver]
	succeeded           atomic.Bool                  // a call has succeeded; see Execute
	userCredentials     []UserCredential             // credentials every user stores for themselves (backends.yaml user_credentials); nil = none
	userAccounts        *credentials.UserScopedStore // resolves the account a call uses; nil without user credentials
}

// childGuardRef boxes a ChildGuard so it can live behind an atomic.Pointer:
// the guard is installed after construction (and again on hot reload) while
// composites may already be running.
type childGuardRef struct {
	guard ChildGuard
}

// SetChildGuard installs the guard used to authorize composite child api.*
// calls. It is wired after construction because the guard (the executor) is
// built after the adapters. Without a guard every child call is refused, so a
// composite never runs its api.* calls unchecked by accident; standalone use
// that intends no per-child checks installs [AllowAllChildGuard] explicitly.
// Passing nil removes the guard.
func (a *RESTAdapter) SetChildGuard(g ChildGuard) {
	if g == nil {
		a.childGuard.Store(nil)
		return
	}
	a.childGuard.Store(&childGuardRef{guard: g})
}

// RESTAdapterOptions controls per-backend security settings.
type RESTAdapterOptions struct {
	// AllowPrivateURL skips SSRF base_url validation, permitting private/loopback
	// addresses. This is the default for admin-configured backends.
	AllowPrivateURL bool
	// AllowPrivateFileURL permits caller-supplied file_url parameters to resolve
	// to private/loopback/link-local/metadata addresses. It is deliberately
	// separate from AllowPrivateURL: base_url is admin-configured and trusted,
	// whereas file_url values come from the tool caller. Default false (fail
	// closed) so a caller cannot turn the file fetch into an SSRF primitive
	// against internal services unless an operator opts in per backend.
	AllowPrivateFileURL bool
	// FileURLAllowedHosts, when non-empty, restricts caller file_url fetches to
	// this exact set of hostnames (matched case-insensitively), for the URL the
	// caller passes and for every redirect hop of the fetch. This is the
	// recommended control for backends that must fetch from a known internal
	// host: combine it with AllowPrivateFileURL so only those hosts are
	// reachable, rather than the whole private range.
	FileURLAllowedHosts []string
	// TLSSkipVerify accepts invalid or self-signed TLS certificates.
	TLSSkipVerify bool
	// ExposeTools lists bare tool names from this backend that should be
	// promoted to direct top-level MCP tools (in addition to discover_tools).
	// Names are bare (no backend prefix); the public MCP name is built as
	// "<backend>_<tool>" by the adapter. Names that do not match a known
	// tool or composite are dropped with a warning at construction time.
	ExposeTools []string
	// IncludeTools, when non-empty, restricts the backend's exposed surface to
	// exactly these tool/composite names — everything else in the DADL becomes
	// invisible to discover_tools, execute_code, and direct calls. This lets a
	// broad shared DADL (e.g. openai.dadl) be pointed at a chat-only endpoint
	// (Ollama, vLLM) while advertising only chat/embeddings. Empty means expose
	// every tool (the default). Unknown names are dropped with a warning.
	IncludeTools []string
	// Hint is the operator guidance configured for this backend in
	// backends.yaml (`hint:`). It is deployment-specific — what an admin wants
	// agents to know before using this particular instance — and is delivered
	// on a caller's first tool call into the backend. Distinct from the DADL's
	// backend.description, which says what the API is; empty means the
	// operator configured no hint.
	Hint string
	// HintRequiredFor lists the access classes whose tools run only for a
	// caller that shows it has received Hint (backends.yaml
	// hint_required_for).
	HintRequiredFor []string
	// Scope binds the backend's credentials and hosts to its backends.yaml
	// entry (see BackendScope). ToolMesh sets it for every backend it loads.
	// Without Scope the adapter is refused unless Unbound says so.
	Scope *BackendScope
	// UserCredentials makes credentials of the backend per user (see
	// UserCredentialBinding); nil leaves every credential with the
	// instance.
	UserCredentials *UserCredentialBinding
	// Unbound builds an adapter without the credential and host binding,
	// for code that builds a backend outside a configuration, such as
	// tests. It has no effect when Scope is set.
	Unbound bool
	// AuthExpiresAt is the credential expiry the operator recorded in
	// backends.yaml (health_check.auth_expires_at). Health results carry it
	// as auth_expires_at when the check response reports none (DADL spec
	// §4.6). Zero means unknown.
	AuthExpiresAt time.Time
}

// BackendScope is the operator's binding of a REST backend, from its
// backends.yaml entry: the entry name sets the credential namespace
// (CREDENTIAL_<NAME>_*, divided among all entries by Owners), Credentials
// and the env: keys (Env) add names outside it, and AllowedHosts adds hosts
// besides the base_url host and its
// registrable domain. A DADL that reaches outside is refused at load with a
// *dadl.ScopeError.
type BackendScope struct {
	EntryName    string
	Credentials  []string
	Env          map[string]string
	AllowedHosts []string
	// Owners divides the credential names among all configured entries
	// (see dadl.CredentialOwners). ToolMesh shares one among all backends
	// and updates it on every reload. With nil the entry owns no names and
	// may read only the ones Credentials and Env list.
	Owners *dadl.CredentialOwners
}

// NewRESTAdapter creates a RESTAdapter from a parsed DADL spec.
// The spec.Backend.BaseURL must be set (either from the .dadl file or overridden via backends.yaml).
func NewRESTAdapter(spec *dadl.Spec, creds credentials.CredentialStore, logger *slog.Logger, opts RESTAdapterOptions) (*RESTAdapter, error) {
	if spec.Backend.BaseURL == "" {
		return nil, fmt.Errorf("REST backend %q: base_url is required (set in .dadl file or via backends.yaml url field)", spec.Backend.Name)
	}

	// A placeholder in the host of an absolute tool path would let the caller
	// pick where the request, with its credentials, goes, and one in the
	// query part of a path would let a value add query parameters of its
	// own. dadl.Validate refuses such paths; specs built in code are checked
	// here as well.
	for name, tool := range spec.Backend.Tools {
		if err := dadl.CheckToolPathAuthority(tool.Path); err != nil {
			return nil, fmt.Errorf("REST backend %q: tool %q: %w", spec.Backend.Name, name, err)
		}
		if err := dadl.CheckToolPathQuery(tool.Path); err != nil {
			return nil, fmt.Errorf("REST backend %q: tool %q: %w", spec.Backend.Name, name, err)
		}
		if err := dadl.CheckGreedyLabels(tool.Path); err != nil {
			return nil, fmt.Errorf("REST backend %q: tool %q: %w", spec.Backend.Name, name, err)
		}
	}

	// SSRF protection: validate base_url does not point to private/internal addresses.
	// Skipped when the admin explicitly allows private URLs (default for local config).
	if !opts.AllowPrivateURL {
		if err := ValidateBaseURL(spec.Backend.BaseURL); err != nil {
			return nil, fmt.Errorf("SSRF: base_url validation failed for backend %q: %w", spec.Backend.Name, err)
		}
	}

	// Credential and host binding: refuse a DADL that names credentials or
	// hosts outside what the backends.yaml entry allows, before anything is
	// built, and keep the same scopes as a runtime check.
	var credScope *dadl.CredentialScope
	var hostScope *dadl.HostScope
	reachable := reachableTools(spec, opts.IncludeTools)
	if opts.Scope == nil && !opts.Unbound {
		return nil, fmt.Errorf("REST backend %q: no credential and host binding (RESTAdapterOptions.Scope); set Unbound to build it without one", spec.Backend.Name)
	}
	if opts.Scope != nil {
		cs, err := dadl.NewCredentialScope(opts.Scope.EntryName, opts.Scope.Credentials, opts.Scope.Env, opts.Scope.Owners)
		if err != nil {
			return nil, fmt.Errorf("REST backend %q: %w", spec.Backend.Name, err)
		}
		credScope = cs
		hs, err := dadl.NewHostScope(spec.Backend.BaseURL, opts.Scope.AllowedHosts)
		if err != nil {
			return nil, fmt.Errorf("REST backend %q: %w", spec.Backend.Name, err)
		}
		hostScope = hs
		if err := dadl.CheckScopeOf(spec, credScope, hostScope, reachable); err != nil {
			return nil, err
		}
		logSiblingHosts(logger, spec, hostScope, reachable)
	}

	// Credentials the operator declared per user are read from the calling
	// user's namespace. The credential scope above still applies to their
	// names: a user credential is one the entry may read.
	var scopeEnv map[string]string
	if opts.Scope != nil {
		scopeEnv = opts.Scope.Env
	}
	creds, userCredentials, err := bindUserCredentials(spec, creds, opts.UserCredentials, scopeEnv)
	if err != nil {
		return nil, &UserCredentialConfigError{Backend: spec.Backend.Name, Err: err}
	}

	auth := dadl.NewRestAuth(spec.Backend.Auth, spec.Backend.BaseURL, creds, logger)
	auth.SetScope(credScope, hostScope)
	userAccounts, _ := creds.(*credentials.UserScopedStore)
	if userAccounts != nil {
		auth.SetPerUser(spec.Backend.Name, userAccounts)
		// The tools take the label of the user's account besides their
		// own parameters.
		if err := declareAccountParam(spec); err != nil {
			return nil, &UserCredentialConfigError{Backend: spec.Backend.Name, Err: err}
		}
	}
	// A refresh token that the API replaces with every token request needs
	// a store that takes the new one (DADL spec §5.3). The credential store
	// of the instance is read-only; the store for credentials of users is
	// written at run time. A backend whose refresh token is not in a store
	// that can be written is refused: it would work until its first token
	// request and never again. That the store can be written is known from
	// its kind; a data directory that turns out to be read-only shows with
	// the first token request, which fails the call.
	if name := spec.Backend.Auth.RotatingRefreshToken(); name != "" {
		if userAccounts == nil || !userAccounts.CanRotate(name) {
			return nil, &RefreshTokenStoreError{Backend: spec.Backend.Name, Credential: name, PerUser: userAccounts != nil && userAccounts.PerUser(name)}
		}
		auth.SetRefreshTokenStore(userAccounts)
	}

	// Each adapter gets its own transport with SSRF-safe dial hooks (H-4, M-19)
	// and redirect validation (H-3). When AllowPrivateURL is set, IP checks are
	// skipped in both the dialer and redirect handler.
	// With AllowPrivateURL only the destinations the configuration names
	// (base_url, token_url, absolute paths of tools that can be called) may
	// resolve to private addresses; a redirect target or any other host
	// learned at run time is checked at dial time like without it.
	var trusted map[string]bool
	if opts.AllowPrivateURL {
		trusted = declaredDestinations(spec, reachable)
	}
	transport := guardedTransport(connectTimeout, false, trusted, opts.TLSSkipVerify)
	streamTransport := guardedTransport(connectTimeout, false, trusted, opts.TLSSkipVerify)
	// OAuth2 token and session login requests go through the same SSRF-safe
	// transport (and TLS settings) as tool calls; RestAuth itself refuses
	// every redirect for them.
	auth.SetTransport(transport)
	// Backend requests carry injected credentials (headers or query string), so
	// their redirects leaving the original origin drop those credentials, never
	// downgrade to http and never re-send a body. This holds independently of
	// AllowPrivateURL.
	redirectCheck := newBackendRedirectChecker(opts.AllowPrivateURL)

	httpClient := &http.Client{
		Timeout:       defaultHTTPTimeout,
		Transport:     transport,
		CheckRedirect: redirectCheck,
	}
	streamingClient := &http.Client{
		Timeout:       defaultStreamingHTTPTimeout,
		Transport:     streamTransport,
		CheckRedirect: redirectCheck,
	}
	// The requests of a resumable upload follow no redirect at all: the
	// session URI is checked once, against the session request, and every
	// later request carries the backend's auth to it. A redirect answer is
	// taken as the answer. Chunks of several MB need the long timeout; the
	// call's deadline still bounds each request through its context.
	uploadClient := &http.Client{
		Timeout:       defaultStreamingHTTPTimeout,
		Transport:     streamTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// Dedicated client for fetching caller-provided file_url inputs. Caller URLs
	// are a separate trust domain from the configured backend, so the fetch
	// policy is governed by AllowPrivateFileURL (default false) — NOT the
	// backend's AllowPrivateURL — and the client never carries the cookie jar
	// (set below), credential injection, or relaxed TLS settings. The long
	// timeout accommodates large files; per-call deadlines come from the request
	// context. The optional file_url host allowlist holds for the URL the
	// caller passes (checkFileURLHostAllowed) and for every redirect hop.
	var fileURLAllowedHosts map[string]bool
	if len(opts.FileURLAllowedHosts) > 0 {
		fileURLAllowedHosts = make(map[string]bool, len(opts.FileURLAllowedHosts))
		for _, h := range opts.FileURLAllowedHosts {
			if h = strings.TrimSpace(strings.ToLower(h)); h != "" {
				fileURLAllowedHosts[h] = true
			}
		}
	}
	fileRedirectCheck := newFileRedirectChecker(opts.AllowPrivateFileURL, fileURLAllowedHosts)
	fileFetchClient := &http.Client{
		Timeout:       defaultStreamingHTTPTimeout,
		Transport:     SSRFSafeTransport(connectTimeout, opts.AllowPrivateFileURL, false),
		CheckRedirect: fileRedirectCheck,
	}

	// Share cookie jar from auth so cookies set during login (e.g. UniFi
	// session cookies) are forwarded to subsequent tool requests.
	if jar := auth.CookieJar(); jar != nil {
		httpClient.Jar = jar
		streamingClient.Jar = jar
		uploadClient.Jar = jar
	}

	includeTools := buildIncludeSet(spec, opts.IncludeTools, logger)
	exposeTools := filterExposeTools(spec, opts.ExposeTools, logger)
	// An expose_tools entry outside the include_tools allow-list would promote a
	// tool that discover_tools/execute_code cannot see — contradictory config.
	// Drop such entries (with a warning) so the promoted surface never exceeds
	// the included surface.
	if includeTools != nil {
		kept := exposeTools[:0]
		for _, name := range exposeTools {
			if includeTools[name] {
				kept = append(kept, name)
				continue
			}
			logger.Warn("expose_tools entry is not in include_tools, dropping promotion",
				"backend", spec.Backend.Name,
				"tool", name,
			)
		}
		exposeTools = kept
	}

	maxBodySizes, err := resolveMaxBodySizes(spec, logger)
	if err != nil {
		return nil, err
	}
	logInvalidResponseExpressions(spec, logger)

	return &RESTAdapter{
		spec:                spec,
		syntheticHealth:     spec.Backend.HasSyntheticHealthTool(),
		authExpiresAt:       opts.AuthExpiresAt,
		httpClient:          httpClient,
		streamingHTTPClient: streamingClient,
		uploadHTTPClient:    uploadClient,
		fileFetchClient:     fileFetchClient,
		auth:                auth,
		creds:               creds,
		logger:              logger,
		allowedUploadDir:    defaultAllowedUploadDir,
		blobTTL:             time.Hour,
		exposeTools:         exposeTools,
		includeTools:        includeTools,
		fileURLAllowedHosts: fileURLAllowedHosts,
		maxBodySizes:        maxBodySizes,
		hint:                opts.Hint,
		hintRequiredFor:     opts.HintRequiredFor,
		userCredentials:     userCredentials,
		userAccounts:        userAccounts,
	}, nil
}

// resolveMaxBodySizes parses every tool's `max_body_size` (DADL spec §6) once,
// at load time, into the effective byte ceiling for that tool.
//
// Two rules shape the result. A malformed size fails the load rather than
// being ignored: every fallback available here is a wider limit than the
// author wrote, so a typo would quietly lift the cap it was meant to impose.
// And a declared size larger than maxUploadBytes is clamped to it — the
// runtime ceiling bounds what this process will buffer or stream, and a DADL,
// which may come from a public registry, must not be able to raise it. The
// clamp is logged: an author who wrote 512MB should learn that 100MB is what
// they get, rather than discovering it from a failed upload.
// The map is keyed by the declared string rather than the tool name: two
// tools writing "50MB" resolve to the same ceiling, and keying this way lets
// the lookup work from a *dadl.ToolDef alone, which is all the request
// builders carry. Every tool is still visited, so a malformed value anywhere
// fails the load and each clamp is reported against its own tool.
func resolveMaxBodySizes(spec *dadl.Spec, logger *slog.Logger) (map[string]int64, error) {
	var sizes map[string]int64
	names := make([]string, 0, len(spec.Backend.Tools))
	for name := range spec.Backend.Tools {
		names = append(names, name)
	}
	sort.Strings(names) // deterministic warning order

	for _, name := range names {
		declared := spec.Backend.Tools[name].MaxBodySize
		if declared == "" {
			continue
		}
		limit, err := dadl.ParseByteSize(declared)
		if err != nil {
			return nil, fmt.Errorf("REST backend %q: tool %q: max_body_size: %w", spec.Backend.Name, name, err)
		}
		// On an upload tool the size bounds the whole file, which travels
		// in chunks well under the ceiling, and it can only narrow: the
		// file comes from the file broker, whose own limit the operator
		// sets. Its value is kept under its own key, so a tool without
		// upload that declares the same string still gets the clamp.
		if spec.Backend.Tools[name].Upload != nil {
			if sizes == nil {
				sizes = make(map[string]int64)
			}
			sizes[uploadSizeKey(declared)] = limit
			continue
		}
		if limit > maxUploadBytes {
			logger.Warn("max_body_size exceeds the runtime upload ceiling, clamping",
				"backend", spec.Backend.Name,
				"tool", name,
				"declared", declared,
				"effective", dadl.FormatByteSize(maxUploadBytes),
			)
			limit = maxUploadBytes
		}
		if sizes == nil {
			sizes = make(map[string]int64)
		}
		sizes[declared] = limit
	}
	return sizes, nil
}

// effectiveMaxBodySize returns the byte ceiling for this tool's request body:
// the tool's declared max_body_size when it has one, otherwise the runtime
// ceiling. Never larger than maxUploadBytes — resolveMaxBodySizes clamped the
// declared values at load time.
func (a *RESTAdapter) effectiveMaxBodySize(tool *dadl.ToolDef) int64 {
	if tool.MaxBodySize == "" {
		return maxUploadBytes
	}
	if limit, ok := a.maxBodySizes[tool.MaxBodySize]; ok {
		return limit
	}
	// Unreachable for adapters built by NewRESTAdapter; a hand-constructed
	// adapter falls back to the ceiling rather than to no limit at all.
	return maxUploadBytes
}

// WarnPlainHTTPBase logs a warning when a backend would send credentials
// over plain http because its DADL chose an http base_url and the entry
// sets no url of its own. Call it before the entry's url overrides
// spec.Backend.BaseURL.
func WarnPlainHTTPBase(logger *slog.Logger, entry BackendEntry, spec *dadl.Spec) {
	if entry.URL != "" || !spec.Backend.Auth.NamesCredentials() {
		return
	}
	u, err := url.Parse(spec.Backend.BaseURL)
	if err != nil || !strings.EqualFold(u.Scheme, urlSchemeHTTP) {
		return
	}
	logger.Warn("credentials go out over plain http: the DADL's base_url is http and the backends.yaml entry sets no url; set url: to an https address if the API offers one",
		"name", entry.Name, "host", u.Host)
}

// logSiblingHosts says, when a backend is loaded, which hosts other than
// its own receive its credentials only because they share the registrable
// domain of its base_url. The binding allows them on purpose; on a domain
// whose customers each have a subdomain they can be other customers'
// hosts, so the operator gets to see them. A host listed in allowed_hosts:
// is confirmed and no longer reported.
func logSiblingHosts(logger *slog.Logger, spec *dadl.Spec, hosts *dadl.HostScope, reachable func(tool string) bool) {
	siblings := dadl.SiblingHosts(spec, hosts, reachable)
	if len(siblings) == 0 {
		return
	}
	logger.Info("backend sends its credentials to other hosts of its base_url's domain as well; they are allowed because they share that domain. Check that they belong to the API, in particular on a domain shared with other customers; a host listed in allowed_hosts: is no longer reported",
		"name", spec.Backend.Name, "domain", hosts.Domain(), "hosts", siblings)
}

// reachableTools reports which tools of spec a backend can send requests
// for under the include_tools list include. Tools outside it cannot be
// called: Execute refuses them, and composites reach their api.* tools
// through Execute as well. The health check tool runs without Execute, so
// it stays reachable. Without include_tools every tool is reachable.
func reachableTools(spec *dadl.Spec, include []string) func(tool string) bool {
	set := buildIncludeSet(spec, include, slog.New(slog.DiscardHandler))
	return func(name string) bool {
		if set == nil || set[name] {
			return true
		}
		return spec.Backend.Health != nil && spec.Backend.Health.Tool == name
	}
}

// buildIncludeSet validates an include_tools list against the spec and returns
// the allow-set, or nil when no restriction is configured (expose everything).
// Names that match no tool or composite are dropped with a warning. If every
// name is invalid the result is an empty (non-nil) set, which hides all tools —
// surfacing the misconfiguration loudly rather than silently exposing the full
// API.
func buildIncludeSet(spec *dadl.Spec, names []string, logger *slog.Logger) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	set := make(map[string]bool, len(names))
	for _, name := range names {
		if !specHasTool(spec, name) {
			logger.Warn("include_tools entry does not match any tool or composite, skipping",
				"backend", spec.Backend.Name,
				"tool", name,
			)
			continue
		}
		set[name] = true
	}
	return set
}

// specHasTool reports whether name is a tool the backend offers: a declared
// tool or composite, or the synthetic health tool (DADL spec §4.6).
func specHasTool(spec *dadl.Spec, name string) bool {
	_, hasTool := spec.Backend.Tools[name]
	_, hasComposite := spec.Backend.Composites[name]
	return hasTool || hasComposite || (name == dadl.HealthToolName && spec.Backend.HasSyntheticHealthTool())
}

// filterExposeTools drops names that do not match any tool or composite in
// the spec, logging a warning per drop. The returned slice preserves the
// caller's order and contains only names that resolve at construction time —
// hot-reload of the spec is not in scope here, so a one-shot validation is
// sufficient for the REST path. MCP backends apply the same shape after
// upstream tool discovery.
func filterExposeTools(spec *dadl.Spec, names []string, logger *slog.Logger) []string {
	if len(names) == 0 {
		return nil
	}
	filtered := make([]string, 0, len(names))
	for _, name := range names {
		if !specHasTool(spec, name) {
			logger.Warn("expose_tools entry does not match any tool or composite, skipping",
				"backend", spec.Backend.Name,
				"tool", name,
			)
			continue
		}
		filtered = append(filtered, name)
	}
	return filtered
}

// SetFileBroker configures an external file broker client for binary response uploads.
func (a *RESTAdapter) SetFileBroker(fb *FileBrokerClient) {
	a.fileBroker = fb
}

// MissingCredentials returns the credential names of the instance that the
// backend's auth block reads and the credential store has no value for
// (dadl.RestAuth.MissingCredentials): the backend's calls go out without
// them, or fail when the backend logs in for a session (HasSessionLogin) or
// authenticates as the calling user (AuthenticatesAsUser).
func (a *RESTAdapter) MissingCredentials(ctx context.Context) []string {
	if a.auth == nil {
		return nil
	}
	return a.auth.MissingCredentials(ctx)
}

// HasSessionLogin reports whether the backend logs in with a request of its
// own, whose body carries the credentials (dadl.AuthConfig.IsSessionLogin).
func (a *RESTAdapter) HasSessionLogin() bool {
	return a.spec.Backend.Auth.IsSessionLogin()
}

// AuthenticatesAsUser reports whether the backend's auth block reads a
// credential of the calling user (dadl.RestAuth.PerUser).
func (a *RESTAdapter) AuthenticatesAsUser() bool {
	return a.auth != nil && a.auth.PerUser()
}

// SetBlobStore configures the embedded blob store for binary responses.
func (a *RESTAdapter) SetBlobStore(bs *blob.Store) {
	a.blobStore = bs
}

// SetBlobTTL overrides the default blob TTL (1h).
func (a *RESTAdapter) SetBlobTTL(ttl time.Duration) {
	a.blobTTL = ttl
}

// SetHTTPTimeout overrides the default HTTP client timeout for non-streaming requests.
func (a *RESTAdapter) SetHTTPTimeout(d time.Duration) {
	a.httpClient.Timeout = d
}

// SetStreamingHTTPTimeout overrides the default HTTP client timeout for streaming requests.
func (a *RESTAdapter) SetStreamingHTTPTimeout(d time.Duration) {
	a.streamingHTTPClient.Timeout = d
}

// SetMaxResponseSize sets the limit on a non-binary response body from the
// value of backends.yaml options.max_response_size, a size such as "50MB"
// (dadl.ParseByteSize), and returns the limit now in force. A value above
// maxResponseBytesCeiling is clamped to it, with a warning. A value that does
// not parse is an error and leaves the limit as it was. Binary responses keep
// their own limit.
func (a *RESTAdapter) SetMaxResponseSize(value string) (int64, error) {
	limit, err := dadl.ParseByteSize(value)
	if err != nil {
		return a.responseLimit(), fmt.Errorf("%s: %w", OptionMaxResponseSize, err)
	}
	if limit > maxResponseBytesCeiling {
		a.logger.Warn("max_response_size exceeds the runtime ceiling, clamping",
			"backend", a.spec.Backend.Name,
			"declared", value,
			"effective", dadl.FormatByteSize(maxResponseBytesCeiling),
		)
		limit = maxResponseBytesCeiling
	}
	a.maxResponseSize = limit
	return limit, nil
}

// responseLimit returns the limit on a non-binary response body.
func (a *RESTAdapter) responseLimit() int64 {
	if a.maxResponseSize > 0 {
		return a.maxResponseSize
	}
	return maxResponseBytes
}

// ListTools returns all tools available from this REST backend,
// including composites which appear identically to primitive tools.
func (a *RESTAdapter) ListTools(_ context.Context) ([]ToolDescriptor, error) {
	tools := make([]ToolDescriptor, 0, len(a.spec.Backend.Tools)+len(a.spec.Backend.Composites))

	for name, tool := range a.spec.Backend.Tools {
		if !a.included(name) {
			continue
		}
		schema := buildInputSchema(tool)
		tools = append(tools, ToolDescriptor{
			Name:        name,
			Description: a.describeToolForLLM(&tool),
			InputSchema: schema,
			Backend:     "rest:" + a.spec.Backend.Name,
			Access:      tool.Access,
		})
	}

	// Composites appear identically to primitive tools
	for name, comp := range a.spec.Backend.Composites {
		if !a.included(name) {
			continue
		}
		schema := buildCompositeInputSchema(comp)
		tools = append(tools, ToolDescriptor{
			Name:        name,
			Description: comp.Description,
			InputSchema: schema,
			Backend:     "rest:" + a.spec.Backend.Name,
			Access:      comp.Access,
		})
	}

	if a.syntheticHealth && a.included(dadl.HealthToolName) {
		tools = append(tools, a.healthToolDescriptor())
	}

	// Sort for deterministic output
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, nil
}

// describeToolForLLM composes the descriptor description every LLM-facing
// surface (discover_tools, toolmesh.describe, Code Mode) receives: the
// spec §6.7 deprecation marker leads so the model prefers the successor,
// and a §6.5 returns note trails so the result shape is visible.
func (a *RESTAdapter) describeToolForLLM(tool *dadl.ToolDef) string {
	desc := tool.Description
	if reason, deprecated := tool.DeprecationInfo(); deprecated {
		marker := "DEPRECATED"
		if reason != "" {
			marker += ": " + reason
		}
		if tool.ReplacedBy != "" {
			marker += " — use " + tool.ReplacedBy + " instead"
		}
		if desc == "" {
			desc = marker + "."
		} else {
			desc = marker + ". " + desc
		}
	}
	if tool.Returns != nil {
		if ts, err := dadl.ReturnsToTS(tool.Returns, a.spec.Backend.Types); err == nil {
			if desc != "" && !strings.HasSuffix(desc, ".") {
				desc += "."
			}
			desc += " Returns: " + ts
		}
	}
	return desc
}

// included reports whether a tool/composite name is exposed by this backend.
// With no include_tools restriction configured (includeTools == nil) every
// name is included; otherwise only names in the allow-set are.
func (a *RESTAdapter) included(name string) bool {
	if a.includeTools == nil {
		return true
	}
	return a.includeTools[name]
}

// ValidateToolParams implements ParamValidator: it checks params against the
// declaration of the tool or composite toolName with dadl.ValidateParams and
// returns them normalized by dadl.NormalizeParams. Names this adapter does
// not expose yield params unchanged; Execute reports them.
//
// The values tm-blob:// handles stand for are put in before the check, so
// the declared types apply to them and the pre-execution gate, the audit
// trail and the API get the same value. Content too long to show there
// appears as a handle with its size and digest (see blobParams).
//
// For a backend with user credentials the account label is put into its
// stored form first, so the pre-execution gate and the backend see the same
// label, whatever case or padding the caller wrote. The audit entry records
// the arguments in that form, as the gate saw them, and names the account
// the call used in its metadata.
func (a *RESTAdapter) ValidateToolParams(ctx context.Context, toolName string, params map[string]any) (map[string]any, error) {
	if !a.included(toolName) {
		return params, nil
	}
	if a.userAccounts != nil {
		var err error
		if params, err = normalizeAccountParam(toolName, params); err != nil {
			return nil, err
		}
	}
	params, err := a.showBlobParams(ctx, toolName, params)
	if err != nil {
		return nil, toolerr.WithClass(toolerr.ClassSchema, err)
	}
	var declared map[string]dadl.ParamDef
	if comp, ok := a.spec.Backend.Composites[toolName]; ok {
		declared = comp.Params
	} else if tool, ok := a.spec.Backend.Tools[toolName]; ok {
		declared = tool.Params
	} else {
		return params, nil
	}
	if err := dadl.ValidateParams(toolName, declared, params); err != nil {
		return nil, err
	}
	return dadl.NormalizeParams(declared, params), nil
}

// Execute runs a tool by name with the given parameters.
// If the tool is a composite, it is executed in a sandboxed goja runtime.
//
// A call that lacks a credential of its user (user_credentials) comes back
// as an error result that says what is missing and where the user adds it,
// not as a failure of the backend.
//
// The account is resolved here, once, before anything is built or sent:
// every request of the call, the child calls of a composite included, uses
// that account, and the result names it in its metadata.
//
// Credentials that the requests of the call sent and the API quotes back do
// not reach the caller. The answers are searched as they come in, and the
// result once more: reading an answer as JSON or XML may decode a form of a
// credential that the search of the answer did not see. A file that a binary
// tool downloads is stored as the API sent it.
func (a *RESTAdapter) Execute(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error) {
	ctx, sent := dadl.WithSentCredentials(ctx)
	result, err := a.executeForAccount(ctx, toolName, params)
	redactSentCredentials(result, sent)
	return result, redactSentError(err, sent)
}

// redactSentError returns err without the credentials in its text.
func redactSentError(err error, sent *dadl.SentCredentials) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	if redacted := sent.RedactString(text); redacted != text {
		return &redactedError{text: redacted, err: err}
	}
	return err
}

// redactedError is an error whose text was redacted. It still unwraps to the
// error it stands for, which gives the failure its class.
type redactedError struct {
	text string
	err  error
}

// Error implements error.
func (e *redactedError) Error() string { return e.text }

// Unwrap returns the error the text was taken from.
func (e *redactedError) Unwrap() error { return e.err }

// redactSentCredentials replaces the credentials of the call's requests in
// every text of result.
func redactSentCredentials(result *ToolResult, sent *dadl.SentCredentials) {
	if result == nil {
		return
	}
	for i, item := range result.Content {
		result.Content[i] = redactSentIn(item, sent)
	}
	for key, value := range result.Metadata {
		result.Metadata[key] = redactSentIn(value, sent)
	}
}

// redactSentIn replaces credentials in the strings of a JSON-like value, the
// names of its members included, in place where v is a map or a slice.
func redactSentIn(v any, sent *dadl.SentCredentials) any {
	switch val := v.(type) {
	case string:
		return sent.RedactString(val)
	case map[string]any:
		for _, key := range slices.Collect(maps.Keys(val)) {
			child := redactSentIn(val[key], sent)
			if shown := sent.RedactString(key); shown != key {
				delete(val, key)
				key = shown
			}
			val[key] = child
		}
	case []any:
		for i, child := range val {
			val[i] = redactSentIn(child, sent)
		}
	case []string:
		for i, text := range val {
			val[i] = sent.RedactString(text)
		}
	}
	return v
}

// executeForAccount is Execute without the search for credentials in the
// result.
func (a *RESTAdapter) executeForAccount(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error) {
	account := ""
	if a.userAccounts != nil {
		var err error
		if ctx, params, err = selectAccount(ctx, toolName, params); err != nil {
			return a.paramErrorResult(ctx, toolName, err), nil
		}
		if account, err = a.resolveAccount(ctx); err != nil {
			if remedy, ok := userCredentialResult(err); ok {
				return remedy, nil
			}
			return nil, err
		}
		ctx = credentials.WithAccount(ctx, account)
	}
	result, err := a.execute(ctx, toolName, params)
	if err != nil {
		if remedy, ok := userCredentialResult(err); ok {
			return remedy, nil
		}
	}
	if account != "" && result != nil {
		if result.Metadata == nil {
			result.Metadata = map[string]any{}
		}
		result.Metadata[MetadataKeyAccount] = account
	}
	switch {
	case err != nil || result == nil:
	case !result.IsError:
		a.succeeded.Store(true)
	case refused(result) && !a.succeeded.Load() && len(a.MissingCredentials(ctx)) > 0:
		// Once a call has succeeded, the API works without the credential,
		// and its refusals mean what they say.
		result.FailureClass = toolerr.ClassAuth
	}
	return result, err
}

// refused reports whether the API has answered a call with a 4xx status that
// can come from a credential that is not set. The call goes out without it,
// and an API refuses that in a way of its own: with 401, with 403, with 400,
// or with 404 to hide what is there. A timeout and a rate limit mean what
// they say.
func refused(result *ToolResult) bool {
	if result == nil || !result.IsError || result.notSent {
		return false
	}
	code, _ := result.Metadata[metadataKeyErrorCode].(string)
	status := metadataInt(result.Metadata[metadataKeyStatusCode])
	switch {
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests,
		code == dadl.ErrCodeTimeout, code == dadl.ErrCodeRateLimited:
		return false
	}
	return status >= 400 && status < 500
}

// execute is Execute without the translation of a missing user credential.
func (a *RESTAdapter) execute(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error) {
	// Enforce the include_tools allow-list at the execution boundary too, so a
	// hidden tool cannot be invoked by guessing its name even though it never
	// appears in discover_tools/execute_code.
	if !a.included(toolName) {
		return nil, fmt.Errorf("tool %q not found in REST backend %q", toolName, a.spec.Backend.Name)
	}

	if a.syntheticHealth && toolName == dadl.HealthToolName {
		return a.executeHealthTool(ctx, params)
	}

	// Check if it's a composite tool
	if comp, ok := a.spec.Backend.Composites[toolName]; ok {
		if err := dadl.ValidateParams(toolName, comp.Params, params); err != nil {
			return a.paramErrorResult(ctx, toolName, err), nil
		}
		return a.executeComposite(ctx, toolName, &comp, params)
	}

	tool, ok := a.spec.Backend.Tools[toolName]
	if !ok {
		return nil, fmt.Errorf("tool %q not found in REST backend %q", toolName, a.spec.Backend.Name)
	}

	// Put in what the tm-blob:// handles that are left stand for (DADL spec
	// §6.2.4). Those of up to maxShownBlobValue were put in before the
	// pre-execution gate (ValidateToolParams). file_url parameters keep
	// their bare handles: the file_url pipeline streams those directly from
	// the store.
	params, done, err := a.substituteBlobHandles(ctx, &tool, params)
	defer done()
	if err != nil {
		class := toolerr.ClassSchema
		if errors.Is(err, context.DeadlineExceeded) {
			class = toolerr.ClassTimeout // no room for the files in time
		}
		return errorToolResult(toolerr.WithClass(class, err)), nil
	}
	ctx, release := withFilesRoom(ctx)
	defer release()

	// Validate the call against the declared parameters (DADL spec §6.1)
	// before anything else touches them. Request building only ever reads
	// declared parameters, so without this an undeclared argument is dropped
	// and a missing required one is simply absent — the call goes out meaning
	// something other than what the caller wrote, and the response looks
	// authentic. Failing here costs one round trip; not failing costs a
	// misleading answer.
	if err := dadl.ValidateParams(toolName, tool.Params, params); err != nil {
		return a.paramErrorResult(ctx, toolName, err), nil
	}

	a.logger.InfoContext(ctx, "executing REST tool",
		"backend", a.spec.Backend.Name,
		"tool", toolName,
		"method", tool.Method,
	)
	a.logger.DebugContext(ctx, "REST tool params",
		"tool", toolName,
		"params", params,
	)

	// Resumable upload: a session request, then the file in chunks (see
	// upload.go). dadl.Validate keeps the keys the upload replaces
	// (binary responses, pagination, not_ready_on, idempotency) off such
	// a tool.
	if tool.Upload != nil {
		return a.executeUpload(ctx, toolName, &tool, params), nil
	}

	// Streaming binary path: stream directly to file broker without buffering
	rc := a.effectiveResponseConfig(&tool)
	if isBinaryResponse(rc) && rc.Streaming && rc.StreamHandling == "collect" && a.fileBroker != nil {
		return a.executeStreamingBinary(ctx, &tool, params, rc)
	}

	// Generate the idempotency key before the first attempt (DADL spec
	// §6.6): every retry of this logical call — including the 401 re-auth
	// retry — replays the same key; a fresh Execute gets a fresh key.
	idemKey := ""
	if tool.Idempotency != nil {
		idemKey, err = dadl.NewIdempotencyKey(tool.Idempotency)
		if err != nil {
			return nil, fmt.Errorf("execute REST tool %q: %w", toolName, err)
		}
	}

	// Build and execute request (doRequest reads and closes the response body)
	resp, body, err := a.doRequest(ctx, &tool, params, idemKey) //nolint:bodyclose // closed inside doRequest
	if err != nil {
		if isResponseTooLarge(err) {
			return a.apiErrorResult(err), nil
		}
		return nil, fmt.Errorf("execute REST tool %q: %w", toolName, err)
	}

	// Check for errors. A response stands for an error when its status is
	// one the tool lists in not_ready_on (the API is still preparing the
	// result) or, with an errors config, any non-2xx status.
	errConfig := a.effectiveErrorConfig(&tool)
	var mapper *dadl.ErrorMapper
	if errConfig != nil {
		mapper = a.toolErrorMapper(&tool, errConfig)
	}
	classify := func(status int, b []byte) (retryable bool, apiErr error) {
		if notReady := tool.NotReadyError(status); notReady != nil {
			return true, notReady
		}
		if mapper == nil {
			return false, nil
		}
		apiErr, retryable = mapper.CheckResponse(status, b)
		return retryable, apiErr
	}

	retryable, apiErr := classify(resp.StatusCode, body)
	if apiErr != nil && retryable {
		if !dadl.CanAutoRetry(&tool) {
			// Spec §8 retry safety: a POST/PATCH without idempotency and
			// without retry_unsafe fails on the first retryable error —
			// the provider may already have executed the operation.
			return a.apiErrorResultNote(notRetryable(apiErr),
				"automatic retry suppressed: non-idempotent write without idempotency or retry_unsafe (DADL spec 8)"), nil
		}
		if strategy, ok := retryStrategyFor(errConfig, tool.NotReadyError(resp.StatusCode) != nil); ok {
			// Send the request again with backoff. A not-ready status and
			// a status in retry_on draw on the same max_retries.
			retryer := dadl.NewRetryer(strategy, a.logger)
			var tooLarge error
			_, retryErr := retryer.Retry(ctx, apiErr, func() (*http.Response, error) { //nolint:bodyclose // closed inside doRequest
				r, b, e := a.doRequest(ctx, &tool, params, idemKey) //nolint:bodyclose // closed inside doRequest
				if isResponseTooLarge(e) {
					// The same request brings the same body again: stop
					// retrying and fail with the size error.
					tooLarge = e
					return nil, nil
				}
				if e != nil {
					return nil, e
				}
				if again, retryApiErr := classify(r.StatusCode, b); retryApiErr != nil && again {
					return nil, retryApiErr
				}
				// A success or a terminal error ends the retries; either
				// way the call now stands on this response.
				resp, body = r, b
				return r, nil
			})
			if tooLarge != nil {
				return a.apiErrorResult(tooLarge), nil
			}
			if retryErr != nil {
				return a.apiErrorResult(retryErr), nil
			}
			_, apiErr = classify(resp.StatusCode, body)
		}
	}
	if apiErr != nil {
		// Handle 401 for session auth
		if resp.StatusCode == 401 {
			if err := a.auth.HandleUnauthorizedFor(ctx, sentRequest(resp)); err == nil {
				// Retry once after re-auth
				resp, body, err = a.doRequest(ctx, &tool, params, idemKey) //nolint:bodyclose // closed inside doRequest
				if isResponseTooLarge(err) {
					return a.apiErrorResult(err), nil
				}
				if err != nil {
					return withFailureCode(&ToolResult{
						Content: []any{textContent(fmt.Sprintf("Error after re-auth: %s", err))},
						IsError: true,
					}, err), nil
				}
				_, apiErr = classify(resp.StatusCode, body)
			}
		}
		if apiErr != nil {
			// A status that says "temporary" invites the caller to send
			// the call again. For a write ToolMesh itself must not repeat
			// (see above) that would do the work twice, on every way here:
			// the resend after re-auth included.
			if !dadl.CanAutoRetry(&tool) {
				apiErr = notRetryable(apiErr)
			}
			return a.apiErrorResult(apiErr), nil
		}
	}
	if mapper == nil && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		// No errors config: no retry semantics, but the §8.2 semantic code
		// still applies so error-handling code can branch uniformly. Every
		// status outside 2xx is an error (spec §8), a 3xx included: the
		// client follows redirects, so a 3xx that arrives here is one it
		// did not follow (304, 300, no Location, a body it cannot send
		// again), and its body is not the API's answer.
		return a.statusErrorResult(&tool, resp.StatusCode, body), nil
	}

	// Check for binary/file_url response — skip pagination/transform, route
	// through the binary handler which stores the bytes and returns a URL
	respConfig := a.effectiveResponseConfig(&tool)
	if isBinaryResponse(respConfig) {
		return a.handleBinaryResponse(ctx, toolName, resp, body, respConfig)
	}

	// Handle pagination
	pagConfig := a.effectivePaginationConfig(&tool)
	if pagConfig != nil && pagConfig.Behavior == "auto" {
		body, err = a.paginateResults(ctx, &tool, params, resp, body, pagConfig)
		if isResponseTooLarge(err) {
			// A page over the limit is not a partial result to return
			// quietly: the caller would take the pages before it for the
			// whole result.
			return a.apiErrorResult(err), nil
		}
		if err != nil {
			a.logger.WarnContext(ctx, "pagination error, returning partial results",
				"backend", a.spec.Backend.Name,
				"tool", toolName,
				"error", err,
			)
		}
	}

	return a.finishResult(ctx, toolName, &tool, resp.StatusCode, body), nil
}

// finishResult runs a successful response body through the response
// pipeline and returns the tool result: transform, then redact (DADL spec
// §9.3 pipeline order: result_path → transform → redact; an XML answer is
// converted to JSON before all of them). Redaction is fail-closed: with a
// redact list declared, neither a conversion or transform error (paths are
// relative to the transformed result — positions would be unverifiable)
// nor a redact error may leak the unredacted body. An expression that
// cannot be parsed fails the call in any case (see transformResponse).
func (a *RESTAdapter) finishResult(ctx context.Context, toolName string, tool *dadl.ToolDef, status int, body []byte) *ToolResult {
	body, err := a.transformResponse(tool, body)
	var exprErr *dadl.ExpressionError
	if errors.As(err, &exprErr) {
		return a.invalidTransformResult(ctx, toolName, status, exprErr)
	}
	redactPaths := a.effectiveRedactPaths(tool)
	if len(redactPaths) > 0 {
		if err != nil {
			return &ToolResult{
				Content:      []any{textContent(fmt.Sprintf("Error: response transformation failed on a tool with response.redact; refusing unredacted output: %s", err))},
				IsError:      true,
				FailureClass: toolerr.ClassSchema,
			}
		}
		redact := dadl.RedactResult
		if _, isXML := a.xmlOptions(tool); isXML {
			redact = dadl.RedactXMLResult
		}
		body, err = redact(body, redactPaths)
		if err != nil {
			return &ToolResult{
				Content:      []any{textContent(fmt.Sprintf("Error: response redaction failed: %s", err))},
				IsError:      true,
				FailureClass: toolerr.ClassSchema,
			}
		}
	} else if err != nil {
		a.logger.WarnContext(ctx, "response transformation error",
			"backend", a.spec.Backend.Name,
			"tool", toolName,
			"error", err,
		)
	}

	a.logger.DebugContext(ctx, "REST tool response",
		"backend", a.spec.Backend.Name,
		"tool", toolName,
		"status", status,
		"bodyLen", len(body),
		"body", string(body),
	)

	return &ToolResult{
		Content: []any{textContent(string(body))},
		Metadata: map[string]any{
			metadataKeyBackend:    a.spec.Backend.Name,
			metadataKeyTransport:  transportTypeREST,
			metadataKeyStatusCode: status,
		},
	}
}

// Healthy checks if the backend is reachable.
func (a *RESTAdapter) Healthy(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "HEAD", a.spec.Backend.BaseURL, http.NoBody)
	if err != nil {
		return fmt.Errorf("create health check request: %w", err)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("health check failed: %w", redactTransportError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("health check returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// LookupTool returns the descriptor for a tool owned by this REST backend.
// The lookup runs against the parsed DADL spec held in memory, so it is
// O(1) and safe to call on the hot path of every tool execution.
func (a *RESTAdapter) LookupTool(toolName string) (ToolDescriptor, bool) {
	if tool, ok := a.spec.Backend.Tools[toolName]; ok {
		return ToolDescriptor{
			Name:        toolName,
			Description: a.describeToolForLLM(&tool),
			InputSchema: buildInputSchema(tool),
			Backend:     "rest:" + a.spec.Backend.Name,
			Access:      tool.Access,
		}, true
	}
	if comp, ok := a.spec.Backend.Composites[toolName]; ok {
		return ToolDescriptor{
			Name:        toolName,
			Description: comp.Description,
			InputSchema: buildCompositeInputSchema(comp),
			Backend:     "rest:" + a.spec.Backend.Name,
			Access:      comp.Access,
		}, true
	}
	if a.syntheticHealth && toolName == dadl.HealthToolName {
		return a.healthToolDescriptor(), true
	}
	return ToolDescriptor{}, false
}

// BackendSummaries returns metadata for this REST backend. SpecID is set to
// the parsed spec's ContentHash so that the description builder can collapse
// multiple instances of the same DADL spec into one line.
//
// A backend with user credentials says so in its description, so that a
// caller knows about the account parameter before the first call, and has
// a SpecID of its own: it is not collapsed with an instance of the same
// DADL that uses credentials of the instance.
func (a *RESTAdapter) BackendSummaries() []BackendInfo {
	info := BackendInfo{
		Name:            a.spec.Backend.Name,
		Description:     a.spec.Backend.Description,
		Hint:            a.hint,
		HintRequiredFor: a.hintRequiredFor,
		SpecID:          a.spec.ContentHash,
	}
	if len(a.userCredentials) > 0 {
		info.Description = strings.TrimSpace(info.Description + " " + userCredentialNote)
		info.SpecID += "+user-credentials"
	}
	return []BackendInfo{info}
}

// Description returns what the backend is, as its DADL says it.
func (a *RESTAdapter) Description() string {
	return a.spec.Backend.Description
}

// PromotedTools returns one Promotion per tool this backend opted to expose
// as a direct top-level MCP tool (via backends.yaml expose_tools). The
// Descriptor.Name is the bare tool name (no backend prefix) — the natural
// public form like "web_search" or "fetch_url"; Canonical carries the
// "<backend>_<tool>" routing form. The composite backend resolves bare
// names back to Canonical at dispatch time and falls back to Canonical as
// the public name only when two backends would advertise the same bare
// name (cross-backend conflict).
func (a *RESTAdapter) PromotedTools() []Promotion {
	if len(a.exposeTools) == 0 {
		return nil
	}
	out := make([]Promotion, 0, len(a.exposeTools))
	for _, name := range a.exposeTools {
		desc, ok := a.LookupTool(name)
		if !ok {
			// Spec was validated at construction; if it disappeared after that
			// we silently skip rather than emit an error tool.
			continue
		}
		desc.Name = name
		out = append(out, Promotion{
			Descriptor: desc,
			Canonical:  a.spec.Backend.Name + "_" + name,
		})
	}
	return out
}

// doRequest builds and executes one HTTP request. idemKey, when non-empty,
// is set as the tool's declared idempotency header (spec §6.6) — the caller
// owns key generation so retries of the same logical call replay one key.
func (a *RESTAdapter) doRequest(ctx context.Context, tool *dadl.ToolDef, params map[string]any, idemKey string) (*http.Response, []byte, error) {
	req, err := a.buildHTTPRequest(ctx, tool, params, idemKey)
	if err != nil {
		return nil, nil, withClass(err, toolerr.ClassSchema)
	}

	// Debug-level request trace. Header-based auth is not in the URL; a
	// query-injected API key (auth.inject_into: query) is, and loggableURL
	// takes its value out. A debug log is read, kept and passed around like
	// any other log.
	a.logger.DebugContext(ctx, "REST request",
		"backend", a.spec.Backend.Name,
		"method", req.Method,
		"url", a.loggableURL(req.URL),
	)

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("http request: %w", withClass(redactTransportError(err), toolerr.ClassConnection))
	}
	defer func() { _ = resp.Body.Close() }()

	// A body over the limit is an error, never cut off: a truncated archive
	// stored in the blob store would be served as a corrupt download, and a
	// truncated JSON body would reach the caller as a result that is neither
	// complete nor valid. Binary/file_url responses get the streaming ceiling.
	limit := a.responseLimit()
	binaryResp := isBinaryResponse(a.effectiveResponseConfig(tool))
	if binaryResp {
		limit = maxStreamingBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read response: %w", withClass(err, toolerr.ClassConnection))
	}
	if int64(len(body)) > limit {
		return nil, nil, a.responseTooLarge(ctx, tool, resp, int64(len(body)), limit, binaryResp)
	}
	// An API may quote a credential of the request in its answer, such as in
	// a link built from the request URL; it never reaches the caller. A file
	// is stored as it came: a changed byte would make it a corrupt download.
	if !binaryResp || resp.StatusCode >= http.StatusMultipleChoices {
		body = a.redactEchoed(tool, resp, body)
	}

	return resp, body, nil
}

// responseTooLarge builds the error for a response whose body is larger than
// limit, of which read bytes have been read. For a non-binary body it reads
// the rest, up to maxResponseBytesCeiling, so that the message says how large
// the response is and whether options.max_response_size can make room for it.
func (a *RESTAdapter) responseTooLarge(ctx context.Context, tool *dadl.ToolDef, resp *http.Response, read, limit int64, binary bool) error {
	var msg string
	if binary {
		msg = fmt.Sprintf("the binary response is larger than the %s limit; enable response.streaming in the DADL to pipe it to the file broker",
			dadl.FormatByteSize(limit))
	} else {
		size, exact := bodySize(resp, read, maxResponseBytesCeiling)
		sizeText := fmt.Sprintf("more than %s", dadl.FormatByteSize(maxResponseBytesCeiling))
		remedy := fmt.Sprintf("narrow the request (filters, a smaller page, a more specific query); options.max_response_size cannot go beyond %s",
			dadl.FormatByteSize(maxResponseBytesCeiling))
		if exact {
			sizeText = fmt.Sprintf("%d bytes (%.1f MB)", size, float64(size)/(1<<20))
			remedy = fmt.Sprintf("narrow the request (filters, a smaller page, a more specific query), or raise options.max_response_size of backend %q in backends.yaml (at most %s)",
				a.spec.Backend.Name, dadl.FormatByteSize(maxResponseBytesCeiling))
		}
		msg = fmt.Sprintf("the response body has %s, over the %s limit of backend %q; it is not passed on, because a cut-off body is not the API's answer. To get a result, %s",
			sizeText, dadl.FormatByteSize(limit), a.spec.Backend.Name, remedy)
		a.logger.WarnContext(ctx, "response body exceeds the size limit, failing the call",
			"backend", a.spec.Backend.Name,
			"method", tool.Method,
			"path", tool.Path,
			"limit", limit,
			"size", size,
			"sizeExact", exact,
		)
	}
	return &dadl.APIError{
		Code:       dadl.ErrCodeResponseTooLarge,
		HTTPStatus: resp.StatusCode,
		Message:    msg,
	}
}

// bodySize returns the size of a response body of which read bytes have
// been read, and whether that size is exact. A Content-Length beyond what
// was read is taken as it is; otherwise the rest of the body is read and
// discarded, up to ceiling bytes in all. exact is false when the body goes
// beyond ceiling or the rest could not be read; size is then what arrived.
func bodySize(resp *http.Response, read, ceiling int64) (size int64, exact bool) {
	if resp.ContentLength > read {
		return resp.ContentLength, true
	}
	if read > ceiling {
		return read, false
	}
	rest, err := io.Copy(io.Discard, io.LimitReader(resp.Body, ceiling-read+1))
	size = read + rest
	return size, err == nil && size <= ceiling
}

// isResponseTooLarge reports whether err is the error of a response body
// over its limit (see responseTooLarge).
func isResponseTooLarge(err error) bool {
	var apiErr *dadl.APIError
	return errors.As(err, &apiErr) && apiErr.Code == dadl.ErrCodeResponseTooLarge
}

// loggableURL returns the URL of a backend request as the debug log shows
// it: complete, except that the value of the query parameter that carries
// the backend's API key (auth.inject_into: query) is replaced by
// dadl.RedactedPlaceholder, and a password in the URL by "xxxxx". That the
// key was sent, and under which name, stays visible, which is what
// diagnosing an auth problem needs. The parameter name may be empty: a
// DADL without query_param sends the key as "=key", and that is the DADL
// an operator turns the trace on for.
func (a *RESTAdapter) loggableURL(u *url.URL) string {
	shown := *u
	if auth := a.spec.Backend.Auth; auth.InjectInto == authInjectQuery {
		if q := u.Query(); q.Has(auth.QueryParam) {
			q.Set(auth.QueryParam, dadl.RedactedPlaceholder)
			shown.RawQuery = q.Encode()
		}
	}
	return shown.Redacted()
}

// buildHTTPRequest assembles the full HTTP request for a tool invocation:
// URL, query string, body (JSON, form-encoded, multipart, or a fetched
// file_url stream), headers, content type, and auth. On any error a streaming
// body is closed before returning; once the request reaches an http.Client,
// the transport owns closing the body.
//
// A non-empty idemKey goes into the tool's idempotency header (spec §6.6),
// set after all param and default headers, so the generated key always wins
// (callers cannot override it), and before auth, so a signing auth type
// covers it.
func (a *RESTAdapter) buildHTTPRequest(ctx context.Context, tool *dadl.ToolDef, params map[string]any, idemKey string) (*http.Request, error) {
	urlStr, err := a.buildToolURL(tool, params)
	if err != nil {
		return nil, err
	}
	bodyReader, contentTypeOverride, contentLen, err := a.buildRequestBody(ctx, tool, params)
	if err != nil {
		return nil, err
	}
	return a.newToolRequest(ctx, tool, params, urlStr, bodyReader, contentLen, contentTypeOverride, idemKey)
}

// buildToolURL returns the URL of a tool request: base URL, the tool path
// with its path parameters, and the query parameters.
func (a *RESTAdapter) buildToolURL(tool *dadl.ToolDef, params map[string]any) (string, error) {
	toolPath, err := a.buildPath(tool, params)
	if err != nil {
		return "", err
	}
	if err := checkPathStaysRelative(tool.Path, toolPath); err != nil {
		return "", err
	}
	urlStr, err := joinURL(a.spec.Backend.BaseURL, toolPath)
	if err != nil {
		return "", err
	}

	// A tool path may carry a query of its own ("/search?kind=issue"); the
	// query parameters then continue it.
	query, err := a.buildQuery(tool, params)
	if err != nil {
		return "", err
	}
	if query != "" {
		sep := "?"
		if strings.Contains(urlStr, "?") {
			sep = "&"
		}
		urlStr += sep + query
	}
	return urlStr, nil
}

// newToolRequest creates the request of a tool call with the given URL and
// body: the tool's method, default headers, `in: header` parameters,
// content type, the idempotency key (see buildHTTPRequest) and auth.
// contentLen < 0 leaves the length to the body reader; a non-empty
// contentTypeOverride is the Content-Type. On any error a closable body is
// closed before returning.
func (a *RESTAdapter) newToolRequest(ctx context.Context, tool *dadl.ToolDef, params map[string]any, urlStr string, bodyReader io.Reader, contentLen int64, contentTypeOverride, idemKey string) (*http.Request, error) {
	closeBody := func() {
		if c, ok := bodyReader.(io.Closer); ok {
			_ = c.Close()
		}
	}

	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(tool.Method), urlStr, bodyReader)
	if err != nil {
		closeBody()
		return nil, fmt.Errorf("create request: %w", err)
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}

	// Set default headers
	for k, v := range a.spec.Backend.Defaults.Headers {
		req.Header.Set(k, v)
	}

	// Apply per-tool `in: header` params (overrides defaults, but Content-Type
	// and auth are reasserted below so they cannot be clobbered).
	if err := a.applyHeaderParams(req, tool, params); err != nil {
		closeBody()
		return nil, err
	}

	// Resolve the request Content-Type. A multipart boundary / fetched file type
	// (contentTypeOverride) always wins. Otherwise the effective content type
	// (tool.content_type, then backend defaults.content_type) applies, but only
	// when the request actually carries a body — a Content-Type on a bodyless
	// GET/DELETE is meaningless and would wrongly tag those requests. When a body
	// is present but no content type is resolved, fall back to application/json
	// unless a defaults.headers Content-Type is already set: a POST/PUT/PATCH body
	// with no Content-Type is invisible to strict JSON parsers and PHP $_POST
	// backends.
	switch {
	case contentTypeOverride != "":
		req.Header.Set("Content-Type", contentTypeOverride)
	case req.Body != nil:
		if ct := a.effectiveContentType(tool); ct != "" {
			req.Header.Set("Content-Type", ct)
		} else if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", contentTypeJSON)
		}
	}

	if idemKey != "" && tool.Idempotency != nil {
		req.Header.Set(tool.Idempotency.Header, idemKey)
	}

	// Inject auth last: a signing auth type (sigv4) covers what is set above.
	if err := a.auth.InjectAuth(ctx, req); err != nil {
		closeBody()
		return nil, fmt.Errorf("inject auth: %w", withClass(err, toolerr.ClassAuth))
	}

	return req, nil
}

// buildRequestBody assembles the request body for a tool invocation and
// returns the reader, a Content-Type override (empty = tool/default applies),
// and the body length in bytes (-1 = unknown or inferred from the reader).
//
// Body modes, in precedence order:
//   - file_url param with non-multipart content_type → fetched bytes streamed
//     as the raw body (DADL spec §6.2.1, e.g. Tika PUT /tika)
//   - file_url params with content_type multipart/form-data, or legacy local
//     "file" params → multipart/form-data (e.g. DeepL POST /v2/document)
//   - effective content_type application/x-www-form-urlencoded (tool, else
//     backend defaults.content_type) → form encoding
//   - otherwise → JSON
//
// Every branch is bounded by the tool's effective max_body_size (DADL spec
// §6). The buffered branches — multipart, form, JSON — know their exact byte
// count and are checked against it outright. The raw file branch streams, so
// its bound is enforced where the bytes are read: fetchFileURL pre-checks a
// declared Content-Length and caps the stream itself, which is what stops an
// upstream that under-reports its length.
func (a *RESTAdapter) buildRequestBody(ctx context.Context, tool *dadl.ToolDef, params map[string]any) (body io.Reader, contentType string, size int64, err error) {
	maxBody := a.effectiveMaxBodySize(tool)
	switch {
	case a.hasFileURLParams(tool) && tool.ContentType != dadl.ContentTypeMultipartForm:
		return a.buildRawFileBody(ctx, tool, params, maxBody)
	case a.hasFileURLParams(tool) || a.hasFileParams(tool):
		mr, ct, err := a.buildMultipartBody(ctx, tool, params, maxBody)
		if err != nil {
			return nil, "", -1, fmt.Errorf("build multipart body: %w", err)
		}
		return mr, ct, -1, nil
	case a.effectiveContentType(tool) == "application/x-www-form-urlencoded":
		bodyData := a.buildBody(tool, params)
		if bodyData == nil {
			return nil, "", -1, nil
		}
		encoded := a.buildFormEncoded(bodyData)
		if err := checkBodySize(int64(len(encoded)), maxBody); err != nil {
			return nil, "", -1, err
		}
		return strings.NewReader(encoded), "", -1, nil
	default:
		bodyData := a.buildBody(tool, params)
		if bodyData == nil {
			return nil, "", -1, nil
		}
		bodyJSON, err := json.Marshal(bodyData)
		if err != nil {
			return nil, "", -1, fmt.Errorf("marshal body: %w", err)
		}
		if err := checkBodySize(int64(len(bodyJSON)), maxBody); err != nil {
			return nil, "", -1, err
		}
		return bytes.NewReader(bodyJSON), "", -1, nil
	}
}

// checkBodySize rejects an assembled request body that exceeds the tool's
// limit. The message reports both numbers in the vocabulary the DADL uses, so
// an author reading it can compare it against what they wrote.
func checkBodySize(size, limit int64) error {
	if size <= limit {
		return nil
	}
	return fmt.Errorf("request body is %s, exceeding the %s limit for this tool (max_body_size)",
		dadl.FormatByteSize(size), dadl.FormatByteSize(limit))
}

// joinURL combines a backend base URL with a tool path using RFC 3986
// reference resolution. If toolPath is itself an absolute http(s) URL with a
// host (e.g. a tool hosted on a different host than the base, like Google Maps
// vs. Places API), it is returned as-is. Otherwise the base is treated as a
// directory and the tool path as relative to it, so a base with a path prefix
// (e.g. "https://gitlab.example.com/api/v4") is preserved when combined with
// a tool path like "/projects".
//
// A relative tool path can never leave the base URL: the result must keep the
// base's scheme, host and path prefix. buildPath escapes "/" in parameter
// values and rejects "." and "..", and the "./" prefix below stops a colon in
// the first segment (a value like "evil.example:443") from being read as a
// URL scheme (RFC 3986 section 4.2). The final check catches anything else,
// such as dot segments in the DADL path itself.
func joinURL(baseURL, toolPath string) (string, error) {
	ref, err := url.Parse(toolPath)
	if err != nil {
		// Never fall back to treating an unparsable path as relative: that
		// would hide a broken DADL path behind a request to the base host.
		return "", fmt.Errorf("parse tool path %q: %w", toolPath, err)
	}
	if isAbsoluteHTTPURL(ref) {
		return ref.String(), nil
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("parse base URL %q: %w", baseURL, err)
	}
	if !strings.HasSuffix(base.Path, "/") {
		base.Path += "/"
		if base.RawPath != "" {
			base.RawPath += "/"
		}
	}
	relRef, err := url.Parse("./" + strings.TrimPrefix(toolPath, "/"))
	if err != nil {
		return "", fmt.Errorf("parse tool path %q: %w", toolPath, err)
	}
	resolved := base.ResolveReference(relRef)
	if !strings.EqualFold(resolved.Scheme, base.Scheme) || !strings.EqualFold(resolved.Host, base.Host) ||
		!strings.HasPrefix(resolved.EscapedPath(), base.EscapedPath()) {
		return "", fmt.Errorf("tool path %q resolves outside the base URL path %q", toolPath, base.EscapedPath())
	}
	return resolved.String(), nil
}

// checkPathStaysRelative refuses a tool path that is an absolute URL only
// after its parameters were filled in. joinURL sends an absolute path to
// the host it names, which is meant for a DADL that writes that host
// itself. escapePathSegment leaves ":" as it is, so a template such as
// "{a}//{b}/x" turns into "https://other.example/x" with the values
// "https:" and "other.example": a URL on a host of the caller's choosing.
// The credential binding would keep the backend's credentials from going
// there, but a backend without credentials would send the request.
func checkPathStaysRelative(template, path string) error {
	if isAbsoluteHTTPPath(template) || !isAbsoluteHTTPPath(path) {
		return nil
	}
	return fmt.Errorf("path parameter values turn the tool path %q into an absolute URL; only a path the DADL writes as one may name another host", template)
}

// isAbsoluteHTTPPath reports whether the tool path p is an absolute http or
// https URL with a host.
func isAbsoluteHTTPPath(p string) bool {
	u, err := url.Parse(p)
	return err == nil && isAbsoluteHTTPURL(u)
}

// isAbsoluteHTTPURL reports whether u is an absolute http or https URL with a
// host. Only such a tool path bypasses the base URL; any other scheme-like
// prefix is treated as part of a relative path.
func isAbsoluteHTTPURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return s == urlSchemeHTTP || s == urlSchemeHTTPS
}

// formatScalarParam converts a primitive parameter value to its string form
// for use in URL paths, query strings, request headers, and form fields.
//
// It is dadl.FormatScalar, the function that also turns a number or boolean
// given for a string parameter into text before the pre-execution gate, so
// a policy sees exactly the text these request parts carry. Integers stay
// in plain decimal (1234567, never "1.234567e+06", which would put
// /networking/firewalls/1.234567e%2B06 into the URL).
func formatScalarParam(v any) string {
	return dadl.FormatScalar(v)
}

// buildPath substitutes path parameters into the tool's URL template. Every
// parameter declared with `in: path` is treated as required: a missing or nil
// value returns an error instead of leaving the literal `{name}` placeholder
// in the URL. Sending a request with an unsubstituted placeholder produces
// confusing backend-specific errors (400 "could not route", 401 auth errors,
// etc.) that look unrelated to the real cause.
func (a *RESTAdapter) buildPath(tool *dadl.ToolDef, params map[string]any) (string, error) {
	path := tool.Path
	for name, def := range tool.Params {
		if def.In != paramInPath {
			continue
		}
		val, ok := params[name]
		if !ok || val == nil {
			return "", fmt.Errorf("missing required path parameter %q", name)
		}
		str := formatScalarParam(val)
		if str == "" {
			return "", fmt.Errorf("path parameter %q cannot be empty", name)
		}
		// The escaping keeps "." and "..", and URL resolution would then
		// turn them into dot segments that walk up the path, e.g.
		// /projects/{id}/issues with id ".." reaching /issues. Such values
		// are refused whatever their position, also where they could not
		// form a segment of their own ({id}.json), and so are values that a
		// server or proxy could read as one, or as an empty segment: see
		// checkPathParamValue. A single trailing "/" (an S3 folder marker
		// such as "reports/") is taken only for a greedy label that ends
		// the tool path and is the parameter's only placeholder.
		greedy := "{" + name + "+}"
		plain := "{" + name + "}"
		template, _, _ := strings.Cut(tool.Path, "?")
		trailingSlash := strings.HasSuffix(template, greedy) && !strings.Contains(tool.Path, plain)
		if err := checkPathParamValue(name, str, trailingSlash); err != nil {
			return "", err
		}
		path = fillPathPlaceholder(path, greedy, func(whole bool) string { return escapeGreedyPathValue(str, whole) })
		path = fillPathPlaceholder(path, plain, func(whole bool) string { return escapePathSegment(str, whole) })
	}
	return path, nil
}

// escapeGreedyPathValue escapes the value of a greedy label ({name+}, as AWS
// writes it for S3 object keys: /{Bucket}/{Key+}): a "/" in the value stays
// a path separator, and every segment between them is escaped like any path
// parameter. checkPathParamValue has refused a value with a "." or ".."
// segment, so the value cannot walk up the path, and one with an empty
// segment: a server or proxy that merges slashes would read /bucket// as
// /bucket/, the bucket instead of an object, as it would an empty value.
func escapeGreedyPathValue(value string, whole bool) string {
	segments := strings.Split(value, "/")
	for i, segment := range segments {
		segments[i] = escapePathSegment(segment, whole)
	}
	return strings.Join(segments, "/")
}

// buildQuery renders the `in: query` parameters of a call as an encoded
// query string, ordered by parameter name. A scalar value is one pair. An
// array of a parameter declared array is one pair per element under the
// declared name, in the order the caller gave: ids [1, 2] goes out as
// ids=1&ids=2, and a name declared with brackets keeps them ("tags[]" as
// tags%5B%5D=a&tags%5B%5D=b, the form PHP and Rails read as a list). A nil
// element is skipped, and an empty array sends nothing. The signer of
// auth type sigv4 then sends the query in its canonical form, sorted by
// name and value, so there the elements go out sorted.
//
// dadl.ValidateParams refuses what has no form in a query before the gate:
// an array for a parameter of another type, a byte slice or an element
// that is not a string, finite number, boolean or null, more than
// dadl.MaxQueryArrayElements elements, and a required array without an
// element that is not nil. The
// parser refuses a declared default of that kind when the DADL is loaded.
// All four are checked here again, with the same element rule
// (dadl.QueryListProblem), for a value that passed neither check, such as
// the default of a spec that was not parsed; the call then fails instead
// of sending Go's rendering of the value, or a request without a required
// filter.
func (a *RESTAdapter) buildQuery(tool *dadl.ToolDef, params map[string]any) (string, error) {
	type queryParam struct {
		prefix string // the escaped name with "=", the sort key
		values []string
	}
	var entries []queryParam
	for name, def := range tool.Params {
		if def.In != paramInQuery {
			continue
		}
		val, ok := params[name]
		if !ok || val == nil {
			if def.Default != nil {
				val = def.Default
			} else {
				continue
			}
		}
		values, err := queryParamValues(name, def.Type, val)
		if err != nil {
			return "", err
		}
		if def.Required && len(values) == 0 {
			return "", fmt.Errorf("required query parameter %q: the array holds no element other than null, so the request would go out without it", name)
		}
		entries = append(entries, queryParam{prefix: url.QueryEscape(name) + "=", values: values})
	}
	// Names are unique, so ordering by "name=" orders scalar pairs exactly
	// as sorting the whole "name=value" strings did, and the elements of an
	// array keep their order.
	sort.Slice(entries, func(i, j int) bool { return entries[i].prefix < entries[j].prefix })
	var parts []string
	for _, e := range entries {
		for _, v := range e.values {
			parts = append(parts, e.prefix+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&"), nil
}

// queryParamValues returns the texts a query parameter's value is sent as:
// one for a scalar, one per element that is not nil for an array of a
// parameter of type declaredType "array".
func queryParamValues(name, declaredType string, val any) ([]string, error) {
	if !isListValue(val) {
		return []string{formatScalarParam(val)}, nil
	}
	if !strings.EqualFold(declaredType, schemaTypeArray) {
		return nil, fmt.Errorf("query parameter %q is declared %s, but its value is an array; only a parameter declared array goes out as one pair per element", name, declaredType)
	}
	if problem := dadl.QueryListProblem(val); problem != "" {
		return nil, fmt.Errorf("query parameter %q: %s", name, problem)
	}
	list := reflect.ValueOf(val)
	values := make([]string, 0, list.Len())
	for i := range list.Len() {
		if elem := list.Index(i).Interface(); elem != nil {
			values = append(values, formatScalarParam(elem))
		}
	}
	return values, nil
}

// isListValue reports whether val is a slice or array, the Go forms of a
// JSON array.
func isListValue(val any) bool {
	k := reflect.ValueOf(val).Kind()
	return k == reflect.Slice || k == reflect.Array
}

// buildBody collects all `in: body` parameters into a map for JSON marshaling.
//
// An explicit nil value is preserved (the key is kept in the body so json.Marshal
// emits `"field":null`) because JSON null is semantically distinct from a missing
// key: on PATCH, many APIs (NetBox, GitLab, etc.) treat `field:null` as "clear
// this nullable field" while a missing key means "leave unchanged". Stripping
// nil here would silently change a clear request into a no-op.
//
// A key that is not present in params is skipped (no entry written), which
// correctly conveys "field omitted" — unless the param declares a `default`, in
// which case the default value is emitted, matching path params (buildPath) and
// header params. The form-encoded path handles nil separately in
// flattenFormValues (where `field=null` would be a meaningless string), so this
// change is JSON-only.
func (a *RESTAdapter) buildBody(tool *dadl.ToolDef, params map[string]any) map[string]any {
	body := make(map[string]any)
	for name, def := range tool.Params {
		if def.In != paramInBody {
			continue
		}
		if val, ok := params[name]; ok {
			body[name] = val
		} else if def.Default != nil {
			// An omitted body param falls back to its declared default, the same
			// way path and header params do. This lets DADL authors declare
			// constant body fields — e.g. a JSON-RPC envelope's "jsonrpc": "2.0"
			// and "method": "<name>" — via `default:` instead of forcing every
			// caller to repeat them.
			body[name] = def.Default
		}
	}
	if len(body) == 0 {
		return nil
	}
	if a.effectiveNestBodyKeys(tool) {
		body = nestDottedKeys(body)
	}
	return body
}

// effectiveNestBodyKeys reports whether dotted `in: body` param names should be
// nested into objects for this tool. A per-tool `nest_body_keys` (ToolDef) wins
// when set; otherwise the backend default (DefaultsConfig) applies. Default
// false preserves literal flat keys, which is what most JSON APIs — and notably
// RouterOS/MikroTik REST, whose property names legitimately contain dots —
// expect.
func (a *RESTAdapter) effectiveNestBodyKeys(tool *dadl.ToolDef) bool {
	if tool.NestBodyKeys != nil {
		return *tool.NestBodyKeys
	}
	return a.spec.Backend.Defaults.NestBodyKeys
}

// effectiveContentType returns the request-body Content-Type for a tool: the
// per-tool `content_type` when set, otherwise the backend `defaults.content_type`.
// It is consulted both to select the body encoding (buildRequestBody) and to set
// the Content-Type header (buildHTTPRequest), so a backend with a uniform
// encoding can declare it once in defaults instead of on every tool.
func (a *RESTAdapter) effectiveContentType(tool *dadl.ToolDef) string {
	if tool.ContentType != "" {
		return tool.ContentType
	}
	return a.spec.Backend.Defaults.ContentType
}

// nestDottedKeys rewrites a flat body map so that any key containing a dot is
// split into nested objects: {"gateway.monitor": x} becomes
// {"gateway": {"monitor": x}}. Both the JSON marshaler and the form-urlencoded
// flattener (which renders nested maps as gateway[monitor]) then emit the shape
// PHP/Phalcon model backends expect from a node.field convention.
//
// It is deliberately collision-safe: if a dotted key cannot be nested without
// overwriting an existing value (an intermediate segment already holds a
// non-object, or the leaf is already populated), the original literal key is
// kept so no data is silently dropped. Non-dotted keys are copied verbatim.
func nestDottedKeys(flat map[string]any) map[string]any {
	out := make(map[string]any, len(flat))
	// Copy plain keys first so dotted insertions can detect collisions against
	// an explicitly provided sibling (e.g. both "gateway" and "gateway.monitor").
	for k, v := range flat {
		if !strings.Contains(k, ".") {
			out[k] = v
		}
	}
	for k, v := range flat {
		if !strings.Contains(k, ".") {
			continue
		}
		if !insertNested(out, strings.Split(k, "."), v) {
			out[k] = v // collision — preserve the literal dotted key
		}
	}
	return out
}

// insertNested walks/creates the map chain described by parts and sets the leaf
// value. It returns false without mutating the leaf when an intermediate
// segment already holds a non-map value or the leaf key is already set, letting
// the caller fall back to keeping the literal key.
func insertNested(root map[string]any, parts []string, val any) bool {
	cur := root
	for _, p := range parts[:len(parts)-1] {
		existing, ok := cur[p]
		if !ok {
			child := make(map[string]any)
			cur[p] = child
			cur = child
			continue
		}
		child, ok := existing.(map[string]any)
		if !ok {
			return false // intermediate segment is not an object
		}
		cur = child
	}
	leaf := parts[len(parts)-1]
	if _, exists := cur[leaf]; exists {
		return false // leaf already populated
	}
	cur[leaf] = val
	return true
}

// reservedHeaderParams are HTTP headers that a DADL `in: header` param MUST
// NOT override. Content-Type is decided by multipart boundary / tool.ContentType
// / backend defaults; Authorization is owned by auth.InjectAuth. Allowing a
// tool param to set either one creates silent security and transport bugs.
var reservedHeaderParams = map[string]struct{}{
	"content-type":  {},
	"authorization": {},
}

// applyHeaderParams sets HTTP headers for every tool parameter declared with
// `in: header`. Caller-supplied values take precedence over parameter defaults;
// missing-and-no-default means the header is not emitted. Required params
// without a value return an error so the caller sees a clean 4xx-style failure
// instead of the upstream returning an opaque 400 for a silently dropped
// required header (e.g. Places API's X-Goog-FieldMask).
//
// This runs AFTER backend.defaults.headers (so per-tool header params can
// override a generic default like Accept) and BEFORE Content-Type resolution
// and auth injection (which are reasserted on the request anyway). Param names
// matching reservedHeaderParams are skipped case-insensitively.
func (a *RESTAdapter) applyHeaderParams(req *http.Request, tool *dadl.ToolDef, params map[string]any) error {
	for name, def := range tool.Params {
		if def.In != paramInHeader {
			continue
		}
		if _, reserved := reservedHeaderParams[strings.ToLower(name)]; reserved {
			continue
		}
		val, ok := params[name]
		if !ok || val == nil {
			if def.Default != nil {
				val = def.Default
			} else if def.Required {
				return fmt.Errorf("missing required header parameter %q", name)
			} else {
				continue
			}
		}
		str := formatScalarParam(val)
		if str == "" {
			if def.Required {
				return fmt.Errorf("header parameter %q cannot be empty", name)
			}
			continue
		}
		req.Header.Set(name, str)
	}
	return nil
}

// buildFormEncoded encodes body params as application/x-www-form-urlencoded.
// Nested objects are flattened using bracket notation (e.g. recurring[interval]=month),
// which is required by APIs like Stripe that use PHP-style form encoding.
// Arrays are encoded as key[0]=val&key[1]=val.
func (a *RESTAdapter) buildFormEncoded(body map[string]any) string {
	vals := url.Values{}
	flattenFormValues(vals, "", body)
	return vals.Encode()
}

// flattenFormValues recursively flattens a nested map into url.Values using bracket notation.
func flattenFormValues(vals url.Values, prefix string, v any) {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			key := k
			if prefix != "" {
				key = prefix + "[" + k + "]"
			}
			flattenFormValues(vals, key, child)
		}
	case []any:
		for i, child := range val {
			key := fmt.Sprintf("%s[%d]", prefix, i)
			flattenFormValues(vals, key, child)
		}
	case nil:
		// skip nil values
	default:
		vals.Set(prefix, formatScalarParam(val))
	}
}

// hasFileParams returns true if the tool has any parameters with type "file".
func (a *RESTAdapter) hasFileParams(tool *dadl.ToolDef) bool {
	for _, def := range tool.Params {
		if def.Type == paramTypeFile {
			return true
		}
	}
	return false
}

// buildMultipartBody creates a multipart/form-data request body with file uploads.
// File params are attached as file parts: type file_url is fetched from the
// caller-provided URL (DADL spec §6.2.1), the legacy type "file" is read from
// the local allowed upload directory. Non-file body params are added as form
// fields, falling back to their declared default when omitted (matching
// buildBody). Returns the body reader and the Content-Type header (with boundary).
//
// maxBody bounds each file part as it is read and the assembled body as a
// whole — several parts each under the limit can still exceed it together,
// and the whole body is what actually goes on the wire. The body is in memory
// until the call has ended: the files are opened first, and read once there
// is room for them (see filesInFlight).
func (a *RESTAdapter) buildMultipartBody(ctx context.Context, tool *dadl.ToolDef, params map[string]any, maxBody int64) (io.Reader, string, error) {
	fields := map[string]string{}
	files := map[string]*fetchedFile{}
	defer func() {
		for _, file := range files {
			_ = file.Body.Close()
		}
	}()
	var size int64
	for _, name := range slices.Sorted(maps.Keys(tool.Params)) {
		def := tool.Params[name]
		if def.In != paramInBody {
			continue
		}
		val, ok := params[name]
		if !ok {
			val = def.Default
		}
		if val == nil {
			// Multipart has no null representation — an explicit nil means
			// "omit the field" here, unlike the JSON body path.
			continue
		}
		if def.Type != dadl.ParamTypeFileURL && def.Type != paramTypeFile {
			fields[name] = formatScalarParam(val)
			size += int64(len(fields[name]))
			continue
		}
		file, err := a.openFilePart(ctx, name, def.Type, val, maxBody)
		if err != nil {
			return nil, "", err
		}
		files[name] = file
		if file.Size < 0 {
			size += maxBody // not known before it is read
		} else {
			size += file.Size
		}
	}
	began := time.Now()
	if err := takeFilesRoom(ctx, min(size, maxBody)); err != nil {
		return nil, "", err
	}
	waited := time.Since(began)

	buf := &boundedBuffer{max: maxBody}
	writer := multipart.NewWriter(buf)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if err := writer.WriteField(name, fields[name]); err != nil {
			return nil, "", fmt.Errorf("write field %q: %w", name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		file := files[name]
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", multipart.FileContentDisposition(name, file.Filename))
		h.Set("Content-Type", file.ContentType)
		part, err := writer.CreatePart(h)
		if err != nil {
			return nil, "", fmt.Errorf("create multipart part for %q: %w", name, err)
		}
		if file.Size > 0 && file.Size <= maxBody {
			buf.Grow(int(file.Size) + multipartOverhead)
		}
		if _, err := io.Copy(part, file.Body); err != nil {
			if waited > time.Second {
				// The host of the file may have closed the connection meanwhile.
				err = fmt.Errorf("%w (the call had waited %s before for other calls that send files)", err, waited.Round(time.Second))
			}
			return nil, "", fmt.Errorf("copy file for parameter %q: %w", name, err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, "", fmt.Errorf("close multipart writer: %w", err)
	}
	return &buf.Buffer, writer.FormDataContentType(), nil
}

// multipartOverhead is room for the lines around the last part, so that the
// buffer does not double its size for them.
const multipartOverhead = 4096

// openFilePart opens the file of a multipart parameter without reading it.
func (a *RESTAdapter) openFilePart(ctx context.Context, name, paramType string, val any, maxBody int64) (*fetchedFile, error) {
	source, ok := val.(string)
	if !ok {
		return nil, fmt.Errorf("file parameter %q: expected a string, got %T", name, val)
	}
	if paramType == dadl.ParamTypeFileURL {
		return a.fetchFileURL(ctx, name, source, maxBody)
	}
	cleanPath, err := a.validateUploadPath(name, source)
	if err != nil {
		return nil, err
	}
	file, err := openLocalFile(name, cleanPath, maxBody)
	if err != nil {
		return nil, err
	}
	file.ContentType = contentTypeOctetStream
	return file, nil
}

// boundedBuffer is a buffer for a request body that takes at most max bytes.
type boundedBuffer struct {
	bytes.Buffer
	max int64
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if err := checkBodySize(int64(b.Len()+len(p)), b.max); err != nil {
		return 0, err
	}
	return b.Buffer.Write(p)
}

func (a *RESTAdapter) effectiveErrorConfig(tool *dadl.ToolDef) *dadl.ErrorConfig {
	if tool.Errors != nil {
		return tool.Errors
	}
	return a.spec.Backend.Defaults.Errors
}

// retryStrategyFor returns the strategy under which a retryable response is
// answered with another request, and false when the request is not sent
// again. A declared errors.retry_strategy always applies. Without one, a
// status in errors.retry_on is not retried, while a not-ready status is: a
// tool that declares not_ready_on asks for the request to be repeated, so
// the Retryer's defaults stand in (three retries, exponential backoff
// starting at one second).
func retryStrategyFor(errConfig *dadl.ErrorConfig, notReady bool) (dadl.RetryStrategyConfig, bool) {
	if errConfig != nil && errConfig.RetryStrategy != nil {
		return *errConfig.RetryStrategy, true
	}
	return dadl.RetryStrategyConfig{}, notReady
}

// apiErrorResult builds the error ToolResult for a failed call. When the
// error is a dadl.APIError, its §8.2 fields travel in the metadata so
// downstream consumers can branch on the semantic code without re-parsing
// the text form.
func (a *RESTAdapter) apiErrorResult(err error) *ToolResult {
	return errorToolResult(err)
}

// errorToolResult builds the error ToolResult for err, carrying the §8.2
// fields of a dadl.APIError in the metadata. Every adapter uses it: the MCP
// adapter raises the same parameter errors as the REST adapter, and they
// must look the same to the caller.
func errorToolResult(err error) *ToolResult {
	result := &ToolResult{
		Content:      []any{textContent(fmt.Sprintf("Error: %s", err))},
		IsError:      true,
		FailureClass: ErrorClass(err),
	}
	var apiErr *dadl.APIError
	if errors.As(err, &apiErr) {
		result.Metadata = map[string]any{
			metadataKeyErrorCode:    apiErr.Code,
			metadataKeyStatusCode:   apiErr.HTTPStatus,
			metadataKeyErrorMessage: apiErr.Message,
		}
		if apiErr.ProviderCode != "" {
			result.Metadata[metadataKeyProviderCode] = apiErr.ProviderCode
		}
		if apiErr.Retryable {
			result.Metadata[metadataKeyRetryable] = true
		}
		return result
	}
	// No answer of the API: a deadline that passed, for one, while the call
	// waited to send the request again.
	return withFailureCode(result, err)
}

// notRetryable returns err with the Retryable flag of its dadl.APIError
// cleared, for a call the provider may already have carried out: the status
// says "temporary", but sending the request again could do the work twice.
func notRetryable(err error) error {
	var apiErr *dadl.APIError
	if !errors.As(err, &apiErr) || !apiErr.Retryable {
		return err
	}
	once := *apiErr
	once.Retryable = false
	return &once
}

// paramErrorResult builds the error ToolResult for a call rejected by
// parameter validation, logging it at warn level. The rejection carries the
// §8.2 metadata of a 400 — dadl.ParamError unwraps to an invalid_input
// APIError — so a composite that catches it branches on e.code exactly as it
// would for a 400 the API itself returned, and no backend request is made.
func (a *RESTAdapter) paramErrorResult(ctx context.Context, toolName string, err error) *ToolResult {
	a.logger.WarnContext(ctx, "tool call rejected: parameters do not match the DADL declaration",
		"backend", a.spec.Backend.Name,
		"tool", toolName,
		"error", err,
	)
	result := a.apiErrorResult(err)
	result.notSent = true
	return result
}

// apiErrorResultNote builds the error ToolResult like apiErrorResult, with
// an explanatory note appended to the text form (e.g. why an automatic
// retry was suppressed).
func (a *RESTAdapter) apiErrorResultNote(err error, note string) *ToolResult {
	result := a.apiErrorResult(err)
	result.Content = []any{textContent(fmt.Sprintf("Error: %s — %s", err, note))}
	return result
}

// childFailure is the error a script gets for an api.* call of a composite
// that ended with an error result.
func childFailure(toolName string, result *ToolResult) error {
	class := ResultClass(result)
	// Surface the §8.2 structured error so the sandbox can expose
	// e.code / e.http_status / e.provider_code to composite code.
	if apiErr := apiErrorFromMetadata(result); apiErr != nil {
		return toolerr.WithClass(class, apiErr)
	}
	// No API answer behind the result: keep the code it carries (timeout, or
	// none).
	failure := ToolErrorOf(result)
	failure.Message = fmt.Sprintf("tool %s returned error: %v", toolName, result.Content)
	return toolerr.WithClass(class, failure)
}

// apiErrorFromMetadata reconstructs the structured §8.2 error from an
// IsError ToolResult, or nil when the result carries no semantic code or
// only a code.
func apiErrorFromMetadata(result *ToolResult) *dadl.APIError {
	if result == nil || result.Metadata == nil {
		return nil
	}
	code, _ := result.Metadata[metadataKeyErrorCode].(string)
	if code == "" {
		return nil
	}
	status, _ := result.Metadata[metadataKeyStatusCode].(int)
	msg, _ := result.Metadata[metadataKeyErrorMessage].(string)
	if status == 0 && msg == "" {
		// A code alone, such as timeout: no answer of an API stands behind
		// the result, so there is no API error to rebuild.
		return nil
	}
	provider, _ := result.Metadata[metadataKeyProviderCode].(string)
	retryable, _ := result.Metadata[metadataKeyRetryable].(bool)
	return &dadl.APIError{Code: code, HTTPStatus: status, Message: msg, ProviderCode: provider, Retryable: retryable}
}

func (a *RESTAdapter) effectivePaginationConfig(tool *dadl.ToolDef) *dadl.PaginationConfig {
	// Check if tool explicitly disables pagination
	if tool.Pagination != nil {
		if s, ok := tool.Pagination.(string); ok && s == "none" {
			return nil
		}
	}
	return a.spec.Backend.Defaults.Pagination
}

func (a *RESTAdapter) effectiveResponseConfig(tool *dadl.ToolDef) *dadl.ResponseConfig {
	if tool.Response != nil {
		return tool.Response
	}
	return a.spec.Backend.Defaults.Response
}

// xmlOptions returns the XML settings of the tool's answers and whether
// they are XML (response.format: xml, see dadl.EffectiveXMLOptions).
func (a *RESTAdapter) xmlOptions(tool *dadl.ToolDef) (dadl.XMLOptions, bool) {
	return dadl.EffectiveXMLOptions(tool.Response, a.spec.Backend.Defaults.Response)
}

// redactEchoed replaces, in an answer to a request of tool, the credentials
// of the request that the answer quotes (see
// dadl.RestAuth.RedactEchoedCredentials). When the tool's answers or error
// answers are read as XML, the converted answer is searched too (see
// dadl.RestAuth.RedactEchoedCredentialsXML), since the conversion decodes
// forms of a credential the search of the answer as sent cannot see. An
// answer the search replaces by its converted form gets the tool's
// response.redact at once (see redactConverted).
func (a *RESTAdapter) redactEchoed(tool *dadl.ToolDef, resp *http.Response, body []byte) []byte {
	body, _ = a.redactEchoedXML(tool, resp, body)
	return body
}

// redactEchoedXML is redactEchoed that also returns the error of the
// conversion when an answer read as XML was searched for a credential and
// could not be converted (see readStreamErrorBody).
func (a *RESTAdapter) redactEchoedXML(tool *dadl.ToolDef, resp *http.Response, body []byte) ([]byte, error) {
	opts, isXML := a.xmlOptions(tool)
	if !isXML {
		if cfg := a.effectiveErrorConfig(tool); cfg != nil {
			opts, isXML = dadl.ErrorXMLOptions(cfg, tool.Response, a.spec.Backend.Defaults.Response)
		}
	}
	if !isXML {
		return a.auth.RedactEchoedCredentials(resp, body), nil
	}
	body, replaced, err := a.auth.RedactEchoedCredentialsXML(resp, body, opts)
	if replaced {
		body = a.redactConverted(tool, body)
	}
	return body, err
}

// redactConverted applies the response.redact of tool to body, an error
// answer that dadl.RestAuth.RedactEchoedCredentialsXML replaced by its
// converted form. The error text of the call or the errors paths may quote
// such an answer, and what the tool redacts in its results must not show
// there either. The paths apply by the rules of an XML tool, as finishResult
// applies them (dadl.RedactXMLResult), so that they match however often an
// element occurs. On a tool with result_path or transform the paths name
// positions in the shaped result, not in the answer; such an answer, and
// one the paths cannot be applied to, is replaced by the placeholder whole.
func (a *RESTAdapter) redactConverted(tool *dadl.ToolDef, body []byte) []byte {
	paths := a.effectiveRedactPaths(tool)
	if len(paths) == 0 {
		return body
	}
	if rc := a.effectiveResponseConfig(tool); rc != nil && (rc.ResultPath != "" || rc.Transform != "") {
		return []byte(dadl.RedactedPlaceholder)
	}
	redacted, err := dadl.RedactXMLResult(body, paths)
	if err != nil {
		return []byte(dadl.RedactedPlaceholder)
	}
	return redacted
}

// toolErrorMapper returns the mapper for the error answers of tool under
// its effective error config cfg. It reads them as XML where the DADL says
// so (see dadl.ErrorXMLOptions), so that message_path and code_path apply
// to an XML error answer.
func (a *RESTAdapter) toolErrorMapper(tool *dadl.ToolDef, cfg *dadl.ErrorConfig) *dadl.ErrorMapper {
	mapper := dadl.NewErrorMapper(*cfg)
	if opts, ok := dadl.ErrorXMLOptions(cfg, tool.Response, a.spec.Backend.Defaults.Response); ok {
		mapper.ReadXML(opts)
	}
	return mapper
}

// effectiveRedactPaths merges redact lists additively across defaults and
// tool level (DADL spec §9.3): unlike the rest of the response config — where
// a tool-level block replaces the defaults wholesale — a tool can extend the
// default redactions but never remove them. Duplicates are dropped.
func (a *RESTAdapter) effectiveRedactPaths(tool *dadl.ToolDef) []string {
	var paths []string
	seen := make(map[string]bool)
	add := func(rc *dadl.ResponseConfig) {
		if rc == nil {
			return
		}
		for _, p := range rc.Redact {
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	add(a.spec.Backend.Defaults.Response)
	add(tool.Response)
	return paths
}

// isBinaryResponse reports whether the response config routes the body
// through the binary handler — either the explicit binary flag (DADL spec
// §6.3) or a file_url response type (§6.2.2).
func isBinaryResponse(rc *dadl.ResponseConfig) bool {
	return rc != nil && (rc.Binary || rc.IsFileURL())
}

// effectiveBlobTTL returns the per-tool response TTL when declared
// (response.ttl, DADL spec §6.2.2), falling back to the adapter-wide blob TTL.
func (a *RESTAdapter) effectiveBlobTTL(rc *dadl.ResponseConfig) time.Duration {
	if ttl := rc.FileURLTTL(); ttl > 0 {
		return ttl
	}
	return a.blobTTL
}

// handleBinaryResponse processes a binary backend response by either uploading
// to the file broker (if configured) or encoding as a base64 data URL.
func (a *RESTAdapter) handleBinaryResponse(ctx context.Context, toolName string, resp *http.Response, body []byte, respConfig *dadl.ResponseConfig) (*ToolResult, error) {
	// Determine content type: HTTP response header takes precedence, DADL config as fallback
	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = respConfig.ContentType
	}
	if contentType == "" {
		contentType = contentTypeOctetStream
	}

	sizeBytes := int64(len(body))

	a.logger.InfoContext(ctx, "binary response detected",
		"content_type", contentType,
		"size_bytes", sizeBytes,
	)

	metadata := map[string]any{
		metadataKeyBackend:    a.spec.Backend.Name,
		metadataKeyTransport:  transportTypeREST,
		metadataKeyStatusCode: resp.StatusCode,
		"binary":              true,
	}

	// An empty body (e.g. HTTP 204, or Tika /unpack on a document without
	// embedded files) stores nothing — a download URL to a zero-byte blob
	// would only confuse the caller.
	if sizeBytes == 0 {
		resultJSON, _ := json.Marshal(map[string]any{
			fileKeyURL:       nil,
			fileKeySizeBytes: 0,
			"note":           "backend returned an empty body — no file stored",
		})
		return &ToolResult{
			Content:  []any{textContent(string(resultJSON))},
			Metadata: metadata,
		}, nil
	}

	// Try file broker first
	if a.fileBroker != nil {
		filename := filenameFromHeaders(resp, contentType)
		ttl := a.effectiveBlobTTL(respConfig)

		result, err := a.fileBroker.Upload(ctx, filename, contentType, bytes.NewReader(body), ttl)
		if err != nil {
			a.logger.WarnContext(ctx, "file broker upload failed, falling back to disk",
				"backend", a.spec.Backend.Name,
				"tool", toolName,
				"error", err,
			)
			// Fall through to base64
		} else {
			resultJSON, _ := json.Marshal(map[string]any{
				fileKeyID:          result.FileID,
				fileKeyURL:         result.URL,
				fileKeyExpires:     result.Expires.Format(time.RFC3339),
				fileKeyContentType: contentType,
				fileKeySizeBytes:   sizeBytes,
			})
			return &ToolResult{
				Content:  []any{textContent(string(resultJSON))},
				Metadata: metadata,
			}, nil
		}
	}

	// Fallback: embedded blob store
	if a.blobStore != nil {
		ttl := a.effectiveBlobTTL(respConfig)
		// The response counts against the quota of the user who made the
		// call, like a file that user uploaded.
		var owner string
		if uc := userctx.FromContext(ctx); uc != nil {
			owner = uc.UserID
		}
		blobID, _, err := a.blobStore.PutOwned(bytes.NewReader(body), contentType, "", owner, ttl)
		if err != nil {
			return &ToolResult{
				Content: []any{textContent(fmt.Sprintf("Error: failed to store binary response: %s", err))},
				IsError: true,
			}, nil
		}

		blobURL := a.blobStore.URL(blobID)
		a.logger.InfoContext(ctx, "binary response stored as blob",
			"blob_id", blob.LogID(blobID),
			"size_bytes", sizeBytes,
		)

		expires := time.Now().Add(ttl)
		resultJSON, _ := json.Marshal(map[string]any{
			fileKeyURL:         blobURL,
			fileKeyContentType: contentType,
			fileKeySizeBytes:   sizeBytes,
			fileKeyExpires:     expires.Format(time.RFC3339),
		})
		return &ToolResult{
			Content:  []any{textContent(string(resultJSON))},
			Metadata: metadata,
		}, nil
	}

	return &ToolResult{
		Content: []any{textContent(fmt.Sprintf("Error: binary response (%d bytes, %s) cannot be returned inline. Configure a blob store or file broker.", sizeBytes, contentType))},
		IsError: true,
	}, nil
}

// executeStreamingBinary handles streaming binary responses by piping the HTTP
// response body directly to the file broker without buffering in memory.
func (a *RESTAdapter) executeStreamingBinary(ctx context.Context, tool *dadl.ToolDef, params map[string]any, respConfig *dadl.ResponseConfig) (*ToolResult, error) {
	idemKey := ""
	if tool.Idempotency != nil {
		var err error
		idemKey, err = dadl.NewIdempotencyKey(tool.Idempotency)
		if err != nil {
			return nil, fmt.Errorf("streaming binary request: %w", err)
		}
	}
	resp, err := a.doRequestRaw(ctx, tool, params, idemKey)
	if err != nil {
		return nil, fmt.Errorf("streaming binary request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Only a 2xx body is the file: a 3xx the client did not follow is no
	// more the API's answer than a 4xx or 5xx.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Redact before statusErrorResult cuts the body, so a quoted
		// credential that crosses the cut is replaced whole and not
		// returned in part. readStreamErrorBody searches the answer the
		// way doRequest does for a buffered call, the converted form of
		// an XML error answer included.
		body := a.readStreamErrorBody(tool, resp, errorBodyRedactLimit)
		return a.statusErrorResult(tool, resp.StatusCode, body), nil
	}

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = respConfig.ContentType
	}
	if contentType == "" {
		contentType = contentTypeOctetStream
	}

	filename := filenameFromHeaders(resp, contentType)
	ttl := a.effectiveBlobTTL(respConfig)

	// Limit streaming size to prevent unbounded memory/disk usage (H-5).
	limited := io.LimitReader(resp.Body, maxStreamingBytes)
	counter := &byteCounter{Reader: limited}

	a.logger.InfoContext(ctx, "streaming binary response to file broker",
		"content_type", contentType,
	)

	result, err := a.fileBroker.Upload(ctx, filename, contentType, counter, ttl)
	if err != nil {
		return nil, fmt.Errorf("file broker streaming upload: %w", err)
	}

	a.logger.InfoContext(ctx, "binary response detected",
		"content_type", contentType,
		"size_bytes", counter.N,
	)

	resultJSON, _ := json.Marshal(map[string]any{
		fileKeyID:          result.FileID,
		fileKeyURL:         result.URL,
		fileKeyExpires:     result.Expires.Format(time.RFC3339),
		fileKeyContentType: contentType,
		fileKeySizeBytes:   counter.N,
	})
	return &ToolResult{
		Content: []any{textContent(string(resultJSON))},
		Metadata: map[string]any{
			metadataKeyBackend:    a.spec.Backend.Name,
			metadataKeyTransport:  transportTypeREST,
			metadataKeyStatusCode: resp.StatusCode,
			"binary":              true,
			"streaming":           true,
		},
	}, nil
}

// doRequestRaw performs the HTTP request but returns the raw response without
// reading the body. The caller is responsible for closing resp.Body. idemKey
// follows the doRequest contract (spec §6.6).
func (a *RESTAdapter) doRequestRaw(ctx context.Context, tool *dadl.ToolDef, params map[string]any, idemKey string) (*http.Response, error) {
	req, err := a.buildHTTPRequest(ctx, tool, params, idemKey)
	if err != nil {
		return nil, withClass(err, toolerr.ClassSchema)
	}

	a.logger.DebugContext(ctx, "REST streaming request",
		"backend", a.spec.Backend.Name,
		"method", req.Method,
		"url", a.loggableURL(req.URL),
	)

	resp, err := a.streamingHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http request: %w", withClass(redactTransportError(err), toolerr.ClassConnection))
	}
	return resp, nil
}

// readStreamErrorBody reads at most limit bytes of resp, the error answer
// to a streamed call of tool, and replaces the credentials of the request
// it quotes, as doRequest does for a buffered call (see redactEchoed). When
// the tool's error answers are read as XML, an answer longer than limit, or
// one whose read breaks off, is not read whole and cannot be converted, so
// a credential it quotes in a form only the conversion decodes cannot be
// found in it; when one is searched for, streamErrorBodyCut takes the place
// of such an answer.
func (a *RESTAdapter) readStreamErrorBody(tool *dadl.ToolDef, resp *http.Response, limit int64) []byte {
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	cut := readErr != nil || int64(len(body)) > limit
	if int64(len(body)) > limit {
		body = body[:limit]
	}
	body, err := a.redactEchoedXML(tool, resp, body)
	if cut && err != nil {
		return []byte(streamErrorBodyCut)
	}
	return body
}

// The error text of a failed call quotes at most errorBodyLimit bytes of the
// API's answer. The response.redact paths of a tool are applied to an answer
// of at most errorBodyRedactLimit bytes: parsing JSON costs many times its
// size in memory, the answer of a binary tool may be as large as
// maxStreamingBytes, and the quote keeps only its first few KiB. A streamed
// call reads errorBodyRedactLimit bytes of the answer, so that credentials
// it quotes are redacted before it is cut.
const (
	errorBodyLimit       = 4096
	errorBodyRedactLimit = 64 << 10
)

// errorBodyWithheld stands in the error text for an answer whose body is not
// quoted (see errorBodyText).
const errorBodyWithheld = "(body not shown: the response.redact of the tool cannot be applied to it)"

// statusErrorResult builds the error result of a call answered with a status
// outside 2xx when no errors block maps it (a tool without one, and a
// streamed binary call, which does not read the body as an error message):
// the §8.2 default semantic code and the status, in the text and in the
// metadata, so that error-handling code can branch on them, and as much of
// the body as errorBodyText quotes, in the text and as the API's message.
func (a *RESTAdapter) statusErrorResult(tool *dadl.ToolDef, status int, body []byte) *ToolResult {
	code := dadl.DefaultSemanticCode(status)
	quoted := a.errorBodyText(tool, body)
	return &ToolResult{
		Content: []any{textContent(fmt.Sprintf("[%s] HTTP %d: %s", code, status, quoted))},
		IsError: true,
		// What is quoted of the body is the API's message: a composite that
		// calls the tool gets it as the message of the error it catches.
		Metadata: map[string]any{
			metadataKeyErrorCode:    code,
			metadataKeyStatusCode:   status,
			metadataKeyErrorMessage: quoted,
		},
	}
}

// errorBodyText returns what the error text of a failed call quotes of the
// body of the API's answer. The body is no result, so the response pipeline
// does not shape it, but response.redact still holds for it (DADL spec §9.3:
// nothing unredacted becomes visible): on a tool that declares it, the redact
// paths are applied to the body as it came, and the body is left out when
// they cannot be. That is the case when it is not JSON, when the tool has a
// result_path or transform, since the paths then name positions in the
// shaped result and not in the body, and when the body is larger than
// errorBodyRedactLimit, which it is not worth the memory to parse. The body
// is cut to errorBodyLimit bytes after the redaction, so that a replaced
// value is not split, and so that a large body, such as that of a binary
// tool, does not fill the error text.
func (a *RESTAdapter) errorBodyText(tool *dadl.ToolDef, body []byte) string {
	if len(bytes.TrimSpace(body)) == 0 {
		return ""
	}
	if paths := a.effectiveRedactPaths(tool); len(paths) > 0 {
		if rc := a.effectiveResponseConfig(tool); rc != nil && (rc.ResultPath != "" || rc.Transform != "") {
			return errorBodyWithheld
		}
		if len(body) > errorBodyRedactLimit {
			return errorBodyWithheld
		}
		redacted, err := dadl.RedactResult(body, paths)
		if err != nil {
			return errorBodyWithheld
		}
		body = redacted
	}
	if len(body) <= errorBodyLimit {
		return string(body)
	}
	// Cut before the character that crosses the limit. Its first byte is
	// at most utf8.UTFMax-1 bytes back; a body without one there is no
	// UTF-8 text and is cut at the limit.
	cut := errorBodyLimit
	for cut > errorBodyLimit-(utf8.UTFMax-1) && !utf8.RuneStart(body[cut]) {
		cut--
	}
	if !utf8.RuneStart(body[cut]) {
		cut = errorBodyLimit
	}
	return string(body[:cut]) + "... (truncated)"
}

// streamErrorBodyCut stands for an error answer of a streamed call that was
// not read whole, because it is longer than ToolMesh reads of it or its
// read broke off, and that could not be converted when it was searched for
// a credential (see readStreamErrorBody). That holds for any such answer of
// a tool whose error answers are read as XML, whatever its format.
const streamErrorBodyCut = "(body not shown: the error answer was not read whole, so it could not be searched for the credentials it may quote)"

// byteCounter wraps an io.Reader and counts bytes read through it.
type byteCounter struct {
	Reader io.Reader
	N      int64
}

func (c *byteCounter) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.N += int64(n)
	return n, err
}

func (a *RESTAdapter) paginateResults(ctx context.Context, tool *dadl.ToolDef, params map[string]any, firstResp *http.Response, firstBody []byte, config *dadl.PaginationConfig) ([]byte, error) {
	paginator := dadl.NewPaginator(*config)

	// The paginator reads and advances the scalar query params (page,
	// offset, limit, cursor), and its result replaces the call's values on
	// the next page. An array or nil value stays out of it, so every page
	// takes that value from params as the first page did: as text an array
	// would go out as one wrong value, and nil as "<nil>".
	currentParams := make(map[string]string)
	for name, def := range tool.Params {
		if def.In != paramInQuery {
			continue
		}
		if val, ok := params[name]; ok && val != nil && !isListValue(val) {
			currentParams[name] = formatScalarParam(val)
		}
	}

	// Collect all results
	var allResults []json.RawMessage
	if err := collectPageResults(firstBody, &allResults); err != nil {
		return firstBody, nil // not an array, return as-is
	}

	maxPages := config.MaxPages
	if maxPages == 0 {
		maxPages = 20
	}
	// M-15: Hard upper limit on pagination to prevent excessive requests.
	const hardMaxPages = 50
	if maxPages > hardMaxPages {
		maxPages = hardMaxPages
	}

	for page := 1; page < maxPages; page++ {
		nextParams := paginator.NextPageParams(firstResp.StatusCode, firstResp.Header, firstBody, currentParams)
		if nextParams == nil {
			break
		}

		// Apply next page params
		nextToolParams := make(map[string]any, len(params))
		for k, v := range params {
			nextToolParams[k] = v
		}
		for k, v := range nextParams {
			if k == "_url" {
				continue // link_header special case — not implemented for full URL override yet
			}
			nextToolParams[k] = v
		}

		// Each page fetch is a distinct request: it must not replay the
		// previous page's idempotency key (spec §6.6 — distinct calls get
		// distinct keys), or the API would dedupe page N to page 1.
		pageKey := ""
		if tool.Idempotency != nil {
			key, keyErr := dadl.NewIdempotencyKey(tool.Idempotency)
			if keyErr != nil {
				return marshallResults(allResults), fmt.Errorf("pagination page %d: %w", page+1, keyErr)
			}
			pageKey = key
		}
		resp, body, err := a.doRequest(ctx, tool, nextToolParams, pageKey) //nolint:bodyclose // closed inside doRequest
		if err != nil {
			return marshallResults(allResults), fmt.Errorf("pagination page %d: %w", page+1, err)
		}

		// Only a 2xx page belongs to the result: the body of a 3xx the
		// client did not follow is no more a page than that of a 4xx.
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			break
		}

		if err := collectPageResults(body, &allResults); err != nil {
			break
		}

		firstResp = resp
		firstBody = body
		currentParams = nextParams
	}

	return marshallResults(allResults), nil
}

func collectPageResults(body []byte, results *[]json.RawMessage) error {
	var arr []json.RawMessage
	if err := json.Unmarshal(body, &arr); err != nil {
		return err
	}
	*results = append(*results, arr...)
	return nil
}

func marshallResults(results []json.RawMessage) []byte {
	data, err := json.Marshal(results)
	if err != nil {
		return []byte("[]")
	}
	return data
}

// transformResponse runs the tool's response pipeline over body: the
// conversion of an XML answer to JSON (response.format: xml), result_path,
// then transform. It returns the shaped body, or the body as far as the
// pipeline got together with the error that stopped it; an XML answer that
// cannot be converted is returned as the API sent it.
//
// Two kinds of failure are told apart. An expression that cannot be parsed
// or compiled is a *dadl.ExpressionError: a defect of the DADL that fails on
// every response, which the caller turns into an error result. Every other
// failure depends on the response, and the caller passes the body on as it
// is: DADLs rely on that. A backend-wide result_path such as "$.results"
// unwraps the lists of an API and leaves its single objects, which have no
// such field, as they are; a backend-wide transform meets the plain text of
// an endpoint that does not answer in JSON. Neither response is damaged,
// only shaped differently from what the pipeline expected; an API that
// answers an empty list with null is another such case.
//
// An empty body passes through without the pipeline and without an error:
// there is nothing to shape, and a write answered without content is not a
// failure.
func (a *RESTAdapter) transformResponse(tool *dadl.ToolDef, body []byte) ([]byte, error) {
	respConfig := tool.Response
	if respConfig == nil {
		respConfig = a.spec.Backend.Defaults.Response
	}
	if respConfig == nil || len(bytes.TrimSpace(body)) == 0 {
		return body, nil
	}

	// An API that answers in XML: convert first, so that the rest of the
	// pipeline, and redact after it, read JSON. result_path then reaches
	// the same elements however often one occurs (see
	// dadl.ExtractXMLResult).
	extract := dadl.ExtractResult
	if opts, isXML := a.xmlOptions(tool); isXML {
		converted, err := dadl.XMLToJSON(body, opts)
		if err != nil {
			return body, fmt.Errorf("convert XML answer: %w", err)
		}
		body = converted
		extract = dadl.ExtractXMLResult
	}

	// Extract via result_path
	if respConfig.ResultPath != "" {
		extracted, err := extract(body, respConfig.ResultPath)
		if err != nil {
			return body, fmt.Errorf("extract result_path: %w", err)
		}
		body = extracted
	}

	// Apply jq transform
	if respConfig.Transform != "" {
		transformed, err := dadl.ApplyTransform(body, respConfig.Transform)
		if err != nil {
			return body, fmt.Errorf("apply transform: %w", err)
		}
		body = transformed
	}

	return body, nil
}

// invalidTransformResult builds the error result of a call whose tool has a
// result_path or transform that cannot be parsed or compiled. The request
// was carried out, so the message says so: a caller must not repeat a write
// because its result could not be shaped.
func (a *RESTAdapter) invalidTransformResult(ctx context.Context, toolName string, status int, exprErr *dadl.ExpressionError) *ToolResult {
	a.logger.ErrorContext(ctx, "response pipeline of the tool is invalid, failing the call",
		"backend", a.spec.Backend.Name,
		"tool", toolName,
		"field", exprErr.Field,
		"error", exprErr.Err,
	)
	return a.apiErrorResult(&dadl.APIError{
		Code:       dadl.ErrCodeInvalidTransform,
		HTTPStatus: status,
		Message: fmt.Sprintf("the API answered, but in the DADL of backend %q the response.%s of tool %q cannot run, so the result the tool declares cannot be produced (%v). The request itself was carried out; do not repeat a write because of this error. The DADL needs fixing.",
			a.spec.Backend.Name, exprErr.Field, toolName, exprErr.Err),
	})
}

// logInvalidResponseExpressions reports, when a DADL is loaded, every
// response.result_path and response.transform that cannot be parsed or
// compiled. The backend still loads; calls of the tools concerned fail with
// dadl.ErrCodeInvalidTransform until the DADL is fixed.
func logInvalidResponseExpressions(spec *dadl.Spec, logger *slog.Logger) {
	report := func(scope string, rc *dadl.ResponseConfig) {
		if err := dadl.CheckResponseExpressions(rc); err != nil {
			logger.Error("invalid response expression in DADL; calls of the tools it applies to will fail until it is fixed",
				"backend", spec.Backend.Name,
				"scope", scope,
				"error", err,
			)
		}
	}
	report("defaults", spec.Backend.Defaults.Response)
	names := make([]string, 0, len(spec.Backend.Tools))
	for name := range spec.Backend.Tools {
		names = append(names, name)
	}
	sort.Strings(names) // deterministic log order
	for _, name := range names {
		report("tool "+name, spec.Backend.Tools[name].Response)
	}
}

// buildInputSchema generates a JSON Schema from the tool's ParamDef map.
//
// The schema closes with additionalProperties: false because the runtime
// rejects an undeclared argument (see dadl.ValidateParams). Advertising an
// open object while enforcing a closed one is the discrepancy that lets a
// caller believe an extra argument was accepted; a client that checks the
// schema now catches the mistake before the call is even sent.
func buildInputSchema(tool dadl.ToolDef) map[string]any {
	properties := make(map[string]any)
	var required []string

	// Sort param names for deterministic output
	names := make([]string, 0, len(tool.Params))
	for name := range tool.Params {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		def := tool.Params[name]
		prop := map[string]any{
			schemaKeyType: jsonSchemaType(def.Type),
		}
		properties[name] = prop

		if def.Required || def.In == paramInPath {
			required = append(required, name)
		}
	}

	schema := map[string]any{
		schemaKeyType:                 schemaTypeObject,
		schemaKeyProperties:           properties,
		schemaKeyAdditionalProperties: false,
	}
	if len(required) > 0 {
		schema[schemaKeyRequired] = required
	}
	return schema
}

func jsonSchemaType(t string) string {
	switch t {
	case schemaTypeInteger, schemaTypeNumber, schemaTypeBoolean, "array", schemaTypeObject:
		return t
	default:
		return schemaTypeString
	}
}

func textContent(text string) map[string]any {
	return map[string]any{
		schemaKeyType:   contentTypeText,
		contentTypeText: text,
	}
}

// executeComposite runs a composite tool in the goja sandbox.
// Each api.* call within the composite delegates to Execute for primitive tools.
func (a *RESTAdapter) executeComposite(ctx context.Context, name string, comp *dadl.CompositeDef, params map[string]any) (*ToolResult, error) {
	a.logger.InfoContext(ctx, "executing composite tool",
		"backend", a.spec.Backend.Name,
		"composite", name,
	)

	// Collect all primitive tool names for the sandbox api object
	toolNames := make([]string, 0, len(a.spec.Backend.Tools))
	for tn := range a.spec.Backend.Tools {
		toolNames = append(toolNames, tn)
	}

	// child delegates one api.* call to the RESTAdapter's own Execute,
	// converting ToolResult to a plain value for the sandbox.
	child := func(ctx context.Context, toolName string, toolParams map[string]any) (any, error) {
		// A child api.* call bypasses the top-level executor pipeline, so apply
		// the same authorization and pre-execution gate here, keyed on the
		// canonical "<backend>_<tool>" name. Fail closed: a missing guard or a
		// guard error aborts the child (and the composite).
		canonical := a.spec.Backend.Name + "_" + toolName
		// Check the arguments before the guard runs the pre-execution gate,
		// as the executor does for a direct call. The failure surfaces
		// exactly as the same check inside Execute would surface it.
		toolParams, err := a.ValidateToolParams(ctx, toolName, toolParams)
		if err != nil {
			return nil, childFailure(toolName, a.paramErrorResult(ctx, toolName, err))
		}
		ref := a.childGuard.Load()
		if ref == nil {
			return nil, fmt.Errorf("composite child call %s refused: no authorization guard installed", canonical)
		}
		// The guard sees the account the child call uses: the child inherits
		// the composite's, so a policy on accounts applies to it as well.
		if err := ref.guard.CheckChild(ctx, canonical, a.withContextAccount(ctx, toolParams)); err != nil {
			return nil, err
		}
		result, err := a.Execute(ctx, toolName, toolParams)
		if err != nil {
			return nil, err
		}
		if result.IsError {
			return nil, childFailure(toolName, result)
		}
		return extractToolResultContent(result), nil
	}

	// The sandbox throws a failed child call as a ToolError, so every
	// failure names the tool and the backend, and carries the trace ID of
	// the composite's own call, which the child belongs to.
	//
	// lastFailure is the class of the last child call that failed, and
	// lastMessage its message. The script runs in a process of its own, so
	// what it ends with is only a text: it ended with that failure when the
	// text holds the message.
	var (
		lastFailure toolerr.Class
		lastMessage string
	)
	executor := func(ctx context.Context, toolName string, toolParams map[string]any) (any, error) {
		value, err := child(ctx, toolName, toolParams)
		if err != nil {
			te := toolerr.From(err)
			lastFailure, lastMessage = ErrorClass(err), te.Message
			te.Tool = a.spec.Backend.Name + "_" + toolName
			te.Backend = a.spec.Backend.Name
			te.TraceID = toolerr.TraceID(ctx)
			return nil, te
		}
		return value, nil
	}

	result, err := composite.Execute(WithScriptBlobs(ctx, params), comp, name, toolNames, executor, params)
	if err != nil {
		a.logger.WarnContext(ctx, "composite execution failed",
			"backend", a.spec.Backend.Name,
			"composite", name,
			"error", err,
		)
		failed := withFailureCode(&ToolResult{
			Content: []any{textContent(fmt.Sprintf("Error: %s", err))},
			IsError: true,
			Metadata: map[string]any{
				"backend":          a.spec.Backend.Name,
				"transport":        "composite",
				metadataKeyConsole: result.ConsoleOutput,
				metadataKeyEvents:  result.AuditEvents,
			},
		}, err)
		if failed.FailureClass == "" && lastMessage != "" && strings.Contains(err.Error(), lastMessage) {
			failed.FailureClass = lastFailure
		}
		return failed, nil
	}

	// Marshal the result value to JSON for the MCP content block
	resultJSON, marshalErr := json.Marshal(result.Value)
	if marshalErr != nil {
		resultJSON = []byte(fmt.Sprintf("%v", result.Value))
	}

	return &ToolResult{
		Content: []any{textContent(string(resultJSON))},
		Metadata: map[string]any{
			"backend":          a.spec.Backend.Name,
			"transport":        "composite",
			metadataKeyConsole: result.ConsoleOutput,
			metadataKeyEvents:  result.AuditEvents,
		},
	}, nil
}

// extractToolResultContent converts a ToolResult into a value suitable for the JS sandbox.
// It extracts text content and tries to parse it as JSON.
func extractToolResultContent(result *ToolResult) any {
	if result == nil || len(result.Content) == 0 {
		return nil
	}
	for _, block := range result.Content {
		if m, ok := block.(map[string]any); ok {
			if text, ok := m["text"].(string); ok {
				var parsed any
				if err := json.Unmarshal([]byte(text), &parsed); err == nil {
					return parsed
				}
				return text
			}
		}
	}
	return nil
}

// buildCompositeInputSchema generates a JSON Schema from the composite's ParamDef map.
func buildCompositeInputSchema(comp dadl.CompositeDef) map[string]any {
	properties := make(map[string]any)
	var required []string

	names := make([]string, 0, len(comp.Params))
	for name := range comp.Params {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		def := comp.Params[name]
		prop := map[string]any{
			schemaKeyType: jsonSchemaType(def.Type),
		}
		if def.Default != nil {
			prop["default"] = def.Default
		}
		properties[name] = prop

		if def.Required {
			required = append(required, name)
		}
	}

	schema := map[string]any{
		schemaKeyType:                 schemaTypeObject,
		schemaKeyProperties:           properties,
		schemaKeyAdditionalProperties: false,
	}
	if len(required) > 0 {
		schema[schemaKeyRequired] = required
	}
	return schema
}
