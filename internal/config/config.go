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

// Package config provides environment-based configuration for ToolMesh.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// URL schemes accepted for operator-configured redirect targets.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// maxLoginFailureWindow caps TOOLMESH_LOGIN_FAILURE_WINDOW at 30 days. A
// lockout that long is almost certainly a value given in the wrong unit.
const maxLoginFailureWindow = 30 * 24 * 60 * 60

// Lifetimes of OAuth clients from Dynamic Client Registration, in seconds.
const (
	// defaultCodeMaxConcurrent bounds parallel execute_code runs.
	defaultCodeMaxConcurrent = 16
	// defaultCodeMemoryLimit is the memory, in MB, of one script run.
	defaultCodeMemoryLimit = 512
	// minCodeMemoryLimit is the smallest memory limit of a script run, in
	// MB: below it, the runtime alone comes close to the limit.
	minCodeMemoryLimit = 32
	// defaultDCRClientTTL keeps a client that never obtained a token for a day.
	defaultDCRClientTTL = 24 * 60 * 60
	// minDCRClientTTL leaves time for registration, login and code exchange.
	minDCRClientTTL = 10 * 60
	// defaultDCRClientIdleTTL keeps a client for 90 days after its last token.
	defaultDCRClientIdleTTL = 90 * 24 * 60 * 60
	// MinDCRClientIdleTTL is the lifetime of a refresh token: a client that
	// went before its refresh token could no longer sign in again.
	MinDCRClientIdleTTL = 7 * 24 * 60 * 60
)

// Authorization modes for AuthzMode / TOOLMESH_AUTHZ_MODE.
const (
	// AuthzModeEmbedded runs OpenFGA inside the ToolMesh process on a SQLite
	// file in the data directory. The default.
	AuthzModeEmbedded = "embedded"
	// AuthzModeExternal checks against a separately operated OpenFGA server
	// (OPENFGA_API_URL, OPENFGA_STORE_ID).
	AuthzModeExternal = "external"
	// AuthzModeDisabled lets every authenticated call through without an
	// authorization check. It must be set explicitly.
	AuthzModeDisabled = "disabled"
)

// Values of the deprecated OPENFGA_MODE, still accepted when
// TOOLMESH_AUTHZ_MODE is not set.
const (
	// OpenFGAModeBypass was the old default without authorization checks. It
	// now selects the embedded engine; an installation upgraded from it keeps
	// its behavior through the "open" preset.
	OpenFGAModeBypass = "bypass"
	// OpenFGAModeRestrict selects the external engine.
	OpenFGAModeRestrict = "restrict"
)

// Where AuthzMode was taken from (AuthzModeSource).
const (
	AuthzSourceEnv     = "TOOLMESH_AUTHZ_MODE"
	AuthzSourceLegacy  = "OPENFGA_MODE"
	AuthzSourceDefault = "default"
)

// Names of the settings that carry ToolMesh's own secrets. With a credential
// store that holds values outside the environment they come from the store
// (see ApplySecrets).
const (
	envAuthPassword       = "TOOLMESH_AUTH_PASSWORD" //nolint:gosec // the variable's name, not a credential
	envAPIKey             = "TOOLMESH_API_KEY"       //nolint:gosec // the variable's name, not a credential
	envRedisURL           = "REDIS_URL"
	envUserCredentialsKey = "TOOLMESH_USER_CREDENTIALS_KEY" //nolint:gosec // the variable's name, not a credential
	// envUserCredentialsKeyNext names the key to change to.
	envUserCredentialsKeyNext = "TOOLMESH_USER_CREDENTIALS_KEY_NEXT" //nolint:gosec // the variable's name, not a credential
)

// Config holds all ToolMesh configuration values.
type Config struct {
	// MCP Server
	Port         int
	Transport    string // "http" or "stdio"
	AuthPassword string
	APIKey       string
	Issuer       string

	// RootRedirect sends GET / to an absolute http(s) URL instead of rendering
	// the built-in landing page. A deployment whose documentation lives
	// elsewhere (the public demo, say) can point visitors straight at it
	// without that URL being compiled into the binary. Empty by default, which
	// keeps the landing page. TOOLMESH_ROOT_REDIRECT.
	RootRedirect string

	// Audit
	AuditStore         string // "log" (default) | "sqlite" | both, comma-separated: "log,sqlite"
	AuditRetentionDays int    // AUDIT_RETENTION_DAYS, default 90, sqlite only
	// AuditPolicySnapshots makes audit entries hold a response that a policy
	// changed before and after the change, unmasked. AUDIT_POLICY_SNAPSHOTS, default
	// false.
	AuditPolicySnapshots bool

	// Execution timeout (seconds)
	ExecTimeout int // TOOLMESH_EXEC_TIMEOUT, default 120

	// CodeTimeout is the wall-clock budget for a single execute_code run
	// (seconds). It bounds a whole orchestration of toolmesh.* calls, so it
	// should be >= the slowest backend timeout times the calls chained in one
	// run. TOOLMESH_CODE_TIMEOUT, default 120.
	CodeTimeout int

	// CodeMaxConcurrent bounds the execute_code runs in progress at once;
	// 0 removes the bound. Each run is a process of its own, which may use
	// up to CodeMemoryLimit. TOOLMESH_CODE_MAX_CONCURRENT, default 16.
	CodeMaxConcurrent int

	// CodeMemoryLimit is the memory, in MB, that the process of one script
	// run may use: an execute_code run, a composite tool or a unit tool. A
	// run that uses more is ended with an error. TOOLMESH_CODE_MEMORY_LIMIT,
	// default 512, at least 32.
	CodeMemoryLimit int

	// CodeOnError is how a failed tool call reaches an execute_code script
	// that does not choose with the on_error argument: "throw" (default),
	// the call rejects with a ToolError, or "return", the call resolves to
	// a value as it did before the ToolError existed. TOOLMESH_CODE_ON_ERROR.
	CodeOnError string

	// AccessAnnotations maps an access class to the MCP hints the tools of
	// that class under expose_tools get instead of the default ones of the
	// class: one of the AccessHints* values. nil keeps the defaults.
	// TOOLMESH_ACCESS_ANNOTATIONS, comma-separated <class>=<hints>.
	AccessAnnotations map[string]string

	// GrantAnchorCalendars are the OpenTimestamps calendars signed approvals
	// are anchored at, https URLs without a trailing slash; empty turns
	// anchoring off. TOOLMESH_GRANT_ANCHOR_CALENDARS, comma-separated, or
	// "none"; DefaultGrantAnchorCalendars when unset.
	GrantAnchorCalendars []string

	// Authorization. AuthzMode is "embedded" (default), "external" or
	// "disabled" (TOOLMESH_AUTHZ_MODE; the deprecated OPENFGA_MODE maps onto
	// it when it is not set). AuthzModeSource says which of the two set it,
	// or AuthzSourceDefault.
	AuthzMode       string
	AuthzModeSource string
	// LegacyOpenFGAMode is OPENFGA_MODE as set, empty when unset.
	LegacyOpenFGAMode string
	// AuthzPreset names the preset grants of the embedded engine
	// (TOOLMESH_AUTHZ_PRESET); empty chooses one from the identity config.
	AuthzPreset string
	// AuthzConfigPath is the file with the grants of the embedded engine
	// (TOOLMESH_AUTHZ_CONFIG). When it exists, it replaces the preset.
	AuthzConfigPath string

	// External OpenFGA server (AuthzMode "external").
	OpenFGAAPIURL  string
	OpenFGAStoreID string

	// Redis
	RedisURL string
	// redisNamed says that the operator named a Redis; see RedisNamed.
	redisNamed bool

	// Logging
	LogLevel  string
	LogFormat string

	// Debug file logging (per-backend)
	DebugBackends string // comma-separated backend names for file-level debug
	DebugFile     string // path to the debug log file

	// Backends config path
	BackendsConfigPath string

	// DADL directory for REST Proxy definitions
	DADLDir string

	// Policies directory
	PoliciesDir string

	// Units directory. Only DIRECT children that contain a unit.yaml are
	// loaded — the scan is intentionally not recursive so that shipped
	// examples under <units_dir>/examples/<name>/ do not auto-activate.
	// Users opt in to a unit by placing or linking it at
	// <units_dir>/<name>/unit.yaml. Lives under config/ by default so the
	// existing config volume mount covers it without extra plumbing.
	UnitsDir string

	// What the operator tells the models: a file with the instructions of
	// the MCP server and a directory with skills.
	InstructionsPath string
	SkillsDir        string

	// Tool definitions directory (TypeScript canonical source)
	ToolsDir string

	// User identity config paths
	UsersConfigPath         string
	APIKeysConfigPath       string
	CallerClassesConfigPath string

	// Simple-mode auth identity (used with TOOLMESH_AUTH_PASSWORD / TOOLMESH_API_KEY
	// when no users.yaml or apikeys.yaml is configured)
	AuthUser  string // TOOLMESH_AUTH_USER, default "owner"
	AuthPlan  string // TOOLMESH_AUTH_PLAN, default "pro"
	AuthRoles string // TOOLMESH_AUTH_ROLES, default "admin" (comma-separated)

	// Failed-login throttling for the password login at /authorize. Each limit
	// counts failed attempts within LoginFailureWindow (seconds); 0 disables
	// that limit.
	LoginMaxFailuresPerUserIP int // TOOLMESH_LOGIN_MAX_FAILURES_PER_USER_IP, default 5: one account from one address
	LoginMaxFailuresPerUser   int // TOOLMESH_LOGIN_MAX_FAILURES_PER_USER, default 20: one account from all addresses
	LoginMaxFailuresPerIP     int // TOOLMESH_LOGIN_MAX_FAILURES_PER_IP, default 50: one address across all accounts
	LoginFailureWindow        int // TOOLMESH_LOGIN_FAILURE_WINDOW, default 900
	// APIKeyMaxFailuresPerIP limits failed bearer credentials (wrong API
	// keys) on authenticated endpoints from one client address within
	// LoginFailureWindow; 0 disables it.
	APIKeyMaxFailuresPerIP int // TOOLMESH_APIKEY_MAX_FAILURES_PER_IP, default 50

	// BcryptMaxConcurrent is how many bcrypt comparisons may run at the same
	// time across the whole process: password logins (for known and unknown
	// usernames) and API keys that have only a bcrypt key_hash.
	// TOOLMESH_BCRYPT_MAX_CONCURRENT, default DefaultBcryptMaxConcurrent().
	BcryptMaxConcurrent int

	// Persistent state directory
	DataDir string

	// CORS
	CORSAllowedOrigins []string // TOOLMESH_CORS_ORIGINS, comma-separated allowlist

	// TrustedProxies lists the reverse proxy addresses whose
	// X-Forwarded-For header is honored when working out a client's
	// address. nil means the default (loopback only, see
	// auth.DefaultTrustedProxies); an empty list ("none") honors no
	// X-Forwarded-For at all.
	TrustedProxies []netip.Prefix // TOOLMESH_TRUSTED_PROXIES, comma-separated CIDRs or addresses

	// OAuthRedirectHosts, when non-empty, restricts the redirect_uri hosts an
	// OAuth client may register at /register and use at /authorize. Entries
	// are host names ("claude.ai") or "*.example.com" for any subdomain.
	// Loopback redirect URIs (http://localhost, 127.0.0.1, [::1]) of native
	// clients are always accepted. Empty accepts any https redirect_uri.
	OAuthRedirectHosts []string // TOOLMESH_OAUTH_REDIRECT_HOSTS, comma-separated

	// Registry-based provider selection
	CredentialStore string // registered store name (default: "embedded")

	// UserCredentialsKey turns on the store for credentials that users
	// store for themselves (user_credentials in backends.yaml) and the
	// credentials page: 32 random bytes as base64 or hex, the key those
	// credentials are encrypted with. Empty leaves both off.
	// TOOLMESH_USER_CREDENTIALS_KEY.
	UserCredentialsKey string
	// UserCredentialsKeyNext is the key to change to. While it is set next
	// to UserCredentialsKey, a start seals every stored value again under
	// it and runs on it. TOOLMESH_USER_CREDENTIALS_KEY_NEXT.
	UserCredentialsKeyNext string
	GateEvaluators         string // comma-separated evaluator chain (default: "goja")

	// The credentials page on a listener of its own. This is optional:
	// unset, the page is served on the main listener next to the MCP
	// endpoint, which is right for an instance that is reached directly or
	// through a proxy of the operator's own. A listener of its own keeps the
	// page, and with it every password typed into it, away from a proxy
	// that ends TLS in front of the main listener and that someone else
	// runs, such as a CDN.
	CredentialsBind    string // TOOLMESH_CREDENTIALS_BIND, e.g. ":8444"; empty: the main listener
	CredentialsURL     string // TOOLMESH_CREDENTIALS_URL, the address users open that listener at (with CredentialsBind)
	CredentialsTLSCert string // TOOLMESH_CREDENTIALS_TLS_CERT, PEM file; with the key the listener serves https
	CredentialsTLSKey  string // TOOLMESH_CREDENTIALS_TLS_KEY, PEM file

	// TLS on the main listener. This is optional: unset, the main listener
	// speaks plain http, which is right behind a reverse proxy that ends
	// TLS. With a certificate ToolMesh serves https itself and needs no
	// proxy. The certificate comes from two PEM files, or from an ACME
	// certificate authority such as Let's Encrypt, which issues it for the
	// host name of TOOLMESH_ISSUER and renews it.
	TLSCert          string // TOOLMESH_TLS_CERT, PEM file; with the key the main listener serves https
	TLSKey           string // TOOLMESH_TLS_KEY, PEM file
	TLSACME          bool   // TOOLMESH_TLS_ACME, default false: certificate from an ACME certificate authority
	TLSACMEEmail     string // TOOLMESH_TLS_ACME_EMAIL, optional contact address of the ACME account
	TLSACMEDirectory string // TOOLMESH_TLS_ACME_DIRECTORY, the authority's directory URL; default Let's Encrypt
	TLSACMEHost      string // the host name the certificate is for, taken from TOOLMESH_ISSUER
	// HTTPRedirectBind adds a plain http listener next to a main listener
	// that serves https. It sends browsers to the https address and, with
	// TLSACME, answers the authority's HTTP-01 challenges.
	HTTPRedirectBind string // TOOLMESH_HTTP_REDIRECT_BIND, e.g. ":8081"; empty: no such listener

	// Settings of the credential store "command", passed to it unparsed; the
	// store checks them. They live outside CREDENTIAL_<NAME>, which is the
	// namespace of the credentials themselves.
	CredentialCommand  string // TOOLMESH_CREDENTIAL_COMMAND: command line printing dotenv
	CredentialReloadIn string // TOOLMESH_CREDENTIAL_RELOAD_IN: seconds between runs, default 0 (only at startup)
	CredentialTimeout  string // TOOLMESH_CREDENTIAL_COMMAND_TIMEOUT: seconds per run, default 30
	CredentialFormat   string // TOOLMESH_CREDENTIAL_FORMAT: dotenv (default) or json
	CredentialJSONPath string // TOOLMESH_CREDENTIAL_JSON_PATH: dot path to the object holding the values (json only)

	// Prometheus metrics endpoint (served on a separate listener so the
	// scraper does not need to traverse the public auth domain).
	MetricsEnabled   bool   // TOOLMESH_METRICS_ENABLED, default true
	MetricsBind      string // TOOLMESH_METRICS_BIND, default ":9090"
	MetricsLabelTool bool   // TOOLMESH_METRICS_LABEL_TOOL, default true

	// UpdateCheck asks GitHub once a day for the latest release of ToolMesh,
	// to tell the operator about a newer one.
	UpdateCheck bool // TOOLMESH_UPDATE_CHECK, default true

	// Debug tools (debug_echo, debug_generate). When enabled, the MCP
	// surface gains two diagnostic tools for probing transport-level size
	// limits and round-trip integrity. Default off; intended for dev/test.
	DebugTools bool // TOOLMESH_DEBUG_TOOLS, default false

	// File broker: the blob store behind upload_file, POST /files/upload and
	// /blobs/, which also holds binary API responses. Disabled, none of these
	// exist and binary responses cannot be returned.
	FileBrokerEnabled bool // TOOLMESH_FILE_BROKER_ENABLED, default true
	// Quota of the file broker in bytes; 0 means no limit.
	FileBrokerMaxTotalBytes   int64 // TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES, default 0
	FileBrokerMaxBytesPerUser int64 // TOOLMESH_FILE_BROKER_MAX_BYTES_PER_USER, default 0
	// Largest file upload_file and POST /files/upload accept, in bytes.
	FileBrokerMaxFileBytes int64 // TOOLMESH_FILE_BROKER_MAX_FILE_BYTES, default DefaultFileBrokerMaxFileBytes

	// Lifetime in seconds of OAuth clients from Dynamic Client Registration.
	// DCRClientTTL applies from registration until the client obtains its
	// first token, 0 keeps such clients forever. DCRClientIdleTTL applies
	// from each token issued to the client, 0 keeps used clients forever.
	DCRClientTTL     int // TOOLMESH_DCR_CLIENT_TTL, default 86400
	DCRClientIdleTTL int // TOOLMESH_DCR_CLIENT_IDLE_TTL, default 7776000

	// CIMDEnabled lets an OAuth client name itself by the https URL of a
	// client ID metadata document instead of registering first. The
	// authorization endpoint then fetches that document, before anyone has
	// logged in. Off, the default, such a client_id is an unknown client
	// and nothing is fetched.
	CIMDEnabled bool // TOOLMESH_CIMD_ENABLED, default false
	// CIMDHosts, when non-empty, restricts the hosts a metadata document
	// is fetched from. Entries are host names ("claude.ai") or
	// "*.example.com" for any subdomain. Empty (the variable unset, or
	// "*") fetches from any public https host.
	CIMDHosts []string // TOOLMESH_CIMD_HOSTS, comma-separated

	// DevMode selects the local-development security posture. It deliberately
	// does NOT relax any individual default — every secure default stands on
	// its own so the server is secure-by-default whether or not this is set.
	// It only governs how the startup security-posture summary is reported:
	// without it (the production default) each still-relaxed control is logged
	// at WARN with a remediation hint; with TOOLMESH_DEV=true the same facts
	// are reported once at INFO as an expected local-dev state, so the warnings
	// do not become background noise on a developer's machine.
	// TOOLMESH_DEV, default false.
	DevMode bool
}

// Values of TOOLMESH_CODE_ON_ERROR.
const (
	CodeOnErrorThrow  = "throw"
	CodeOnErrorReturn = "return"
)

// Load reads configuration from environment variables with sensible defaults.
func Load() (*Config, error) {
	cfg, errs, warnings := Check()
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "WARNING: "+w)
	}
	if len(errs) > 0 {
		return nil, errs[0]
	}
	return cfg, nil
}

// Check reads the configuration as Load does, and returns every setting that
// refuses the start, not the first only, and the settings that are ignored
// with a warning. The configuration returned holds what could be read, for a
// report that goes on after an error; no server starts with it.
func Check() (cfg *Config, errs []error, warnings []string) {
	var env envReader
	cfg = &Config{
		Port:                    8080, // always listen on 8080 inside container; TOOLMESH_PORT controls host-side mapping only
		Transport:               envStr("TOOLMESH_TRANSPORT", "http"),
		AuthPassword:            envStr(envAuthPassword, ""),
		APIKey:                  envStr(envAPIKey, ""),
		Issuer:                  envStr("TOOLMESH_ISSUER", placeholderIssuer+"/"),
		RootRedirect:            envStr("TOOLMESH_ROOT_REDIRECT", ""),
		AuditStore:              envStr("AUDIT_STORE", auditStoreLog),
		AuditRetentionDays:      env.int("AUDIT_RETENTION_DAYS", 90),
		AuditPolicySnapshots:    env.bool("AUDIT_POLICY_SNAPSHOTS", false),
		ExecTimeout:             env.int("TOOLMESH_EXEC_TIMEOUT", env.int("TOOLMESH_ACTIVITY_TIMEOUT", 120)),
		CodeTimeout:             env.int("TOOLMESH_CODE_TIMEOUT", 120),
		OpenFGAAPIURL:           envStr("OPENFGA_API_URL", "http://localhost:8080"),
		OpenFGAStoreID:          envStr("OPENFGA_STORE_ID", ""),
		AuthzPreset:             envStr("TOOLMESH_AUTHZ_PRESET", ""),
		AuthzConfigPath:         envStr("TOOLMESH_AUTHZ_CONFIG", "/app/config/authz.yaml"),
		RedisURL:                envStr(envRedisURL, "redis://localhost:6379/0"),
		redisNamed:              os.Getenv(envRedisURL) != "",
		LogLevel:                envStr("LOG_LEVEL", "info"), // default "info"; set LOG_LEVEL=debug to trace requests (debug logs include full request URLs, which may contain query-string credentials)
		LogFormat:               envStr("LOG_FORMAT", "json"),
		DebugBackends:           envStr("DEBUG_BACKENDS", ""),
		DebugFile:               envStr("DEBUG_FILE", ""),
		BackendsConfigPath:      envStr("TOOLMESH_BACKENDS_CONFIG", "/app/config/backends.yaml"),
		DADLDir:                 envStr("TOOLMESH_DADL_DIR", "/app/dadl"),
		PoliciesDir:             envStr("TOOLMESH_POLICIES_DIR", "/app/policies"),
		UnitsDir:                envStr("TOOLMESH_UNITS_DIR", "/app/config/units"),
		InstructionsPath:        envStr("TOOLMESH_INSTRUCTIONS_FILE", "/app/config/instructions.md"),
		SkillsDir:               envStr("TOOLMESH_SKILLS_DIR", "/app/config/skills"),
		ToolsDir:                envStr("TOOLMESH_TOOLS_DIR", "/app/tools"),
		UsersConfigPath:         envStr("TOOLMESH_USERS_CONFIG", "/app/config/users.yaml"),
		APIKeysConfigPath:       envStr("TOOLMESH_APIKEYS_CONFIG", "/app/config/apikeys.yaml"),
		CallerClassesConfigPath: envStr("TOOLMESH_CALLER_CLASSES_CONFIG", "/app/config/caller-classes.yaml"),
		AuthUser:                envStr("TOOLMESH_AUTH_USER", "owner"),
		AuthPlan:                envStr("TOOLMESH_AUTH_PLAN", "pro"),
		AuthRoles:               envStr("TOOLMESH_AUTH_ROLES", "admin"),
		DataDir:                 envStr("TOOLMESH_DATA_DIR", "/app/data"),
		CredentialStore:         envStr("CREDENTIAL_STORE", "embedded"),
		UserCredentialsKey:      envStr(envUserCredentialsKey, ""),
		UserCredentialsKeyNext:  envStr(envUserCredentialsKeyNext, ""),
		CredentialsBind:         strings.TrimSpace(envStr(envCredentialsBind, "")),
		CredentialsURL:          strings.TrimSpace(envStr(envCredentialsURL, "")),
		CredentialsTLSCert:      strings.TrimSpace(envStr(envCredentialsTLSCert, "")),
		CredentialsTLSKey:       strings.TrimSpace(envStr(envCredentialsTLSKey, "")),
		CredentialCommand:       envStr("TOOLMESH_CREDENTIAL_COMMAND", ""),
		CredentialReloadIn:      envStr("TOOLMESH_CREDENTIAL_RELOAD_IN", ""),
		CredentialTimeout:       envStr("TOOLMESH_CREDENTIAL_COMMAND_TIMEOUT", ""),
		CredentialFormat:        envStr("TOOLMESH_CREDENTIAL_FORMAT", ""),
		CredentialJSONPath:      envStr("TOOLMESH_CREDENTIAL_JSON_PATH", ""),
		GateEvaluators:          envStr("GATE_EVALUATORS", "goja"),
		MetricsEnabled:          env.bool("TOOLMESH_METRICS_ENABLED", true),
		MetricsBind:             envStr("TOOLMESH_METRICS_BIND", ":9090"),
		MetricsLabelTool:        env.bool("TOOLMESH_METRICS_LABEL_TOOL", true),
		DebugTools:              env.bool("TOOLMESH_DEBUG_TOOLS", false),
		DevMode:                 env.bool("TOOLMESH_DEV", false),
	}

	// Parse CORS origins
	if raw := envStr("TOOLMESH_CORS_ORIGINS", ""); raw != "" {
		for _, o := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(o); s != "" {
				cfg.CORSAllowedOrigins = append(cfg.CORSAllowedOrigins, s)
			}
		}
	}
	for _, h := range strings.Split(envStr("TOOLMESH_OAUTH_REDIRECT_HOSTS", ""), ",") {
		if s := strings.ToLower(strings.TrimSpace(h)); s != "" {
			cfg.OAuthRedirectHosts = append(cfg.OAuthRedirectHosts, s)
		}
	}

	for _, load := range []func() error{
		cfg.checkTransport,
		cfg.loadAuthzMode,
		cfg.loadAuditStore,
		cfg.loadLoginThrottle,
		cfg.loadBcryptLimit,
		cfg.loadFileBroker,
		cfg.loadDCRClientTTL,
		cfg.loadCIMD,
		cfg.loadUpdateCheck,
		cfg.loadTrustedProxies,
		cfg.checkCredentialsPage,
		cfg.loadTLS,
		cfg.loadCodeMaxConcurrent,
		cfg.loadCodeMemoryLimit,
		cfg.loadCodeOnError,
		cfg.loadAccessAnnotations,
		cfg.loadGrantAnchor,
		cfg.checkRootRedirect,
	} {
		if err := load(); err != nil {
			errs = append(errs, err)
		}
	}
	return cfg, errs, env.warnings
}

func (c *Config) checkTransport() error {
	if c.Transport != "http" && c.Transport != "stdio" {
		return fmt.Errorf("invalid TOOLMESH_TRANSPORT: %q (must be \"http\" or \"stdio\")", c.Transport)
	}
	return nil
}

func (c *Config) loadCodeMaxConcurrent() error {
	n, err := envIntStrict("TOOLMESH_CODE_MAX_CONCURRENT", defaultCodeMaxConcurrent)
	if err != nil {
		return err
	}
	if n < 0 {
		return fmt.Errorf("invalid TOOLMESH_CODE_MAX_CONCURRENT: %d (must be 0 for no limit, or positive)", n)
	}
	c.CodeMaxConcurrent = n
	return nil
}

func (c *Config) loadCodeMemoryLimit() error {
	n, err := envIntStrict("TOOLMESH_CODE_MEMORY_LIMIT", defaultCodeMemoryLimit)
	if err != nil {
		return err
	}
	if n < minCodeMemoryLimit {
		return fmt.Errorf("invalid TOOLMESH_CODE_MEMORY_LIMIT: %d (must be at least %d, in MB)", n, minCodeMemoryLimit)
	}
	c.CodeMemoryLimit = n
	return nil
}

// loadCodeOnError fails fast on a typo: a value that is neither mode would
// otherwise leave the operator on the default while they believe they chose.
func (c *Config) loadCodeOnError() error {
	onError := strings.ToLower(strings.TrimSpace(envStr("TOOLMESH_CODE_ON_ERROR", CodeOnErrorThrow)))
	if onError == "" {
		onError = CodeOnErrorThrow
	}
	if onError != CodeOnErrorThrow && onError != CodeOnErrorReturn {
		return fmt.Errorf("invalid TOOLMESH_CODE_ON_ERROR: %q (must be %q or %q)", onError, CodeOnErrorThrow, CodeOnErrorReturn)
	}
	c.CodeOnError = onError
	return nil
}

// checkRootRedirect fails fast on a typo: the value only ever surfaces as a
// Location header on the site root, where a silently-ignored setting would
// look exactly like the landing page working as intended.
func (c *Config) checkRootRedirect() error {
	if c.RootRedirect == "" {
		return nil
	}
	u, err := url.Parse(c.RootRedirect)
	if err != nil {
		return fmt.Errorf("invalid TOOLMESH_ROOT_REDIRECT: %q is not a valid URL: %w", c.RootRedirect, err)
	}
	if (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" {
		return fmt.Errorf("invalid TOOLMESH_ROOT_REDIRECT: %q (must be an absolute http:// or https:// URL)", c.RootRedirect)
	}
	return nil
}

// loadAuthzMode sets AuthzMode from TOOLMESH_AUTHZ_MODE, or from the
// deprecated OPENFGA_MODE when that is not set: "restrict" meant an external
// server, "bypass" meant no checks and now means the embedded engine.
func (c *Config) loadAuthzMode() error {
	c.LegacyOpenFGAMode = envStr("OPENFGA_MODE", "")
	if c.LegacyOpenFGAMode != "" && c.LegacyOpenFGAMode != OpenFGAModeBypass && c.LegacyOpenFGAMode != OpenFGAModeRestrict {
		return fmt.Errorf("invalid OPENFGA_MODE: %q (must be %q or %q; it is deprecated, use TOOLMESH_AUTHZ_MODE)", c.LegacyOpenFGAMode, OpenFGAModeBypass, OpenFGAModeRestrict)
	}

	c.AuthzMode = envStr("TOOLMESH_AUTHZ_MODE", "")
	switch {
	case c.AuthzMode != "":
		c.AuthzModeSource = AuthzSourceEnv
	case c.LegacyOpenFGAMode == OpenFGAModeRestrict:
		c.AuthzMode, c.AuthzModeSource = AuthzModeExternal, AuthzSourceLegacy
	case c.LegacyOpenFGAMode == OpenFGAModeBypass:
		c.AuthzMode, c.AuthzModeSource = AuthzModeEmbedded, AuthzSourceLegacy
	default:
		c.AuthzMode, c.AuthzModeSource = AuthzModeEmbedded, AuthzSourceDefault
	}

	switch c.AuthzMode {
	case AuthzModeEmbedded, AuthzModeDisabled:
	case AuthzModeExternal:
		if c.OpenFGAStoreID == "" {
			return fmt.Errorf("TOOLMESH_AUTHZ_MODE=%s requires OPENFGA_STORE_ID", AuthzModeExternal)
		}
	default:
		return fmt.Errorf("invalid TOOLMESH_AUTHZ_MODE: %q (must be %q, %q or %q)", c.AuthzMode, AuthzModeEmbedded, AuthzModeExternal, AuthzModeDisabled)
	}
	return nil
}

// loadLoginThrottle reads the failed-login limits. Unlike most integer
// settings these are parsed strictly: a typo must stop the server rather than
// quietly put a default in place of the limit the operator meant to set.
func (c *Config) loadLoginThrottle() error {
	limits := []struct {
		key      string
		fallback int
		dst      *int
	}{
		{"TOOLMESH_LOGIN_MAX_FAILURES_PER_USER_IP", 5, &c.LoginMaxFailuresPerUserIP},
		{"TOOLMESH_LOGIN_MAX_FAILURES_PER_USER", 20, &c.LoginMaxFailuresPerUser},
		{"TOOLMESH_LOGIN_MAX_FAILURES_PER_IP", 50, &c.LoginMaxFailuresPerIP},
		{"TOOLMESH_APIKEY_MAX_FAILURES_PER_IP", 50, &c.APIKeyMaxFailuresPerIP},
	}
	enabled := false
	for _, l := range limits {
		n, err := envIntStrict(l.key, l.fallback)
		if err != nil {
			return err
		}
		if n < 0 {
			return fmt.Errorf("invalid %s: %d (must be 0 to disable the limit, or a positive number)", l.key, n)
		}
		*l.dst = n
		enabled = enabled || n > 0
	}

	window, err := envIntStrict("TOOLMESH_LOGIN_FAILURE_WINDOW", 900)
	if err != nil {
		return err
	}
	if enabled && (window <= 0 || window > maxLoginFailureWindow) {
		return fmt.Errorf("invalid TOOLMESH_LOGIN_FAILURE_WINDOW: %d (must be between 1 and %d seconds)", window, maxLoginFailureWindow)
	}
	c.LoginFailureWindow = window
	return nil
}

// DefaultBcryptMaxConcurrent is the default for TOOLMESH_BCRYPT_MAX_CONCURRENT:
// half of the CPUs the process may use, and at least one. A bcrypt comparison
// keeps one core busy for its whole duration, so this leaves at least half of
// the cores to everything that needs no hashing, however many logins arrive
// at once.
func DefaultBcryptMaxConcurrent() int {
	return max(1, runtime.GOMAXPROCS(0)/2)
}

// loadBcryptLimit reads TOOLMESH_BCRYPT_MAX_CONCURRENT. Like the failed-login
// limits it is parsed strictly, so a typo stops the server instead of putting
// the default in place of the bound the operator meant to set. There is no
// value that switches the bound off: zero would refuse every password login.
func (c *Config) loadBcryptLimit() error {
	const key = "TOOLMESH_BCRYPT_MAX_CONCURRENT"
	n, err := envIntStrict(key, DefaultBcryptMaxConcurrent())
	if err != nil {
		return err
	}
	if n < 1 {
		return fmt.Errorf("invalid %s: %d (must be a positive number)", key, n)
	}
	c.BcryptMaxConcurrent = n
	return nil
}

// DefaultFileBrokerMaxFileBytes is the default of
// TOOLMESH_FILE_BROKER_MAX_FILE_BYTES: 100 MiB.
const DefaultFileBrokerMaxFileBytes = 100 << 20

// loadFileBroker reads the file broker switch, quota and file size limit.
// All of them are parsed strictly: a typo must not leave the broker on, or
// without the limits the operator meant to set.
func (c *Config) loadFileBroker() error {
	enabled, err := envBoolStrict("TOOLMESH_FILE_BROKER_ENABLED", true)
	if err != nil {
		return err
	}
	c.FileBrokerEnabled = enabled

	limits := []struct {
		key string
		dst *int64
	}{
		{"TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES", &c.FileBrokerMaxTotalBytes},
		{"TOOLMESH_FILE_BROKER_MAX_BYTES_PER_USER", &c.FileBrokerMaxBytesPerUser},
	}
	for _, l := range limits {
		n, err := envInt64Strict(l.key, 0)
		if err != nil {
			return err
		}
		if n < 0 {
			return fmt.Errorf("invalid %s: %d (must be 0 for no limit, or a positive number of bytes)", l.key, n)
		}
		*l.dst = n
	}

	// A file is stored whole before anything else looks at it, so there is
	// always a per-file limit: 0 is refused, not taken as "no limit".
	maxFile, err := envInt64Strict("TOOLMESH_FILE_BROKER_MAX_FILE_BYTES", DefaultFileBrokerMaxFileBytes)
	if err != nil {
		return err
	}
	if maxFile <= 0 {
		return fmt.Errorf("invalid TOOLMESH_FILE_BROKER_MAX_FILE_BYTES: %d (must be a positive number of bytes)", maxFile)
	}
	c.FileBrokerMaxFileBytes = maxFile
	return nil
}

// unmapProxyPrefix returns an IPv4-mapped IPv6 prefix ("::ffff:10.0.0.0/104")
// as the IPv4 prefix it stands for ("10.0.0.0/8"). Client addresses are
// compared in their IPv4 form, which matches no IPv6 prefix: a mapped entry
// would never apply, and the proxy it names would stay untrusted without a
// word. A mapped prefix shorter than /96 names no IPv4 network.
func unmapProxyPrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return p, fmt.Errorf("an IPv4-mapped prefix must be /96 or longer; write the IPv4 network instead")
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), nil
}

// loadTrustedProxies reads TOOLMESH_TRUSTED_PROXIES: comma-separated CIDRs
// or single addresses, or "none". Unset leaves TrustedProxies nil, which
// selects the default networks. IPv4-mapped IPv6 entries are kept as the
// IPv4 addresses and networks they stand for.
func (c *Config) loadTrustedProxies() error {
	raw := strings.TrimSpace(envStr("TOOLMESH_TRUSTED_PROXIES", ""))
	switch strings.ToLower(raw) {
	case "":
		c.TrustedProxies = nil
		return nil
	case "none":
		c.TrustedProxies = []netip.Prefix{}
		return nil
	}
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return fmt.Errorf("invalid TOOLMESH_TRUSTED_PROXIES entry %q: %w", item, err)
			}
			if p, err = unmapProxyPrefix(p); err != nil {
				return fmt.Errorf("invalid TOOLMESH_TRUSTED_PROXIES entry %q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return fmt.Errorf("invalid TOOLMESH_TRUSTED_PROXIES entry %q: %w", item, err)
		}
		// Client addresses are compared in their IPv4 form and without a
		// zone, so the entry is kept in that form.
		a = a.Unmap().WithZone("")
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if out == nil {
		out = []netip.Prefix{}
	}
	c.TrustedProxies = out
	return nil
}

// loadDCRClientTTL reads the lifetimes of dynamically registered OAuth
// clients, strictly like the other security limits.
func (c *Config) loadDCRClientTTL() error {
	ttl, err := envIntStrict("TOOLMESH_DCR_CLIENT_TTL", defaultDCRClientTTL)
	if err != nil {
		return err
	}
	if ttl != 0 && ttl < minDCRClientTTL {
		return fmt.Errorf("invalid TOOLMESH_DCR_CLIENT_TTL: %d (must be 0 to keep unused clients, or at least %d seconds)", ttl, minDCRClientTTL)
	}
	c.DCRClientTTL = ttl

	idle, err := envIntStrict("TOOLMESH_DCR_CLIENT_IDLE_TTL", defaultDCRClientIdleTTL)
	if err != nil {
		return err
	}
	if idle != 0 && idle < MinDCRClientIdleTTL {
		return fmt.Errorf("invalid TOOLMESH_DCR_CLIENT_IDLE_TTL: %d (must be 0 to keep used clients, or at least %d seconds, the lifetime of a refresh token)", idle, MinDCRClientIdleTTL)
	}
	c.DCRClientIdleTTL = idle
	return nil
}

// The audit stores AUDIT_STORE may name.
const (
	auditStoreLog    = "log"
	auditStoreSQLite = "sqlite"
)

// loadAuditStore checks AUDIT_STORE: "log", "sqlite", or both as a
// comma-separated list, each once. It writes the list back without white
// space, so the start log names exactly what is in force.
func (c *Config) loadAuditStore() error {
	var names []string
	for part := range strings.SplitSeq(c.AuditStore, ",") {
		n := strings.TrimSpace(part)
		if n != auditStoreLog && n != auditStoreSQLite || slices.Contains(names, n) {
			return fmt.Errorf("invalid AUDIT_STORE: %q (must be \"log\", \"sqlite\" or both, comma-separated: \"log,sqlite\")", c.AuditStore)
		}
		names = append(names, n)
	}
	c.AuditStore = strings.Join(names, ",")
	return nil
}

// DefaultGrantAnchorCalendars are the public OpenTimestamps calendars, run
// by three independent operators. Approvals are submitted to each of them
// directly, not through an aggregator, so that the promise a calendar
// answers with names a calendar ToolMesh asks again.
var DefaultGrantAnchorCalendars = []string{
	"https://alice.btc.calendar.opentimestamps.org",
	"https://bob.btc.calendar.opentimestamps.org",
	"https://finney.calendar.eternitywall.com",
	"https://btc.calendar.catallaxy.com",
}

// maxGrantAnchorCalendars bounds the requests one approval causes.
const maxGrantAnchorCalendars = 8

// loadGrantAnchor reads TOOLMESH_GRANT_ANCHOR_CALENDARS. A calendar must be
// an https URL with no user, query or fragment, in the characters an
// OpenTimestamps promise may name, so that it compares equal to the URI a
// calendar answers with.
func (c *Config) loadGrantAnchor() error {
	raw := envStr("TOOLMESH_GRANT_ANCHOR_CALENDARS", "")
	if strings.TrimSpace(raw) == "" {
		c.GrantAnchorCalendars = slices.Clone(DefaultGrantAnchorCalendars)
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(raw), "none") {
		return nil
	}
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimRight(strings.TrimSpace(entry), "/")
		if entry == "" {
			continue
		}
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != schemeHTTPS || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			u.Opaque != "" || strings.ContainsFunc(entry, func(r rune) bool { return !calendarURIChar(r) }) {
			return fmt.Errorf("invalid TOOLMESH_GRANT_ANCHOR_CALENDARS entry %q (must be an https URL such as https://alice.btc.calendar.opentimestamps.org, without user, query or fragment; \"none\" turns anchoring off)", entry)
		}
		if !slices.Contains(c.GrantAnchorCalendars, entry) {
			c.GrantAnchorCalendars = append(c.GrantAnchorCalendars, entry)
		}
	}
	if len(c.GrantAnchorCalendars) == 0 {
		return fmt.Errorf("TOOLMESH_GRANT_ANCHOR_CALENDARS names no calendar; set it to \"none\" to turn anchoring off")
	}
	if len(c.GrantAnchorCalendars) > maxGrantAnchorCalendars {
		return fmt.Errorf("TOOLMESH_GRANT_ANCHOR_CALENDARS names %d calendars, at most %d are allowed", len(c.GrantAnchorCalendars), maxGrantAnchorCalendars)
	}
	return nil
}

// calendarURIChar reports whether r may appear in the URI of an
// OpenTimestamps promise.
func calendarURIChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._/:", r)
}

// loadUpdateCheck reads the switch of the check for a newer release. It is
// parsed strictly: a value that is no boolean, such as "off", must not leave
// requests to GitHub on that the operator meant to turn off.
func (c *Config) loadUpdateCheck() error {
	enabled, err := envBoolStrict("TOOLMESH_UPDATE_CHECK", true)
	if err != nil {
		return err
	}
	c.UpdateCheck = enabled
	return nil
}

// loadCIMD reads the switch and the host allowlist of client ID metadata
// documents. Both are parsed strictly: a value that is no boolean must not
// be taken for off by an operator who meant on, and an entry that can never
// match a host must not look like a restriction that is in force.
func (c *Config) loadCIMD() error {
	enabled, err := envBoolStrict("TOOLMESH_CIMD_ENABLED", false)
	if err != nil {
		return err
	}
	c.CIMDEnabled = enabled

	// "*" says in words what the unset variable means: any public host.
	if strings.TrimSpace(envStr("TOOLMESH_CIMD_HOSTS", "")) == "*" {
		return nil
	}
	for _, h := range strings.Split(envStr("TOOLMESH_CIMD_HOSTS", ""), ",") {
		entry := strings.ToLower(strings.TrimSpace(h))
		if entry == "" {
			continue
		}
		if !validHostPattern(entry) {
			return fmt.Errorf("invalid TOOLMESH_CIMD_HOSTS entry %q (must be a host name such as claude.ai, or *.example.com for any subdomain; no scheme, port or path; * alone allows every host)", entry)
		}
		c.CIMDHosts = append(c.CIMDHosts, entry)
	}
	return nil
}

// validHostPattern reports whether entry, already in lower case, is a host
// name or "*." followed by one.
func validHostPattern(entry string) bool {
	host := strings.TrimPrefix(entry, "*.")
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}

// LoginThrottleDisabled lists the failed-login limits that are switched off,
// by the name of the variable that controls each.
func (c *Config) LoginThrottleDisabled() []string {
	var off []string
	if c.LoginMaxFailuresPerUserIP == 0 {
		off = append(off, "TOOLMESH_LOGIN_MAX_FAILURES_PER_USER_IP")
	}
	if c.LoginMaxFailuresPerUser == 0 {
		off = append(off, "TOOLMESH_LOGIN_MAX_FAILURES_PER_USER")
	}
	if c.LoginMaxFailuresPerIP == 0 {
		off = append(off, "TOOLMESH_LOGIN_MAX_FAILURES_PER_IP")
	}
	if c.APIKeyMaxFailuresPerIP == 0 {
		off = append(off, "TOOLMESH_APIKEY_MAX_FAILURES_PER_IP")
	}
	return off
}

// Settings of the credentials page's own listener.
const (
	envCredentialsBind    = "TOOLMESH_CREDENTIALS_BIND"     //nolint:gosec // G101: the name of a setting, not a credential
	envCredentialsURL     = "TOOLMESH_CREDENTIALS_URL"      //nolint:gosec // G101: the name of a setting, not a credential
	envCredentialsTLSCert = "TOOLMESH_CREDENTIALS_TLS_CERT" //nolint:gosec // G101: the name of a setting, not a credential
	envCredentialsTLSKey  = "TOOLMESH_CREDENTIALS_TLS_KEY"  //nolint:gosec // G101: the name of a setting, not a credential
)

// checkCredentialsPage checks the settings of the credentials page's own
// listener and brings CredentialsURL into its plain form, scheme and host
// without a trailing slash. The settings go together: without
// TOOLMESH_CREDENTIALS_BIND the page stays on the main listener and the
// others have no meaning, so setting one of them alone is a mistake worth
// stopping for. Somebody who set an address for the page expects the page,
// and the passwords typed into it, to be there and nowhere else.
func (c *Config) checkCredentialsPage() error {
	if c.CredentialsBind == "" {
		for _, other := range []struct{ name, value string }{
			{envCredentialsURL, c.CredentialsURL},
			{envCredentialsTLSCert, c.CredentialsTLSCert},
			{envCredentialsTLSKey, c.CredentialsTLSKey},
		} {
			if other.value != "" {
				return fmt.Errorf("%s is set without %s: it applies to the credentials page's own listener, which %s turns on", other.name, envCredentialsBind, envCredentialsBind)
			}
		}
		return nil
	}
	// Without a port, or with port 0, the system would pick one: the page
	// would be neither where its address says nor on the main listener.
	if err := checkListenAddr(envCredentialsBind, c.CredentialsBind, "8444"); err != nil {
		return err
	}
	if c.CredentialsURL == "" {
		return fmt.Errorf("%s needs %s: the address users open the page at, such as https://toolmesh.internal.example:8444. Messages that send users to the page name it, and the page accepts forms from it only", envCredentialsBind, envCredentialsURL)
	}
	u, err := url.Parse(c.CredentialsURL)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", envCredentialsURL, err)
	}
	switch {
	case u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS:
		return fmt.Errorf("invalid %s %q: want http:// or https:// and a host", envCredentialsURL, c.CredentialsURL)
	case u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return fmt.Errorf("invalid %s %q: want scheme and host only, such as https://toolmesh.internal.example:8444", envCredentialsURL, c.CredentialsURL)
	case u.Path != "" && u.Path != "/":
		return fmt.Errorf("invalid %s %q: want scheme and host only; the page is at /credentials of that address", envCredentialsURL, c.CredentialsURL)
	}
	// The address is kept as a browser names it in the Origin header, which
	// the page compares with: without the port that is the scheme's own.
	host, port := u.Hostname(), u.Port()
	if (u.Scheme == schemeHTTPS && port == "443") || (u.Scheme == schemeHTTP && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	c.CredentialsURL = u.Scheme + "://" + host
	if (c.CredentialsTLSCert == "") != (c.CredentialsTLSKey == "") {
		return fmt.Errorf("%s and %s go together: set both for https on the page's listener, or neither", envCredentialsTLSCert, envCredentialsTLSKey)
	}
	if c.CredentialsTLSCert != "" && u.Scheme != schemeHTTPS {
		return fmt.Errorf("%s is %q, but with %s the page's listener serves https", envCredentialsURL, c.CredentialsURL, envCredentialsTLSCert)
	}
	return nil
}

// checkListenAddr checks the address of a listener of its own, such as
// ":8444" or "10.0.0.5:8444", set in the variable name. The port has to be
// given: with none, or with port 0, the system would pick one, and the
// listener would not be where the operator published it. examplePort is the
// port the error message shows.
func checkListenAddr(name, addr, examplePort string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s %q: want an address to listen on such as \":%s\" or \"10.0.0.5:%s\": %w", name, addr, examplePort, examplePort, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid %s %q: want a port from 1 to 65535, as in \":%s\"", name, addr, examplePort)
	}
	return nil
}

// Settings of TLS on the main listener.
const (
	envIssuer           = "TOOLMESH_ISSUER"
	envTLSCert          = "TOOLMESH_TLS_CERT"
	envTLSKey           = "TOOLMESH_TLS_KEY" //nolint:gosec // G101: the name of a setting, not a credential
	envTLSACME          = "TOOLMESH_TLS_ACME"
	envTLSACMEEmail     = "TOOLMESH_TLS_ACME_EMAIL"
	envTLSACMEDirectory = "TOOLMESH_TLS_ACME_DIRECTORY"
	envHTTPRedirectBind = "TOOLMESH_HTTP_REDIRECT_BIND"
)

// DefaultACMEDirectory is the ACME directory of Let's Encrypt, the
// certificate authority TOOLMESH_TLS_ACME uses unless
// TOOLMESH_TLS_ACME_DIRECTORY names another.
const DefaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"

// TLSEnabled reports whether the main listener serves https itself, with a
// certificate from files or from an ACME certificate authority.
func (c *Config) TLSEnabled() bool {
	return c.TLSCert != "" || c.TLSACME
}

// loadTLS reads and checks the settings of TLS on the main listener. TLS is
// off unless a certificate is configured, so an instance behind a reverse
// proxy starts as before. A setting that would be ignored stops the start:
// whoever set one expects https, and an instance that silently serves plain
// http instead sends passwords and keys in the clear.
func (c *Config) loadTLS() error {
	c.TLSCert = strings.TrimSpace(envStr(envTLSCert, ""))
	c.TLSKey = strings.TrimSpace(envStr(envTLSKey, ""))
	c.TLSACMEEmail = strings.TrimSpace(envStr(envTLSACMEEmail, ""))
	c.TLSACMEDirectory = strings.TrimSpace(envStr(envTLSACMEDirectory, ""))
	c.HTTPRedirectBind = strings.TrimSpace(envStr(envHTTPRedirectBind, ""))
	acme, err := envBoolStrict(envTLSACME, false)
	if err != nil {
		return err
	}
	c.TLSACME = acme

	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("%s and %s go together: set both for https on the main listener, or neither", envTLSCert, envTLSKey)
	}
	if c.TLSCert != "" && c.TLSACME {
		return fmt.Errorf("%s and %s are both set: the certificate comes from the files or from the ACME certificate authority, not from both", envTLSCert, envTLSACME)
	}
	if !c.TLSACME {
		for _, other := range []struct{ name, value string }{
			{envTLSACMEEmail, c.TLSACMEEmail},
			{envTLSACMEDirectory, c.TLSACMEDirectory},
		} {
			if other.value != "" {
				return fmt.Errorf("%s is set without %s=true: it applies to a certificate from an ACME certificate authority, which %s turns on", other.name, envTLSACME, envTLSACME)
			}
		}
	}
	if !c.TLSEnabled() {
		if c.HTTPRedirectBind != "" {
			return fmt.Errorf("%s is set, but the main listener does not serve https: the listener redirects to https, which %s and %s or %s turn on", envHTTPRedirectBind, envTLSCert, envTLSKey, envTLSACME)
		}
		return nil
	}

	// From here on the main listener serves https, and the address clients
	// are given has to say so.
	issuer, err := url.Parse(c.Issuer)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", envIssuer, err)
	}
	placeholder := c.IssuerIsPlaceholder()
	if !placeholder && !strings.EqualFold(issuer.Scheme, schemeHTTPS) {
		return fmt.Errorf("%s is %q, but the main listener serves https: set it to the https address clients use", envIssuer, c.Issuer)
	}
	if c.TLSACME {
		if err := c.checkACME(issuer, placeholder); err != nil {
			return err
		}
	}
	if c.HTTPRedirectBind != "" {
		if err := checkListenAddr(envHTTPRedirectBind, c.HTTPRedirectBind, "8081"); err != nil {
			return err
		}
		if placeholder {
			return fmt.Errorf("%s needs %s: the listener redirects to that address, and it is still the placeholder", envHTTPRedirectBind, envIssuer)
		}
	}
	return nil
}

// checkACME checks the settings of a certificate from an ACME certificate
// authority and fills in TLSACMEHost and the default directory. The
// certificate is issued for the host name of the issuer, the address clients
// use, so that there is one place to name it.
func (c *Config) checkACME(issuer *url.URL, placeholder bool) error {
	if placeholder {
		return fmt.Errorf("%s needs %s: the certificate is requested for its host name, and it is still the placeholder. Set it to the public address of this instance, such as https://toolmesh.example.com/", envTLSACME, envIssuer)
	}
	host := strings.ToLower(issuer.Hostname())
	if _, err := netip.ParseAddr(host); err == nil {
		return fmt.Errorf("%s is %q, an IP address: %s requests a certificate for a host name. Use a host name, or certificate files (%s, %s)", envIssuer, c.Issuer, envTLSACME, envTLSCert, envTLSKey)
	}
	if !strings.Contains(strings.Trim(host, "."), ".") {
		return fmt.Errorf("%s is %q: %s requests a certificate for a full host name such as toolmesh.example.com. Use such a name, or certificate files (%s, %s)", envIssuer, c.Issuer, envTLSACME, envTLSCert, envTLSKey)
	}
	c.TLSACMEHost = host

	if c.TLSACMEDirectory == "" {
		c.TLSACMEDirectory = DefaultACMEDirectory
	}
	dir, err := url.Parse(c.TLSACMEDirectory)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", envTLSACMEDirectory, err)
	}
	if !strings.EqualFold(dir.Scheme, schemeHTTPS) || dir.Hostname() == "" {
		return fmt.Errorf("invalid %s %q: want the https address of an ACME directory, such as %s", envTLSACMEDirectory, c.TLSACMEDirectory, DefaultACMEDirectory)
	}
	if e := c.TLSACMEEmail; e != "" {
		at := strings.LastIndex(e, "@")
		if at <= 0 || at == len(e)-1 || strings.ContainsAny(e, " \t<>,;:") {
			return fmt.Errorf("invalid %s %q: want one mail address, such as admin@example.com", envTLSACMEEmail, e)
		}
	}
	return nil
}

// placeholderIssuer is the TOOLMESH_ISSUER that .env.example ships and that
// applies when the variable is not set. The .invalid top-level domain never
// resolves (RFC 2606), so a placeholder left in place cannot send a client to
// a real host.
const placeholderIssuer = "https://toolmesh.invalid"

// legacyPlaceholderIssuer is the placeholder earlier versions shipped, the
// address of the project's website; .env files copied from them still
// carry it.
const legacyPlaceholderIssuer = "https://toolmesh.io"

// IssuerIsPlaceholder reports whether TOOLMESH_ISSUER was left at the value
// from .env.example (or the one earlier versions shipped). Everything that is
// built from the issuer then names a host that is not this instance: the
// OAuth endpoints in the metadata, the metadata URL in the 401 challenge of
// /mcp, and the URLs of the file broker.
func (c *Config) IssuerIsPlaceholder() bool {
	issuer := strings.TrimRight(c.Issuer, "/")
	return strings.EqualFold(issuer, placeholderIssuer) || strings.EqualFold(issuer, legacyPlaceholderIssuer)
}

// CredentialStoreConfig returns the settings handed to the credential store
// factory. Only the command store reads them.
func (c *Config) CredentialStoreConfig() map[string]string {
	return map[string]string{
		credentials.CommandConfigCommand:  c.CredentialCommand,
		credentials.CommandConfigReloadIn: c.CredentialReloadIn,
		credentials.CommandConfigTimeout:  c.CredentialTimeout,
		credentials.CommandConfigFormat:   c.CredentialFormat,
		credentials.CommandConfigJSONPath: c.CredentialJSONPath,
	}
}

// ApplySecrets takes ToolMesh's own secrets (TOOLMESH_AUTH_PASSWORD,
// TOOLMESH_API_KEY, REDIS_URL and the keys of the user credential store)
// from lookup wherever it has a non-empty
// value, overriding the environment. It is called once at startup with a
// credential store that holds values outside the environment, and returns the
// names it took, never the values.
func (c *Config) ApplySecrets(lookup func(key string) (string, bool)) []string {
	secrets := []struct {
		name string
		dst  *string
	}{
		{envAuthPassword, &c.AuthPassword},
		{envAPIKey, &c.APIKey},
		{envRedisURL, &c.RedisURL},
		{envUserCredentialsKey, &c.UserCredentialsKey},
		{envUserCredentialsKeyNext, &c.UserCredentialsKeyNext},
	}
	// The keys that seal the credentials of users are among them: they are
	// ToolMesh's own secrets as well.
	var applied []string
	for _, s := range secrets {
		if v, ok := lookup(s.name); ok && v != "" {
			*s.dst = v
			applied = append(applied, s.name)
			c.redisNamed = c.redisNamed || s.name == envRedisURL
		}
	}
	return applied
}

// RedisNamed reports whether REDIS_URL names a Redis, as opposed to the
// default, which only tries whether one runs on this host, and to "none".
func (c *Config) RedisNamed() bool {
	return c.redisNamed && c.RedisURL != "none"
}

// AuthRolesList returns the simple-mode auth roles as a string slice.
func (c *Config) AuthRolesList() []string {
	return strings.Split(c.AuthRoles, ",")
}

// DebugBackendsList returns the parsed list of backend names for debug logging.
// Returns nil if DEBUG_BACKENDS is empty.
func (c *Config) DebugBackendsList() []string {
	if c.DebugBackends == "" {
		return nil
	}
	parts := strings.Split(c.DebugBackends, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			result = append(result, s)
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func envStr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envReader reads settings that fall back to a default when their value
// cannot be read, and keeps a warning about each such value.
type envReader struct {
	warnings []string
}

func (e *envReader) int(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			// L-9: Warn on invalid integer env vars instead of silently falling back.
			e.warnings = append(e.warnings, fmt.Sprintf("env %s=%q is not a valid integer, using default %d", key, v, fallback))
			return fallback
		}
		return n
	}
	return fallback
}

// envIntStrict is envReader.int for settings where a silently applied default would
// be worse than a refused start: a value that is not an integer is an error.
func envIntStrict(key string, fallback int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %q is not an integer", key, v)
	}
	return n, nil
}

// envInt64Strict is envIntStrict for values that may exceed 32 bits, such
// as sizes in bytes.
func envInt64Strict(key string, fallback int64) (int64, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %q is not an integer", key, v)
	}
	return n, nil
}

// envBoolStrict is envReader.bool for switches where a silently applied default
// would be worse than a refused start.
func envBoolStrict(key string, fallback bool) (bool, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, fmt.Errorf("invalid %s: %q (must be true or false)", key, v)
	}
	return b, nil
}

func (e *envReader) bool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		e.warnings = append(e.warnings, fmt.Sprintf("env %s=%q is not a valid bool, using default %t", key, v, fallback))
		return fallback
	}
	return b
}
