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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
)

// BackendConfig represents the YAML configuration for backend servers.
type BackendConfig struct {
	Backends []BackendEntry `yaml:"backends"`
}

// UnmarshalBackendConfig decodes a backends.yaml document in strict mode: a
// key that no field claims is a parse error rather than a silent no-op.
//
// Leniency is the wrong default here. A backends.yaml is an operator's
// statement of intent about which tools an agent may reach; a typo in
// "expose_tools", or a field ToolMesh never had, would otherwise be dropped
// without a trace and leave the operator believing a restriction is active
// when it is not. Failing the parse turns that silent gap into a startup
// error naming the offending line.
//
// An empty document decodes to a zero config rather than an error, so an
// operator can comment a backends.yaml out entirely without the server
// refusing to boot.
//
// A user_credentials key that names no credential is an error as well: the
// decoder drops an empty list and empty items without a trace, and the
// backend would run on the instance's credentials where the operator meant
// each user's.
//
// So are two entries with the same name (ErrDuplicateBackendName): the later
// one would replace the earlier one without a trace. And so is a name with
// white space around it (ErrBackendNameSpaces), which the credential
// namespaces would not tell apart from the name without it. See
// CheckBackendNames.
func UnmarshalBackendConfig(data []byte, cfg *BackendConfig) error {
	err := yamlfile.First(CheckBackendConfig(data, cfg))
	if errors.Is(err, ErrDuplicateBackendName) {
		return CheckBackendNames(data) // names all shared names in one error
	}
	return err
}

// CheckBackendConfig decodes a backends.yaml document as
// UnmarshalBackendConfig does, and returns everything that refuses it
// instead of the first reason only, with the lines. cfg then holds what
// could be decoded, for a report that goes on after a problem.
func CheckBackendConfig(data []byte, cfg *BackendConfig) []yamlfile.Problem {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var problems []yamlfile.Problem
	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		problems = append(problems, yamlfile.Problem{Line: yamlfile.LineOf(err), Err: err})
	}
	index := yamlfile.NewIndex(data)
	if index.Root() == nil {
		return problems // not YAML: there are no entries to look at
	}
	names, shared := backendNameProblems(data)
	for _, p := range names {
		// A name that is no text is among the values not decoded above.
		if len(problems) == 0 || errors.Is(p.Err, ErrBackendNameSpaces) {
			problems = append(problems, p)
		}
	}
	for _, s := range shared {
		problems = append(problems, yamlfile.Problem{Line: s.at[len(s.at)-1].line, Err: sharedNamesError([]sharedName{s})})
	}
	for i, entry := range cfg.Backends {
		if err := validateHintRequiredFor(entry); err != nil {
			problems = append(problems, yamlfile.Problem{Line: index.Line("backends", i, "hint_required_for"), Err: err})
		}
	}
	return append(problems, userCredentialProblems(data)...)
}

// BackendEntry represents a single backend server configuration.
type BackendEntry struct {
	Name      string   `yaml:"name"`
	Transport string   `yaml:"transport"` // "http", "stdio", "rest" or "ssh"
	URL       string   `yaml:"url"`       // for HTTP transport
	APIKeyEnv string   `yaml:"api_key_env"`
	Command   string   `yaml:"command"` // for STDIO transport
	Args      []string `yaml:"args"`
	Hint      string   `yaml:"hint"` // optional domain-specific hint for LLM tool descriptions
	// HintRequiredFor lists the tools of this backend that run only for a
	// caller that shows it has received the hint: access classes ("write",
	// "dangerous", ...), single tools by name, or "all" for every tool. Such
	// a call is refused with the hint and a proof that is valid for the day;
	// see HintProof.
	HintRequiredFor []string          `yaml:"hint_required_for"`
	DADL            string            `yaml:"dadl"`              // path to .dadl file (for transport: rest)
	AllowPrivateURL *bool             `yaml:"allow_private_url"` // allow private/loopback base_url (default: true)
	TLSSkipVerify   bool              `yaml:"tls_skip_verify"`   // accept invalid/self-signed TLS certificates
	Options         map[string]string `yaml:"options"`           // backend-specific options (e.g. blob_ttl: "1h")
	Env             map[string]string `yaml:"env"`               // credential env remapping (DADL name → actual env var)
	// Credentials lists credential names outside the entry's namespace
	// (CREDENTIAL_<NAME>_*) that the backend's DADL may read (transport:
	// rest). Written by the operator; a DADL cannot widen it.
	Credentials []string `yaml:"credentials"`
	// AllowedHosts lists hosts besides the base_url host and its
	// registrable domain that the backend's credentials may be sent to
	// ("api.example.com" or "*.example.com"; transport: rest).
	AllowedHosts []string `yaml:"allowed_hosts"`
	ExposeTools  []string `yaml:"expose_tools"`  // tool names to also expose as direct top-level MCP tools (in addition to discover_tools)
	IncludeTools []string `yaml:"include_tools"` // when set, the ONLY tools this backend exposes (restricts the surface); honored for every transport
	// TrustAnnotations passes on the behavior hints the MCP server declares
	// for its tools (readOnlyHint, destructiveHint, idempotentHint,
	// openWorldHint) where tools/list lists them, under expose_tools. Off
	// by default: a client may skip its confirmation for a tool marked
	// read-only, so a server's claim reaches clients only where the
	// operator vouches for that server. Honored for transport: http and
	// stdio.
	TrustAnnotations bool `yaml:"trust_annotations"`
	// CredentialEnv sets environment variables of a stdio child from the
	// credential store: variable name in the child → key in the store, e.g.
	// GITHUB_PERSONAL_ACCESS_TOKEN: CREDENTIAL_GITHUB_TOKEN. The child gets
	// ToolMesh's environment plus these; with the command store, whose values
	// never enter the environment, they are the only credentials it sees.
	// A key the store does not have keeps the backend from connecting.
	// Honored for transport: stdio only.
	CredentialEnv map[string]string `yaml:"credential_env"`
	// AllowPrivateFileURL permits caller-supplied file_url parameters to resolve
	// to private/loopback/link-local addresses. Default false (independent of
	// allow_private_url, which only governs the admin-configured base_url).
	AllowPrivateFileURL *bool `yaml:"allow_private_file_url"`
	// FileURLAllowedHosts, when non-empty, restricts caller-supplied file_url
	// fetches, every redirect hop included, to this exact set of hostnames
	// (case-insensitive). Empty means no host restriction (only the
	// address-class policy above applies).
	FileURLAllowedHosts []string `yaml:"file_url_allowed_hosts"`
	// HealthCheck tunes how ToolMesh monitors the health check the backend's
	// DADL declares (spec §4.6). nil = a check at startup and on demand, no
	// polling, default thresholds. Honored for transport: rest only.
	HealthCheck *HealthCheckConfig `yaml:"health_check"`
	// UserCredentials lists credential names of the backend's DADL that
	// every user stores for themselves on the credentials page, instead of
	// the operator storing one value for all callers. A call then
	// authenticates with the calling user's value and fails, with a pointer
	// to the page, while that user has stored none. Needs
	// TOOLMESH_USER_CREDENTIALS_KEY. Honored for transport: rest; an entry
	// of another transport that sets it is refused.
	UserCredentials []UserCredential `yaml:"user_credentials"`
	// Commands is the path of the command file of a transport: ssh backend:
	// the commands it may run on its hosts, as templates with typed
	// parameters. A relative path starts at the directory of backends.yaml.
	Commands string `yaml:"commands"`
	// SSH holds the hosts, the account and the key of a transport: ssh
	// backend.
	SSH *SSHConfig `yaml:"ssh"`
}

// HealthCheckConfig is the backends.yaml health_check block: deployment
// settings for a DADL-declared health check. Whether and how often ToolMesh
// polls is deployment configuration, not part of the DADL (spec §4.6).
type HealthCheckConfig struct {
	// Enabled set to false turns monitoring off for this backend: no
	// startup check, no polling, no entry in /health. The synthetic health
	// tool stays callable. nil means true.
	Enabled *bool `yaml:"enabled"`
	// Interval is how often the check is polled, e.g. "1h". Empty means
	// every 15 minutes; "0" turns polling off, leaving the check at startup,
	// after a reload and when the tool is called.
	Interval string `yaml:"interval"`
	// DegradeAfter is the number of consecutive failed checks after which
	// the backend counts as degraded. 0 means 1.
	DegradeAfter int `yaml:"degrade_after"`
	// WarnBefore is the window before a known credential expiry in which
	// the backend is reported with a warning, e.g. "7d". Empty means 7d.
	WarnBefore string `yaml:"warn_before"`
	// AuthExpiresAt records when the configured credential expires, for
	// APIs whose check response does not say (spec §4.6 deployment
	// metadata), e.g. "2026-10-16" or "2026-10-16T23:42:00Z". A value the
	// check response reports takes precedence.
	AuthExpiresAt string `yaml:"auth_expires_at"`
}

// BackendInfo provides a summary of a backend for tool description enrichment.
//
// SpecID is an opaque identifier shared by every instance that derives from the
// same DADL spec — typically the spec's ContentHash. Two instances with the
// same SpecID expose the same set of tools and the same hint; the description
// builder collapses them into a single line so the resulting tool description
// stays compact when the operator runs several instances of one API
// (e.g. "dokuwiki-prod" and "dokuwiki-staging" against the same .dadl file).
// Leave empty for backends without an underlying DADL spec — those are
// rendered individually.
type BackendInfo struct {
	Name string
	// Description says what the backend is, sourced from the API definition
	// itself (a DADL's backend.description). It is written for whoever reads
	// the catalog and is safe to show unprompted.
	Description string
	// Hint is operator intent: guidance an admin configured for this specific
	// deployment via the backends.yaml `hint:` field — conventions to follow,
	// a page to read first, a local gotcha. Unlike Description it is
	// deployment-specific, which is why it drives the first-use notice while
	// Description drives the catalog blurb. Empty when no hint is configured.
	Hint string
	// HintRequiredFor lists the access classes and tools whose calls run
	// only for a caller that shows it has received Hint (backends.yaml
	// hint_required_for). Empty means the hint is advice only.
	HintRequiredFor []string
	SpecID          string
}

// MCPAdapter connects ToolMesh as an MCP client to external MCP servers.
// It aggregates tools from all configured backends and routes execution
// to the correct one.
type MCPAdapter struct {
	// mu guards the session and the tool list of every backend, and closed.
	// It is held for moments only, never while a backend is asked something:
	// connecting and listing run under the backend's own op lock, so that a
	// backend that is slow to answer holds up nothing but itself.
	mu sync.RWMutex
	// backends is filled when the adapter is built and not changed
	// afterwards, so the map and the entry of a backend are read without a
	// lock. The fields of a backend that do change name the lock they need.
	backends map[string]*backendConn
	creds    credentials.CredentialStore
	logger   *slog.Logger

	// sent holds the keys that go out with the requests to HTTP backends,
	// which a server may quote in an answer.
	sent dadl.SentCredentials

	// flagged holds what has been reported about a backend already, so that
	// a deprecated feature is logged once and not on every reconnect.
	flagMu  sync.Mutex
	flagged map[string]struct{}

	// probeTimeout replaces mcpProbeTimeout when set; tests shorten it.
	probeTimeout time.Duration

	// life ends when Close begins: it is the context of everything the
	// adapter does on its own account, and ends every attempt to connect a
	// backend. hard ends when Close stops waiting: it is the context of the
	// child processes of stdio backends and of the HTTP requests to the
	// others, which get a grace period to end on their own once their
	// session is closed (see Close). Both are made on first use, see
	// lifetime.
	lifeOnce   sync.Once
	life       context.Context
	lifeCancel context.CancelFunc
	hard       context.Context
	hardCancel context.CancelFunc
	// closed is set by Close; no session is opened after it. Guarded by mu.
	closed bool
	// watchers are the goroutines that keep the backends connected and their
	// tool lists current (see watchBackend), started once by Connect.
	watchOnce sync.Once
	watchers  sync.WaitGroup
	// onChange is called after the tool list of a backend has changed; see
	// OnToolSetChange.
	onChange atomic.Pointer[func()]
	// pace replaces the timing of the background work when set; tests
	// shorten it.
	pace *mcpPace
}

type backendConn struct {
	entry BackendEntry
	// session and tools are guarded by the adapter lock; discovery and
	// reconnect rewrite them. ended says that the session in place has ended
	// on its own: the backend went away or no longer knows it.
	session *mcp.ClientSession
	ended   bool
	tools   []ToolDescriptor
	// failure is the class of the failure of the last attempt to connect,
	// "" when it succeeded or there was none. Guarded by the adapter lock.
	failure toolerr.Class
	// unreplaced is the session a call last tried to replace in vain, nil
	// once the backend is connected again. The calls that waited meanwhile
	// to replace the same one do not try again.
	unreplaced *mcp.ClientSession
	// calls keeps track of the calls on the session in place; it is
	// replaced with the session (see sessionCalls). closing says that a
	// session that said nothing is being closed, and no session is opened
	// until it is (see dropSilentSession). Both are guarded by the adapter
	// lock.
	calls   *sessionCalls
	closing bool
	// include is the include_tools allow-set, or nil when the backend places
	// no restriction on its surface. It is built once at registration and
	// never mutated afterwards — unlike session and tools — so it is safe to
	// read without holding a lock.
	include map[string]bool

	// op serializes what is done to the connection of this backend:
	// connecting, connecting again and reading the tool list. It is held
	// while the backend is asked, which the adapter lock never is, and is
	// taken before the adapter lock where both are needed.
	op opLock
	// handshakeOnly remembers that the backend could only be connected with
	// the initialize handshake on a connection of its own (see openSession).
	// Guarded by op.
	handshakeOnly bool
	// listed says that a tool list of the backend has been read. Guarded by
	// op.
	listed bool
	// cursor counts the pages of tool lists that were asked for with a
	// cursor over the session in place; see renewSession. Guarded by op.
	cursor cursorLoad
	// oversized names, as the log does, the tools the latest reading left
	// out for their size. Guarded by op.
	oversized []string
	// wake tells the watcher of the backend to look at it now instead of at
	// the next interval; see MCPAdapter.wakeWatcher. want tells it that a
	// call found the backend without a session.
	wake chan struct{}
	want chan struct{}
}

// included reports whether a tool name is exposed by this backend. With no
// include_tools restriction configured (include == nil) every name is
// included; otherwise only names in the allow-set are.
func (c *backendConn) included(name string) bool {
	if c.include == nil {
		return true
	}
	return c.include[name]
}

// inputSchema returns the input schema discovery recorded for a tool, or
// nil when the backend does not offer the tool. Callers hold the adapter
// lock: every reading of the tool list rewrites it.
func (c *backendConn) inputSchema(name string) map[string]any {
	for _, t := range c.tools {
		if t.Name == name {
			return t.InputSchema
		}
	}
	return nil
}

// buildMCPIncludeSet turns an include_tools list into a lookup set, returning
// nil for an empty list ("no restriction").
//
// Unlike the REST path, entries cannot be validated here: an MCP backend's
// tool list is only known after the upstream ListTools call, which happens on
// connect. Names that match nothing upstream are reported by discoverTools.
func buildMCPIncludeSet(names []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}

// sortedBackendNames returns the names of the configured backends in
// ascending order, so that what is listed for a client comes out the same on
// every request.
func (a *MCPAdapter) sortedBackendNames() []string {
	names := make([]string, 0, len(a.backends))
	for name := range a.backends {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// BackendCount returns the number of configured MCP server backends.
func (a *MCPAdapter) BackendCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.backends)
}

// ReadBackendConfig reads the backends.yaml at configPath and decodes it
// with UnmarshalBackendConfig. A file that does not exist is an empty
// configuration, and a warning in the log.
func ReadBackendConfig(configPath string, logger *slog.Logger) (*BackendConfig, error) {
	data, err := os.ReadFile(configPath) //nolint:gosec // path from trusted config
	if err != nil {
		if os.IsNotExist(err) {
			logger.Warn("backends config not found, starting with no backends", "path", configPath)
			return &BackendConfig{}, nil
		}
		return nil, fmt.Errorf("read backends config: %w", err)
	}

	var cfg BackendConfig
	if err := UnmarshalBackendConfig(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse backends config: %w", err)
	}
	return &cfg, nil
}

// NewMCPAdapter creates an MCPAdapter from a YAML configuration file.
func NewMCPAdapter(configPath string, creds credentials.CredentialStore, logger *slog.Logger) (*MCPAdapter, error) {
	cfg, err := ReadBackendConfig(configPath, logger)
	if err != nil {
		return nil, err
	}
	return NewMCPAdapterFromEntries(cfg.Backends, creds, logger), nil
}

// NewMCPAdapterFromEntries builds an MCPAdapter from an in-memory list of
// backend entries. This is used by callers that synthesize the entry list
// outside of the global backends.yaml — most notably unit-backends, which
// declare their private MCP dependencies inside unit.yaml and never want
// those dependencies to appear in the global tool surface.
//
// REST and SSH entries are skipped because the MCPAdapter handles only MCP
// transports; non-MCP transports are wired separately by the caller. An
// entry with another transport, or none, is refused: no attempt to connect it
// could ever succeed.
func NewMCPAdapterFromEntries(entries []BackendEntry, creds credentials.CredentialStore, logger *slog.Logger) *MCPAdapter {
	adapter := newEmptyMCPAdapter(creds, logger)
	for _, entry := range entries {
		if entry.Name == "" {
			continue
		}
		if entry.Transport == transportTypeREST || entry.Transport == transportTypeSSH {
			if entry.TrustAnnotations {
				logger.Warn("trust_annotations is honored for MCP server backends only, ignoring it", "name", entry.Name, "transport", entry.Transport)
			}
			continue
		}
		if entry.Transport != transportTypeHTTP && entry.Transport != transportTypeSTDIO {
			logger.Error("backend refused: transport is missing or unknown",
				"name", entry.Name, "transport", entry.Transport)
			continue
		}
		// Refused, not ignored: the backend would otherwise run with one
		// credential for all callers where the operator asked for one per
		// user.
		if len(entry.UserCredentials) > 0 {
			logger.Error("backend refused: user_credentials is supported for transport: rest only; remove it or the backend stays off",
				"name", entry.Name, "transport", entry.Transport)
			continue
		}
		adapter.backends[entry.Name] = &backendConn{
			entry:   entry,
			include: buildMCPIncludeSet(entry.IncludeTools),
			wake:    make(chan struct{}, 1),
			want:    make(chan struct{}, 1),
		}
		logger.Info("registered backend", "name", entry.Name, "transport", entry.Transport)
		if len(entry.CredentialEnv) > 0 && entry.Transport != transportTypeSTDIO {
			logger.Warn("credential_env is honored for transport stdio only, ignoring it", "name", entry.Name, "transport", entry.Transport)
		}
	}
	return adapter
}

func newEmptyMCPAdapter(creds credentials.CredentialStore, logger *slog.Logger) *MCPAdapter {
	return &MCPAdapter{
		backends: make(map[string]*backendConn),
		creds:    creds,
		logger:   logger,
		flagged:  make(map[string]struct{}),
	}
}

// Connect establishes MCP client sessions to all configured backends.
// It should be called after NewMCPAdapter, typically during server startup.
// Backends that fail to connect are logged but do not prevent other backends
// from connecting; they are tried again in the background, which is also
// where the tool list of a connected backend is kept current (see
// watchBackend). Close ends that work.
func (a *MCPAdapter) Connect(ctx context.Context) error {
	for _, name := range a.sortedBackendNames() {
		conn := a.backends[name]
		if a.currentSession(conn) != nil {
			continue
		}
		if err := a.connectBackend(ctx, name, conn); err != nil {
			a.logger.Error("failed to connect backend", "name", name, "error", a.loggable(err))
			continue
		}
	}
	a.startWatchers()
	return nil
}

// connectBackend connects a backend that has no session. Whoever finds the
// backend connected when its turn comes, by a call or by the watcher, leaves
// that session in place.
func (a *MCPAdapter) connectBackend(ctx context.Context, name string, conn *backendConn) error {
	if err := conn.op.lock(ctx); err != nil {
		return err
	}
	defer conn.op.unlock()
	if a.currentSession(conn) != nil {
		return nil
	}
	return a.connectLocked(ctx, name, conn)
}

// connectLocked opens a session to a backend, makes it the session of the
// backend and reads the tool list over it. A session the backend had is
// ended in the background once the calls running on it have returned. A
// backend whose tool list cannot be read stays connected, with the list it
// had. The caller holds conn.op.
//
// ctx bounds how long the caller waits. The session does not end with it:
// it lives until it is replaced or the adapter is closed.
func (a *MCPAdapter) connectLocked(ctx context.Context, name string, conn *backendConn) error {
	if a.isClosed() {
		return errAdapterClosed
	}
	if a.closingSession(conn) {
		// The watcher connects the backend once the session that said
		// nothing is closed; a server that serves all of its sessions over
		// one connection would not answer a session opened before.
		return errNotConnected
	}
	// Close ends an attempt in progress, whoever started it: a backend that
	// leaves the connect unanswered must not hold up a shutdown.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(a.lifetime(), cancel)()

	a.logger.Debug("connecting to backend",
		"name", name,
		"transport", conn.entry.Transport,
		"url", LoggableEndpoint(conn.entry.URL),
		"command", conn.entry.Command,
	)

	session, release, err := a.openSession(ctx, name, conn)
	if err != nil {
		// An attempt its caller gave up says nothing about the backend.
		if class := ErrorClass(err); class != "" || !errors.Is(err, context.Canceled) {
			a.mu.Lock()
			conn.failure = class
			a.mu.Unlock()
		}
		return err
	}

	a.mu.Lock()
	if a.closed {
		// Close ran while the session was opened; nobody else would end it.
		a.mu.Unlock()
		_ = session.Close()
		release()
		return errAdapterClosed
	}
	previous := conn.session
	conn.session, conn.ended, conn.calls = session, false, &sessionCalls{}
	conn.failure, conn.unreplaced = "", nil
	// A session that ends without being closed here, because the backend
	// went away or no longer knows it, is marked as ended, and the watcher
	// then connects the backend again without a call having to fail first.
	// The goroutines are started under the lock, so that Close either waits
	// for them or has kept the session from being put in place.
	a.watchers.Go(func() {
		_ = session.Wait()
		release()
		a.sessionEnded(conn, session)
	})
	if previous != nil {
		a.retireLocked(previous)
	}
	a.mu.Unlock()
	conn.cursor = cursorLoad{}

	a.logger.Info("connected to backend", "name", name, "transport", conn.entry.Transport, "protocol", sessionRevision(session))
	a.flagDeprecated(name, conn.entry)

	// Discover tools
	if err := a.listLocked(ctx, name, conn, session); err != nil {
		a.logger.Warn("failed to discover tools", "name", name, "error", a.loggable(err))
	}

	return nil
}

// retireLocked ends a session that is no longer the session of its backend,
// in the background: closing a session waits for the calls that run on it,
// and nothing else should wait with it. The caller holds the adapter lock
// for writing and has found the adapter open.
func (a *MCPAdapter) retireLocked(session *mcp.ClientSession) {
	a.watchers.Go(func() { _ = session.Close() })
}

func (a *MCPAdapter) createTransport(ctx context.Context, entry BackendEntry) (mcp.Transport, error) {
	switch entry.Transport {
	case transportTypeHTTP:
		return a.createHTTPTransport(ctx, entry)
	case transportTypeSTDIO:
		return a.createSTDIOTransport(entry)
	default:
		return nil, fmt.Errorf("unsupported transport %q", entry.Transport)
	}
}

// createHTTPTransport builds the transport of one connection to an HTTP
// backend. ctx is the context of that connection: every request the
// transport sends ends with it (see sessionTransport).
func (a *MCPAdapter) createHTTPTransport(ctx context.Context, entry BackendEntry) (mcp.Transport, error) {
	origin, err := url.Parse(entry.URL)
	if err != nil {
		return nil, fmt.Errorf("parse MCP backend URL %q: %w", entry.URL, err)
	}
	// Every request of this client stays on the origin of the configured
	// endpoint: a redirect elsewhere is refused (mcpRedirectPolicy), and so
	// is a request to another origin from any other source, such as the
	// endpoint event of a legacy SSE server. Otherwise Go would carry the
	// Mcp-Session-Id header, and on 307/308 the JSON-RPC body, to that host.
	//
	// The client has no Timeout of its own: that would bound the streams a
	// server sends its notifications on like any call and cut them off.
	// sessionTransport bounds the requests that are calls.
	events := usesSSETransport(entry)
	httpClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			err := mcpRedirectPolicy(req, via)
			if err == nil {
				return nil
			}
			trace := traceOf(req.Context())
			if trace != nil {
				trace.unusable.Store(true)
			}
			id, method, answer := messageOf(firstRequest(req))
			if events && (trace != nil || isUnawaited(trace, id, method, answer)) {
				// The other transport marks these errors itself.
				err = fmt.Errorf("%w: %w", errCallCutOff, err)
			}
			return err
		},
		Transport: &originLockTransport{base: http.DefaultTransport, origin: origin},
	}

	// Inject API key as Bearer token if configured
	if entry.APIKeyEnv != "" {
		apiKey, err := a.creds.Get(ctx, entry.APIKeyEnv, credentials.TenantInfo{})
		if err != nil {
			return nil, toolerr.WithClass(toolerr.ClassAuth, fmt.Errorf("credential lookup for %s: %w", entry.APIKeyEnv, err))
		}
		a.sent.Add(apiKey)
		httpClient.Transport = &bearerTransport{
			base:   httpClient.Transport,
			token:  apiKey,
			origin: origin,
		}
	}

	transport := &sessionTransport{
		base:       httpClient.Transport,
		scope:      ctx,
		timeout:    mcpRequestTimeout(),
		eventsOnly: events,
	}
	httpClient.Transport = transport

	// Try SSE transport first (for legacy servers like mcp/everything),
	// fall back to Streamable HTTP if the URL doesn't end with /sse.
	//
	// The bound for one event is set for both: without a word, the one for
	// Streamable HTTP reads events of any size.
	if transport.eventsOnly {
		return &boundedTransport{Transport: &mcp.SSEClientTransport{
			Endpoint:     entry.URL,
			HTTPClient:   httpClient,
			MaxEventSize: maxMCPAnswerBytes,
		}}, nil
	}

	return &mcp.StreamableClientTransport{
		Endpoint:     entry.URL,
		HTTPClient:   httpClient,
		MaxEventSize: maxMCPAnswerBytes,
	}, nil
}

func (a *MCPAdapter) createSTDIOTransport(entry BackendEntry) (mcp.Transport, error) {
	if entry.Command == "" {
		return nil, fmt.Errorf("stdio transport requires a command")
	}
	// The child lives as long as the adapter, not as long as the context of
	// whoever connects it: a backend that is connected again while a call
	// waits for it would otherwise be ended together with that call.
	cmd := exec.CommandContext(a.untilStopped(), entry.Command, entry.Args...) //nolint:gosec // command from trusted backends config
	if len(entry.CredentialEnv) > 0 {
		extra, err := a.credentialEnv(entry)
		if err != nil {
			return nil, err
		}
		cmd.Env = append(os.Environ(), extra...)
	}
	return &tracedTransport{Transport: &boundedTransport{Transport: &mcp.CommandTransport{Command: cmd}}}, nil
}

// credentialEnv resolves the credential_env of a stdio backend into
// NAME=value pairs, sorted by name. Errors name variables and keys, never
// values. The values are read once, when the child starts; a refreshed
// credential reaches the child when it is started again.
func (a *MCPAdapter) credentialEnv(entry BackendEntry) ([]string, error) {
	names := make([]string, 0, len(entry.CredentialEnv))
	for name := range entry.CredentialEnv {
		names = append(names, name)
	}
	sort.Strings(names)

	env := make([]string, 0, len(names))
	for _, name := range names {
		key := entry.CredentialEnv[name]
		if name == "" || strings.ContainsAny(name, "=\x00") {
			return nil, fmt.Errorf("credential_env: invalid variable name %q", name)
		}
		val, _ := credentials.LookupKey(a.creds, key)
		if val == "" {
			return nil, toolerr.WithClass(toolerr.ClassAuth, fmt.Errorf("credential_env %s: key %q not found in the credential store", name, key))
		}
		env = append(env, name+"="+val)
	}
	return env, nil
}

// maxToolListPages bounds how many pages of a backend's tool list discovery
// follows. A backend that still returns a cursor after this many pages is
// taken to return one with every answer, and discovery would never end.
const maxToolListPages = 100

// The limits of a tool list. ToolMesh keeps the list for as long as the
// backend is connected, reads it again every minute and shows it to models.
const (
	// maxListedTools, maxToolListBytes and maxToolListValues bound the list
	// as a whole. Every page counts with its size as JSON and the values in
	// it, whatever is kept of it.
	maxListedTools    = 5000
	maxToolListBytes  = 16 << 20
	maxToolListValues = maxMCPAnswerValues
	// maxListedToolBytes and maxListedToolName bound one tool.
	maxListedToolBytes = 256 << 10
	maxListedToolName  = 256
)

// toolPages is the tool list of a backend as it was sent, all pages of it.
type toolPages struct {
	tools []*mcp.Tool
	// oversized names the tools left out for their size, by no more of a
	// name than a tool may have.
	oversized []string
	// pages counts the pages read, size is their size as JSON and values
	// the number of JSON values in them.
	pages, size, values int
	// cursor is the part of them that was asked for with a cursor.
	cursor cursorLoad
}

// add takes over the tools of a page up to the limits of a tool list, and
// reports whether the list is within them.
func (l *toolPages) add(page *mcp.ListToolsResult) bool {
	size, values := l.size, l.values
	count := func(part any) (int, error) {
		raw, err := json.Marshal(part)
		l.size += len(raw)
		l.values += jsonValues(raw)
		return len(raw), err
	}
	over := func() bool { return l.size > maxToolListBytes || l.values > maxToolListValues }
	rest := *page
	rest.Tools = nil
	_, _ = count(&rest)
	full := false
	for _, t := range page.Tools {
		n, err := count(t)
		switch {
		case full || over():
			full = true
		case err != nil || n > maxListedToolBytes || len(t.Name) > maxListedToolName:
			l.oversized = append(l.oversized, strings.Clone(t.Name[:min(len(t.Name), maxListedToolName)]))
		case len(l.tools) == maxListedTools:
			full = true
		default:
			l.tools = append(l.tools, t)
		}
	}
	l.pages++
	if l.pages > 1 {
		l.cursor = l.cursor.add(cursorLoad{pages: 1, bytes: l.size - size, values: l.values - values})
	}
	return !full && !over()
}

// listAllTools returns the tool list of a backend, following the cursor of
// each answer until the backend sends none. An error on any page is the
// error of the listing as a whole: a list with a gap would hide tools
// without a trace of which. A backend that still returns a cursor on page
// maxToolListPages, or lists more than the limits above, is cut off there
// with a warning and keeps the tools listed up to that point. With an error
// it returns the pages read before.
//
// The loop asks page by page instead of ranging over ClientSession.Tools,
// which follows a cursor without any bound.
func (a *MCPAdapter) listAllTools(ctx context.Context, name string, session *mcp.ClientSession) (toolPages, error) {
	var listed toolPages
	params := &mcp.ListToolsParams{}
	for page := 1; ; page++ {
		result, err := session.ListTools(ctx, params)
		if err != nil {
			if page == 1 {
				return listed, fmt.Errorf("list tools: %w", err)
			}
			return listed, fmt.Errorf("list tools, page %d: %w", page, err)
		}
		if !listed.add(result) {
			a.logger.Warn("tool list cut off: it is larger than ToolMesh keeps, the further tools are missing",
				"backend", name,
				"tools", len(listed.tools),
				"max_tools", maxListedTools,
				"max_bytes", maxToolListBytes,
				"max_values", maxToolListValues,
			)
			return listed, nil
		}
		if result.NextCursor == "" {
			return listed, nil
		}
		if page == maxToolListPages {
			a.logger.Warn("tool list cut off: the backend returns a cursor with every page, tools of further pages are missing",
				"backend", name,
				"pages", page,
				"tools", len(listed.tools),
			)
			return listed, nil
		}
		params.Cursor = result.NextCursor
	}
}

// shadowedBy names the backend that a call of tool on the backend name is
// routed to instead, or "" when the call reaches that backend. A tool is
// shadowed when its prefixed name starts with the longer name of another
// backend: tool "hub_search" of "git" is called "git_hub_search", and that
// name belongs to a backend "git_hub" (see matchBackend). The answer depends
// on the names of the backends alone, which do not change.
func (a *MCPAdapter) shadowedBy(name, tool string) string {
	owner, _, _ := a.matchBackend(name + "_" + tool)
	if owner == name {
		return ""
	}
	return owner
}

// discoverTools reads the tool list of a connected backend again; see
// listLocked.
func (a *MCPAdapter) discoverTools(ctx context.Context, name string, conn *backendConn) error {
	if err := conn.op.lock(ctx); err != nil {
		return err
	}
	defer conn.op.unlock()
	session := a.currentSession(conn)
	if session == nil {
		return errNotConnected
	}
	return a.listLocked(ctx, name, conn, session)
}

// listedTools is one reading of a backend's tool list after the checks of
// admitTools: the tools the backend exposes, and what the checks left out.
type listedTools struct {
	tools []ToolDescriptor
	// upstream holds every name the backend offered, before include_tools is
	// applied. validateSurfaceConfig needs it to tell "you excluded this
	// yourself" apart from "the backend has no such tool".
	upstream map[string]struct{}
	// raw counts what the backend sent, repeated names included.
	raw        int
	duplicates []string
	hidden     []string
	shadowed   []shadowedTool
}

// shadowedTool is a tool left out of a backend's list because its name is
// routed to another backend.
type shadowedTool struct {
	tool  string
	owner string
}

// admitTools applies the checks every reading of a tool list goes through,
// at startup and at any later time: a name is kept once, include_tools
// decides what the backend exposes, and a tool whose name is routed to
// another backend is left out, so that nothing is listed or promoted under a
// name that reaches a different backend. It reads nothing that changes and
// logs nothing; listLocked reports what it returns.
func (a *MCPAdapter) admitTools(name string, conn *backendConn, listed []*mcp.Tool) listedTools {
	out := listedTools{
		tools:    make([]ToolDescriptor, 0, len(listed)),
		upstream: make(map[string]struct{}, len(listed)),
		raw:      len(listed),
	}
	for _, t := range listed {
		// A name the backend lists more than once, on one page or across
		// pages, is kept once: a call resolves a name to one tool anyway.
		if _, dup := out.upstream[t.Name]; dup {
			out.duplicates = append(out.duplicates, t.Name)
			continue
		}
		out.upstream[t.Name] = struct{}{}

		if !conn.included(t.Name) {
			out.hidden = append(out.hidden, t.Name)
			continue
		}

		if owner := a.shadowedBy(name, t.Name); owner != "" {
			out.shadowed = append(out.shadowed, shadowedTool{tool: t.Name, owner: owner})
			continue
		}

		schema := make(map[string]any)
		if t.InputSchema != nil {
			schemaBytes, _ := json.Marshal(t.InputSchema)
			_ = json.Unmarshal(a.sent.Redact(schemaBytes), &schema)
		}
		stripHeaderAnnotations(schema)

		// The server's hints are kept only where the operator trusts them:
		// a readOnlyHint the server sets for a tool that writes would let a
		// client run it without asking its user.
		var hints *ToolAnnotations
		if conn.entry.TrustAnnotations {
			hints = upstreamAnnotations(t.Annotations)
		}

		out.tools = append(out.tools, ToolDescriptor{
			Name:        t.Name,
			Description: a.sent.RedactString(t.Description),
			InputSchema: schema,
			Backend:     "mcp:" + name,
			Annotations: hints,
		})
	}
	return out
}

// listLocked reads the tool list of a backend over session, all pages of it,
// and makes the tools the backend exposes its list (see admitTools). The
// caller holds conn.op; the adapter lock is taken only to put the list in
// place, so calls to other backends, and to this one, go on while the
// backend answers.
//
// The first reading is reported as the tools discovered. A later one that
// finds the same tools says nothing. One that finds others names what was
// added, removed and changed, runs the checks of the configuration again and
// tells whoever follows the tool set (see OnToolSetChange).
func (a *MCPAdapter) listLocked(ctx context.Context, name string, conn *backendConn, session *mcp.ClientSession) error {
	listCtx, cancel := context.WithTimeout(ctx, a.currentPace().list)
	defer cancel()
	listed, err := a.listAllTools(listCtx, name, session)
	if usesListCache(session) {
		conn.cursor = conn.cursor.add(listed.cursor)
	}
	if err != nil {
		return err
	}
	a.reportOversized(name, conn, listed.oversized)
	admitted := a.admitTools(name, conn, listed.tools)

	// The lists are compared outside the adapter lock: a large one would
	// otherwise hold up the calls to every backend for the time it takes.
	// conn.op keeps another reading from changing the list meanwhile.
	a.mu.RLock()
	before, current := conn.tools, conn.session
	a.mu.RUnlock()
	if current != session {
		return errSessionReplaced
	}
	change := diffTools(before, admitted.tools)

	a.mu.Lock()
	if conn.session != session {
		// The session was replaced or closed while the backend answered.
		a.mu.Unlock()
		return errSessionReplaced
	}
	conn.tools = admitted.tools
	a.mu.Unlock()

	first := !conn.listed
	conn.listed = true
	if !first && change.empty() {
		return nil
	}
	a.reportListing(name, conn, admitted, change, first)
	if !change.empty() {
		a.toolSetChanged()
	}
	return nil
}

// reportOversized logs which tools of a reading were left out for their
// size, when they are others than those of the reading before. The caller
// holds conn.op.
func (a *MCPAdapter) reportOversized(name string, conn *backendConn, oversized []string) {
	sort.Strings(oversized)
	shown := loggedToolNames(oversized)
	if slices.Equal(shown, conn.oversized) {
		return
	}
	conn.oversized = shown
	if len(oversized) == 0 {
		return
	}
	a.logger.Warn("tools left out for their size",
		"backend", name,
		"count", len(oversized),
		"tools", shown,
		"max_bytes", maxListedToolBytes,
		"max_name_bytes", maxListedToolName,
	)
}

// reportListing logs a reading of a tool list: what the backend sent, what
// the checks left out and, for a reading after the first, what changed.
func (a *MCPAdapter) reportListing(name string, conn *backendConn, listed listedTools, change toolListChange, first bool) {
	a.logger.Debug("raw tools from backend", "backend", name, "count", listed.raw)
	for _, tool := range listed.duplicates {
		a.logger.Debug("tool listed more than once, keeping the first", "backend", name, "tool", tool)
	}
	for _, tool := range listed.hidden {
		a.logger.Debug("tool hidden by include_tools", "backend", name, "tool", tool)
	}
	// The backend chooses how many such tools it lists, and it is reported
	// with every reading that finds another list: a bounded number of lines.
	for i, s := range listed.shadowed {
		if i == maxLoggedToolNames {
			a.logger.Warn("more tools are not reachable: their names are routed to another backend",
				"backend", name,
				"more", len(listed.shadowed)-i,
			)
			break
		}
		a.logger.Warn("tool is not reachable: its name is routed to another backend, rename one of the two backends to expose it",
			"backend", name,
			"tool", loggedToolName(s.tool),
			"routed_to", s.owner,
		)
	}
	for _, t := range listed.tools {
		a.logger.Debug("discovered tool", "backend", name, "tool", t.Name, "schema", t.InputSchema)
	}

	if len(listed.hidden) > 0 {
		a.logger.Info("tools hidden by include_tools",
			"backend", name,
			"hidden", len(listed.hidden),
			"exposed", len(listed.tools),
		)
	}
	if first {
		a.logger.Info("discovered tools", "backend", name, "count", len(listed.tools))
	} else {
		a.logger.Info("backend tool list changed",
			"backend", name,
			"count", len(listed.tools),
			"added", loggedToolNames(change.added),
			"removed", loggedToolNames(change.removed),
			"changed", loggedToolNames(change.changed),
		)
	}

	a.validateSurfaceConfig(name, conn, listed.upstream)
}

// validateSurfaceConfig reports include_tools and expose_tools entries that
// do not line up with what the backend actually offers. Neither list can be
// checked before discovery, so the check runs on the first reading of the
// tool list and on every reading that finds it changed.
//
// Nothing here is fatal: a stale entry costs the operator that one tool, and
// dropping an entire backend over it would be the harsher failure. The
// warnings exist so the mismatch is visible in the log instead of showing up
// later as a tool that mysteriously never appears.
func (a *MCPAdapter) validateSurfaceConfig(name string, conn *backendConn, upstream map[string]struct{}) {
	for _, want := range conn.entry.IncludeTools {
		if _, ok := upstream[want]; !ok {
			a.logger.Warn("include_tools entry does not match any tool from backend, skipping",
				"backend", name,
				"tool", want,
			)
		}
	}

	for _, want := range conn.entry.ExposeTools {
		if _, ok := upstream[want]; !ok {
			a.logger.Warn("expose_tools entry does not match any tool from backend, skipping",
				"backend", name,
				"tool", want,
			)
			continue
		}
		// Promoting a tool that include_tools hides would advertise a
		// top-level tool that discover_tools and execute_code cannot see.
		// PromotedTools already skips it (it reads the filtered tool list);
		// the warning tells the operator their config contradicts itself.
		if !conn.included(want) {
			a.logger.Warn("expose_tools entry is excluded by include_tools, skipping",
				"backend", name,
				"tool", want,
			)
		}
	}
}

// Execute routes a tool call to the appropriate backend via MCP.
// Tool names use underscore as separator: "backend_toolname". Where several
// backend names match, the longest wins (see matchBackend); a call that this
// backend refuses fails and is never sent to another one.
func (a *MCPAdapter) Execute(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error) {
	result, err := a.call(ctx, toolName, params)
	redactSentCredentials(result, &a.sent)
	return result, redactSentError(err, &a.sent)
}

// call is Execute without the search for credentials in the result.
func (a *MCPAdapter) call(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error) {
	a.mu.RLock()
	// Debug: log all registered backend names for matching
	registeredNames := make([]string, 0, len(a.backends))
	for name := range a.backends {
		registeredNames = append(registeredNames, name)
	}
	a.logger.DebugContext(ctx, "MCPAdapter.Execute lookup",
		"toolName", toolName,
		"registeredBackends", registeredNames,
	)
	backendName, realTool, conn := a.matchBackend(toolName)
	// The schema and the session are read under the lock: every reading of
	// the tool list rewrites the one, a reconnect the other.
	var schema map[string]any
	var session *mcp.ClientSession
	var calls *sessionCalls
	var failure toolerr.Class
	if conn != nil {
		schema = conn.inputSchema(realTool)
		session, calls, failure = conn.session, conn.calls, conn.failure
	}
	a.mu.RUnlock()

	if conn == nil {
		a.logger.WarnContext(ctx, "MCPAdapter no match",
			"toolName", toolName,
			"matchedBackend", backendName,
			"realTool", realTool,
		)
		return nil, fmt.Errorf("no backend found for tool %q", toolName)
	}

	// Enforce the include_tools allow-list at the execution boundary too, so a
	// hidden tool cannot be invoked by guessing its name even though it never
	// appears in discover_tools/execute_code.
	if !conn.included(realTool) {
		return nil, fmt.Errorf("tool %q not found in MCP backend %q", realTool, backendName)
	}

	if session == nil {
		// The watcher of the backend tries to connect it at growing
		// intervals; a call that needs the backend has it try soon.
		signal(conn.want)
		return nil, toolerr.WithClass(cmp.Or(failure, toolerr.ClassConnection), fmt.Errorf("backend %q is not connected", backendName))
	}

	// Check the arguments against the advertised input schema before the
	// call leaves ToolMesh, so a wrong name fails the way it does for a
	// REST tool, with the declared names in the message.
	if err := validateMCPParams(realTool, schema, params); err != nil {
		a.logger.WarnContext(ctx, "tool call rejected: arguments do not match the backend's input schema",
			"backend", backendName,
			"tool", realTool,
			"error", err,
		)
		return errorToolResult(err), nil
	}

	a.logger.InfoContext(ctx, "calling tool via MCP",
		"backend", backendName,
		"tool", realTool,
	)
	a.logger.DebugContext(ctx, "MCP CallTool request",
		"backend", backendName,
		"tool", realTool,
		"params", params,
	)

	result, taken, err := a.send(ctx, conn, calls, session, realTool, params)
	if err != nil {
		a.logger.DebugContext(ctx, "MCP CallTool error",
			"backend", backendName,
			"tool", realTool,
			"error", a.loggable(err),
		)

		// Auto-reconnect: if the connection died, try once to re-establish it.
		if !taken {
			a.logger.WarnContext(ctx, "backend connection lost, attempting reconnect",
				"backend", backendName,
			)

			fresh, reconnErr := a.reconnectAfter(ctx, backendName, conn, session)
			if reconnErr != nil {
				a.logger.ErrorContext(ctx, "reconnect failed",
					"backend", backendName,
					"error", a.loggable(reconnErr),
				)
				return nil, fmt.Errorf("call tool %s on backend %s (reconnect also failed): %w", realTool, backendName, withClass(reconnErr, toolerr.ClassConnection))
			}

			// Retry with the fresh session.
			result, _, err = a.send(ctx, conn, a.callsOn(conn, fresh), fresh, realTool, params)
			if err != nil {
				return nil, fmt.Errorf("call tool %s on backend %s (after reconnect): %w", realTool, backendName, withClass(err, toolerr.ClassTarget))
			}
			a.logger.InfoContext(ctx, "retry after reconnect succeeded",
				"backend", backendName,
				"tool", realTool,
			)
		} else {
			// The call was sent: this is the server's own answer, or the call
			// may have run without one.
			return nil, fmt.Errorf("call tool %s on backend %s: %w", realTool, backendName, withClass(err, toolerr.ClassTarget))
		}
	}

	if result.NeedsInput() {
		a.logger.WarnContext(ctx, "backend answered a tool call with a request for client input",
			"backend", backendName,
			"tool", realTool,
		)
		return a.inputRequiredResult(backendName, realTool, result), nil
	}

	// Convert MCP Content to our ToolResult format
	content := make([]any, 0, len(result.Content))
	for _, c := range result.Content {
		content = append(content, contentToMap(c))
	}

	// Log the full response as JSON so it is always human-readable in the log
	if !a.logger.Enabled(ctx, slog.LevelDebug) {
		// The line below is a copy of the whole answer.
	} else if respJSON, err := json.Marshal(content); err == nil {
		a.logger.DebugContext(ctx, "MCP CallTool response",
			"backend", backendName,
			"tool", realTool,
			"isError", result.IsError,
			"contentItems", len(content),
			"content", string(respJSON),
		)
	}

	out := &ToolResult{
		Content: content,
		IsError: result.IsError,
		Metadata: map[string]any{
			metadataKeyBackend:   backendName,
			metadataKeyTransport: conn.entry.Transport,
		},
	}
	if out.IsError {
		out.FailureClass = toolerr.ClassTarget
	}
	return out, nil
}

// ListTools aggregates tools from all backends, prefixed with the backend name.
func (a *MCPAdapter) ListTools(ctx context.Context) ([]ToolDescriptor, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	var all []ToolDescriptor
	for _, name := range a.sortedBackendNames() {
		conn := a.backends[name]
		for _, tool := range conn.tools {
			all = append(all, ToolDescriptor{
				Name:        name + "_" + tool.Name,
				Description: tool.Description,
				InputSchema: tool.InputSchema,
				Backend:     "mcp:" + name,
			})
		}
	}

	return all, nil
}

// Healthy checks if at least one backend is configured and connected.
func (a *MCPAdapter) Healthy(_ context.Context) error {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if len(a.backends) == 0 {
		return fmt.Errorf("no backends configured")
	}

	for name, conn := range a.backends {
		if conn.session != nil {
			return nil // at least one connected
		}
		a.logger.Warn("backend not connected", "name", name)
	}

	return fmt.Errorf("no backends connected")
}

// send calls a tool over session. taken is false when the call failed
// because the session was over and has not reached a tool; it may then be
// sent over another session.
//
// A call that the backend refused with an HTTP status, or answered with
// something that is no MCP message, fails alone. The server may mean with it
// that it takes no request over this session any more, so the watcher asks
// the session soon, and replaces it when the server refuses that as well. It
// does so too when the connection ended before the answer was there. A
// server that says that it does not know the session is asked at once: if it
// says so of a ping too, the call may be sent again.
func (a *MCPAdapter) send(ctx context.Context, conn *backendConn, calls *sessionCalls, session *mcp.ClientSession, tool string, args map[string]any) (result *mcp.CallToolResult, taken bool, err error) {
	trace := &callTrace{}
	// The SDK writes the revision of the session into the parameters: they
	// are of no use for another one.
	params := &mcp.CallToolParams{Name: tool, Arguments: args}
	result, err = calls.call(context.WithValue(ctx, callTraceKey{}, trace), session, params)
	if err == nil {
		return result, true, nil
	}
	if trace.unknownSession.Load() && a.forgotten(ctx, session) {
		return nil, false, err
	}
	if trace.badAnswer() || trace.sent.Load() && ctx.Err() == nil && !answeredByBackend(err) && !unanswered(err) {
		a.wakeWatcher(conn)
	}
	if status := int(trace.refused.Load()); status != 0 && !answeredByBackend(err) {
		err = toolerr.WithClass(toolerr.ClassOfCode("", status), err)
	}
	return nil, !trace.notTaken(err), err
}

// forgotten asks the server of a session, which answered a call with the 404
// of a server that does not know the session, whether it still knows it. It
// reports true when the server says the same of a ping, unless it says with
// it that it has no pings, and when the session has ended since.
func (a *MCPAdapter) forgotten(ctx context.Context, session *mcp.ClientSession) bool {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(a.currentPace().ping, mcpPingTimeout))
	defer cancel()
	var refused atomic.Int32
	err := session.Ping(noteRefusal(ctx, &refused), nil)
	if refused.Load() != http.StatusNotFound {
		return errors.Is(err, mcp.ErrSessionMissing) || errors.Is(err, mcp.ErrConnectionClosed)
	}
	var failure *jsonrpc.Error
	return !errors.As(err, &failure) || failure.Code != jsonrpc.CodeMethodNotFound
}

// reconnectBackend closes the session of a backend and establishes a new one.
func (a *MCPAdapter) reconnectBackend(ctx context.Context, name string) error {
	conn, ok := a.backends[name]
	if !ok {
		return fmt.Errorf("backend %q not found", name)
	}
	_, err := a.reconnectAfter(ctx, name, conn, a.currentSession(conn))
	return err
}

// reconnectAfter replaces the session of a backend after failed, the session
// a request found closed, and returns the session to go on with. Whoever
// finds the session already replaced, by another call or by the watcher of
// the backend, gets that one: several calls that fail on one lost connection
// open one new connection, not one each.
//
// The old session stays in place until the new one replaces it, and is ended
// in the background. When no connection can be made, the backend is left
// without a session, so that the calls after this one, and those that waited
// for the attempt, fail at once instead of each waiting for a connect, and
// its watcher tries again in the background.
func (a *MCPAdapter) reconnectAfter(ctx context.Context, name string, conn *backendConn, failed *mcp.ClientSession) (*mcp.ClientSession, error) {
	if err := conn.op.lock(ctx); err != nil {
		return nil, err
	}
	defer conn.op.unlock()

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil, errAdapterClosed
	}
	current := conn.session
	if current != nil && current != failed {
		a.mu.Unlock()
		return current, nil
	}
	if failed != nil && conn.unreplaced == failed {
		class := cmp.Or(conn.failure, toolerr.ClassConnection)
		a.mu.Unlock()
		return nil, toolerr.WithClass(class, errNotConnected)
	}
	a.mu.Unlock()

	if err := a.connectLocked(ctx, name, conn); err != nil {
		a.dropSession(conn, current)
		if ctx.Err() == nil {
			a.mu.Lock()
			conn.unreplaced = failed
			a.mu.Unlock()
		}
		a.wakeWatcher(conn)
		return nil, err
	}
	session := a.currentSession(conn)
	if session == nil {
		return nil, errAdapterClosed
	}
	return session, nil
}

// Close terminates all backend sessions and ends the background work of the
// adapter. It returns when that work has stopped; no session is opened
// afterwards.
//
// Sessions are closed in order: a call that is running may return, and the
// child of a stdio backend may end on its own once its input is closed.
// What has not ended after the grace period is cut off: the requests a
// backend leaves unanswered, and the children that are still there.
func (a *MCPAdapter) Close() {
	a.mu.Lock()
	a.closed = true
	sessions := make(map[string]*mcp.ClientSession, len(a.backends))
	for name, conn := range a.backends {
		if conn.session != nil {
			sessions[name] = conn.session
			conn.session = nil
		}
	}
	a.mu.Unlock()

	// Ending the lifetime first lets a connect or a listing in progress give
	// up at once instead of running into its timeout.
	a.lifetime()
	a.lifeCancel()
	halt := time.AfterFunc(a.currentPace().closeGrace, a.hardCancel)
	for name, session := range sessions {
		_ = session.Close()
		a.logger.Info("disconnected backend", "name", name)
	}
	a.watchers.Wait()
	halt.Stop()
	a.hardCancel()
}

// BackendSummaries returns name and hint for each registered backend.
// Used to enrich MCP tool descriptions so LLMs know what backends are available.
func (a *MCPAdapter) BackendSummaries() []BackendInfo {
	a.mu.RLock()
	defer a.mu.RUnlock()

	infos := make([]BackendInfo, 0, len(a.backends))
	for _, name := range a.sortedBackendNames() {
		conn := a.backends[name]
		infos = append(infos, BackendInfo{
			Name:            conn.entry.Name,
			Hint:            conn.entry.Hint,
			HintRequiredFor: conn.entry.HintRequiredFor,
		})
	}
	return infos
}

// PromotedTools returns one Promotion per tool that connected backends opted
// to expose as a direct top-level MCP tool (configured via backends.yaml
// expose_tools). Descriptor.Name is the bare tool name from the upstream
// MCP server; Canonical is "<backend>_<tool>" so the composite can dispatch.
// Names listed in expose_tools that have not yet been discovered (e.g. a
// backend that is still reconnecting) are silently skipped here; the
// late-bind on every call lets discovery catch up without restart.
func (a *MCPAdapter) PromotedTools() []Promotion {
	a.mu.RLock()
	defer a.mu.RUnlock()

	var out []Promotion
	for _, name := range a.sortedBackendNames() {
		conn := a.backends[name]
		if len(conn.entry.ExposeTools) == 0 {
			continue
		}
		known := make(map[string]ToolDescriptor, len(conn.tools))
		for _, t := range conn.tools {
			known[t.Name] = t
		}
		for _, want := range conn.entry.ExposeTools {
			t, ok := known[want]
			if !ok {
				continue
			}
			out = append(out, Promotion{
				Descriptor: ToolDescriptor{
					Name:        t.Name,
					Description: t.Description,
					InputSchema: t.InputSchema,
					Backend:     "mcp:" + name,
					Access:      t.Access,
					Annotations: t.Annotations,
				},
				Canonical: name + "_" + t.Name,
			})
		}
	}
	return out
}

// RegisterTools adds tools for a specific backend (used during discovery or testing).
func (a *MCPAdapter) RegisterTools(backendName string, tools []ToolDescriptor) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if conn, ok := a.backends[backendName]; ok {
		conn.tools = tools
		a.logger.Info("registered tools for backend",
			"backend", backendName,
			"count", len(tools),
		)
	}
}

// LookupTool returns the descriptor for a tool owned by one of the connected
// MCP backends. Tools surface here with the backend prefix already applied
// ("backendname_tooltoolname"). Upstream MCP servers do not currently emit
// an access classification, so the returned descriptor's Access is empty —
// policies that need an explicit value should treat it as unclassified.
//
// The backend is the one Execute sends the call to (see matchBackend). A
// tool that backend does not list is not found, whatever a backend with a
// shorter name lists.
func (a *MCPAdapter) LookupTool(toolName string) (ToolDescriptor, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	name, realTool, conn := a.matchBackend(toolName)
	if conn == nil {
		return ToolDescriptor{}, false
	}
	for _, t := range conn.tools {
		if t.Name == realTool {
			return ToolDescriptor{
				Name:        toolName,
				Description: t.Description,
				InputSchema: t.InputSchema,
				Backend:     "mcp:" + name,
				Access:      t.Access,
			}, true
		}
	}
	return ToolDescriptor{}, false
}

// matchBackend finds the backend a tool name is routed to: one whose name
// plus "_" starts the tool name. It returns the backend name, the real tool
// name (without the prefix) and the connection; conn is nil when no backend
// matches. Callers hold the adapter lock.
//
// Where the names of several backends match, as "git" and "git_hub" both do
// for "git_hub_search", the longest name wins, the rule of
// CompositeBackend.longestPrefix. The choice depends on the backend names
// alone, never on which backend offers the tool: a name that starts with
// "git_hub_" belongs to "git_hub" also when "git_hub" has no tool "search"
// and "git" has a tool "hub_search". The call then fails as a tool "git_hub"
// does not have; it does not fall back to "git". The executor names the
// backend of a call by the same rule when it checks the caller's rights, so
// a fallback would run the call on a backend those rights were not checked
// for. Discovery leaves a tool that this rule makes unreachable out of the
// shorter backend's list (see discoverTools).
func (a *MCPAdapter) matchBackend(toolName string) (name, realTool string, conn *backendConn) {
	for candidate, c := range a.backends {
		if !strings.HasPrefix(toolName, candidate+"_") {
			continue
		}
		// Two names that both match differ in length, so the result does
		// not depend on the order of the map.
		if conn == nil || len(candidate) > len(name) {
			name, conn = candidate, c
		}
	}
	if conn == nil {
		return "", toolName, nil
	}
	return name, strings.TrimPrefix(toolName, name+"_"), conn
}

// contentToMap converts an MCP Content interface to a JSON-friendly map.
func contentToMap(c mcp.Content) map[string]any {
	data, err := json.Marshal(c)
	if err != nil {
		return map[string]any{schemaKeyType: contentTypeText, contentTypeText: fmt.Sprintf("[marshal error: %s]", err)}
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return map[string]any{schemaKeyType: contentTypeText, contentTypeText: string(data)}
	}
	return m
}

// envDuration reads a duration in seconds from an environment variable,
// falling back to the provided default if unset or unparsable.
func envDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return fallback
}

// bearerTransport injects an Authorization header into HTTP requests to the
// configured MCP endpoint. It sits below the http.Client redirect logic, so
// Go's own header stripping on redirects never sees the header; the
// transport therefore adds it only for requests to the origin of the
// configured endpoint (scheme, host and port, or the https form of an http
// endpoint on the same host), never to a host a redirect or a server-sent
// endpoint URL names.
type bearerTransport struct {
	base   http.RoundTripper
	token  string
	origin *url.URL
}

// RoundTrip implements http.RoundTripper by adding a Bearer token header
// for requests to the endpoint's origin.
func (t *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !onEndpointOrigin(t.origin, req.URL) {
		return t.base.RoundTrip(req)
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(req)
}

// mcpSchemeHTTPS is the https scheme name for the endpoint origin checks.
const mcpSchemeHTTPS = "https"

// onEndpointOrigin reports whether u is on the origin of the MCP endpoint:
// the same scheme, host and port, or the https form of an http endpoint on
// the same host with default ports.
func onEndpointOrigin(endpoint, u *url.URL) bool {
	if endpoint == nil || u == nil || !strings.EqualFold(endpoint.Hostname(), u.Hostname()) {
		return false
	}
	ep, up := mcpEndpointPort(endpoint), mcpEndpointPort(u)
	if strings.EqualFold(endpoint.Scheme, u.Scheme) {
		return ep == up
	}
	return strings.EqualFold(endpoint.Scheme, urlSchemeHTTP) && strings.EqualFold(u.Scheme, mcpSchemeHTTPS) && ep == "80" && up == "443"
}

// mcpEndpointPort returns the explicit port of u or its scheme's default.
func mcpEndpointPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case mcpSchemeHTTPS:
		return "443"
	case urlSchemeHTTP:
		return "80"
	}
	return ""
}

// mcpRedirectPolicy bounds redirects of MCP-over-HTTP requests: at most 10
// hops, and only within the origin of the first request (same scheme, host
// and port, or from http to https on the same host with default ports). A
// redirect to another origin, or from https to http, is refused rather than
// followed without the token: Go would still send the Mcp-Session-Id header
// and, on 307/308, the JSON-RPC body there.
func mcpRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	if len(via) > 0 && !onEndpointOrigin(via[0].URL, req.URL) {
		return fmt.Errorf("redirect to %s://%s refused: MCP backend requests stay on the origin of the configured url", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// originLockTransport refuses every request that is not on the origin of
// the configured MCP endpoint, wherever its URL came from: a redirect, or an
// endpoint a legacy SSE server announces.
type originLockTransport struct {
	base   http.RoundTripper
	origin *url.URL
}

// RoundTrip implements http.RoundTripper.
func (t *originLockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !onEndpointOrigin(t.origin, req.URL) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("MCP backend request to %s://%s refused: it is not the origin of the configured url", req.URL.Scheme, req.URL.Host)
	}
	return t.base.RoundTrip(req)
}
