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

package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/guidance"
	"github.com/DunkelCloud/ToolMesh/internal/health"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/DunkelCloud/ToolMesh/internal/userlimit"
	"github.com/redis/go-redis/v9"
)

// Server is the ToolMesh MCP server that handles Streamable HTTP transport,
// OAuth 2.1 authentication, and tool call routing.
type Server struct {
	handler    *Handler
	cfg        *config.Config
	logger     *slog.Logger
	tokenStore auth.TokenStore
	// users and apiKeys are the stores of users.yaml and apikeys.yaml in
	// force, nil without the file. A reload replaces them while requests run
	// (SetUserStore, SetAPIKeyStore), so a handler loads each one once and
	// decides on that snapshot.
	users   atomic.Pointer[auth.UserStore]
	apiKeys atomic.Pointer[auth.APIKeyStore]
	// guidance is what the operator tells the models (see SetGuidance).
	guidance atomic.Pointer[guidance.Set]
	// approverKey reports whether a key, by its SHA-256, belongs to an
	// approver; nil without approvers (see SetApproverKeyCheck).
	approverKey func(keySHA256 string) bool
	rateLimiter *auth.DCRRateLimiter
	// revokeLimiter limits revocation requests per client address.
	revokeLimiter *auth.AddressRateLimiter
	// cimd fetches and caches client ID metadata documents; cimdLimiter
	// limits the fetches one client address can cause.
	cimd          *cimdFetcher
	cimdLimiter   *auth.AddressRateLimiter
	loginThrottle *auth.LoginThrottle
	// bearerThrottle limits failed bearer credentials per client address.
	bearerThrottle *auth.LoginThrottle
	callerClasses  *config.CallerClasses
	metrics        *metrics.Registry
	// unsent bounds the answers that wait for clients to read them (see
	// roomForAnswer).
	unsent       *userlimit.Limit
	blobStore    *blob.Store
	uploadLimits blob.UploadLimits
	health       HealthReporter

	// unlistedProxyWarned is when warnLimitBehindUnlistedProxy last logged,
	// in Unix nanoseconds; 0 means never.
	unlistedProxyWarned atomic.Int64

	// ownerFP caches the credential fingerprint of the single-password
	// owner for the password it was derived from (ownerFPFor).
	ownerFPMu  sync.Mutex
	ownerFP    string
	ownerFPFor string
}

// HealthReporter supplies the backend health /health reports.
type HealthReporter interface {
	Report() health.Report
}

// SetHealthReporter makes /health report backend health — a degraded or
// warning status naming the affected backends — instead of a bare ok.
func (s *Server) SetHealthReporter(h HealthReporter) {
	s.health = h
}

// SetBlobStore enables the file broker upload endpoint (POST /files/upload).
// Uploads are authenticated with the same credentials as the MCP endpoint;
// the storage mechanics live in the blob store itself.
func (s *Server) SetBlobStore(store *blob.Store, limits blob.UploadLimits) {
	s.blobStore = store
	s.uploadLimits = limits
}

// NewServer creates a new MCP server. The metrics registry is optional; pass
// nil to disable instrumentation.
func NewServer(handler *Handler, cfg *config.Config, logger *slog.Logger, tokenStore auth.TokenStore, userStore *auth.UserStore, apiKeys *auth.APIKeyStore, rateLimiter *auth.DCRRateLimiter, callerClasses *config.CallerClasses, m *metrics.Registry) *Server {
	if len(cfg.CORSAllowedOrigins) == 0 {
		logger.Warn("TOOLMESH_CORS_ORIGINS not set: CORS will reflect any origin (open policy)")
	}
	s := &Server{
		handler:        handler,
		cfg:            cfg,
		logger:         logger,
		tokenStore:     tokenStore,
		rateLimiter:    rateLimiter,
		revokeLimiter:  auth.NewRevokeRateLimiter(nil),
		cimd:           newCIMDFetcher(cimdHTTPClient(cimdTransport())),
		cimdLimiter:    auth.NewClientMetadataRateLimiter(nil),
		loginThrottle:  auth.NewLoginThrottle(loginThrottleConfig(cfg), nil, logger),
		bearerThrottle: auth.NewLoginThrottle(bearerThrottleConfig(cfg), nil, logger),
		callerClasses:  callerClasses,
		metrics:        m,
		unsent:         userlimit.New(maxUnsentBytes, 0, maxUnsentBytes),
	}
	s.users.Store(userStore)
	s.apiKeys.Store(apiKeys)
	return s
}

// SetUserStore puts users in force as the users of users.yaml, in place of
// the ones loaded before; nil means there is no users.yaml. Requests already
// running finish on the store they started with. Tokens are resolved against
// the new users from their next request or refresh on: a user who is gone or
// whose password_hash changed loses access then.
func (s *Server) SetUserStore(users *auth.UserStore) {
	s.users.Store(users)
}

// UserStore returns the users of users.yaml in force, nil without the file.
func (s *Server) UserStore() *auth.UserStore {
	return s.users.Load()
}

// SetAPIKeyStore puts keys in force as the keys of apikeys.yaml, in place of
// the ones loaded before; nil means there is no apikeys.yaml, which lets
// TOOLMESH_API_KEY apply. Requests already running finish on the store they
// started with.
func (s *Server) SetAPIKeyStore(keys *auth.APIKeyStore) {
	s.apiKeys.Store(keys)
}

// APIKeyStore returns the keys of apikeys.yaml in force, nil without the file.
func (s *Server) APIKeyStore() *auth.APIKeyStore {
	return s.apiKeys.Load()
}

// UseRedisLoginThrottle moves the failed-login counters and the counts of
// revocation requests and of metadata document fetches from process memory,
// where NewServer keeps them, to Redis, so the limits hold across replicas
// and restarts. Call it before the server starts handling requests.
func (s *Server) UseRedisLoginThrottle(rdb *redis.Client) {
	s.loginThrottle = auth.NewLoginThrottle(loginThrottleConfig(s.cfg), rdb, s.logger)
	s.bearerThrottle = auth.NewLoginThrottle(bearerThrottleConfig(s.cfg), rdb, s.logger)
	s.revokeLimiter = auth.NewRevokeRateLimiter(rdb)
	s.cimdLimiter = auth.NewClientMetadataRateLimiter(rdb)
}

// bearerThrottleConfig limits failed bearer credentials per client address
// (TOOLMESH_APIKEY_MAX_FAILURES_PER_IP) within the window of the password
// login, in counters of their own. There is no account to count against: a
// bearer credential names none.
func bearerThrottleConfig(cfg *config.Config) auth.LoginThrottleConfig {
	return auth.LoginThrottleConfig{
		MaxFailuresPerIP: cfg.APIKeyMaxFailuresPerIP,
		Window:           time.Duration(cfg.LoginFailureWindow) * time.Second,
		Namespace:        "bearer",
	}
}

// errBearerThrottled is returned by authenticate when the client address has
// used up its failed bearer attempts.
type errBearerThrottled struct {
	retryAfter time.Duration
}

func (e *errBearerThrottled) Error() string {
	return "too many failed authentication attempts"
}

// writeThrottled answers a request refused by the bearer throttle and
// reports whether err was such a refusal.
func writeThrottled(w http.ResponseWriter, err error, body func(msg string)) bool {
	var throttled *errBearerThrottled
	if !errors.As(err, &throttled) {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(throttled.retryAfter)))
	body("Too many failed authentication attempts. Try again in " + humanWait(retryAfterSeconds(throttled.retryAfter)) + ".")
	return true
}

func loginThrottleConfig(cfg *config.Config) auth.LoginThrottleConfig {
	return auth.LoginThrottleConfig{
		MaxFailuresPerUserIP: cfg.LoginMaxFailuresPerUserIP,
		MaxFailuresPerUser:   cfg.LoginMaxFailuresPerUser,
		MaxFailuresPerIP:     cfg.LoginMaxFailuresPerIP,
		Window:               time.Duration(cfg.LoginFailureWindow) * time.Second,
	}
}

// SetupRoutes registers all HTTP routes on the given mux.
func (s *Server) SetupRoutes(mux *http.ServeMux) {
	mux.HandleFunc(pathMCP, s.cors(s.handleMCP))
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.cors(s.handleOAuthMetadata))
	mux.HandleFunc(pathProtectedResource, s.cors(s.handleProtectedResource))
	mux.HandleFunc(pathProtectedResource+pathMCP, s.cors(s.handleProtectedResourceMCP))
	mux.HandleFunc("/register", s.cors(s.handleRegister))
	mux.HandleFunc("/authorize", s.cors(s.handleAuthorize))
	mux.HandleFunc("/token", s.cors(s.handleToken))
	mux.HandleFunc(pathRevoke, s.cors(s.handleRevoke))
	mux.HandleFunc("/health", s.cors(s.handleHealth))
	if s.blobStore != nil {
		mux.HandleFunc("/files/upload", s.cors(s.handleFileUpload))
		mux.HandleFunc(blob.UploadURLPathPrefix, s.handleUploadURL)
		mux.HandleFunc(blob.PathPrefix, s.handleBlobs)
	}
	// Registered last: "/" is the catch-all, so every pattern above still wins.
	mux.HandleFunc("/", s.cors(s.handleRoot))
}

// handleFileUpload guards the broker upload endpoint with MCP authentication
// and delegates the multipart mechanics to the blob store (DADL spec §6.2.3).
// The file counts against the quota of the authenticated user.
func (s *Server) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	s.blobStore.HandleUpload(w, r, s.uploadLimits, user.UserID)
}

// handleBlobs serves blob download and deletion (DADL spec §6.2.3). GET and
// HEAD are capability-based: the unguessable blob ID is the only credential,
// bounded by the TTL — this is deliberate so download URLs can be handed to
// backends (e.g. via a #url handle) without sharing MCP credentials. DELETE is
// destructive and has no capability use case, so it additionally requires MCP
// authentication; a party that merely holds a blob ID cannot destroy it.
//
// Only the user a blob was created for may delete it.
func (s *Server) handleBlobs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		user, ok := s.requireUser(w, r)
		if !ok {
			return
		}
		r = r.WithContext(blob.WithRequester(r.Context(), user.UserID))
	}
	s.blobStore.ServeHTTP(w, r)
}

// requireAuth enforces MCP authentication. It returns true when the request
// may proceed and, on failure, writes the response itself: 401 for a missing
// or rejected credential, 503 when the credential could not be checked. A
// server without any credential configured rejects every request.
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	_, ok := s.requireUser(w, r)
	return ok
}

// requireUser is requireAuth for handlers that need to know who the caller
// is. The user is nil exactly when ok is false.
func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (user *userctx.UserContext, ok bool) {
	user, err := s.authenticate(r)
	if writeThrottled(w, err, func(msg string) { http.Error(w, msg, http.StatusTooManyRequests) }) {
		return nil, false
	}
	if err != nil {
		w.Header().Set("Retry-After", authUnavailableRetryAfter)
		http.Error(w, msgAuthUnavailable, http.StatusServiceUnavailable)
		return nil, false
	}
	if user.Authenticated {
		return user, true
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="toolmesh"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return nil, false
}

// cors wraps a handler with CORS headers.
// If CORSAllowedOrigins is configured, only matching origins are reflected.
// Otherwise, falls back to reflecting any origin for backwards compatibility.
func (s *Server) cors(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		// Always set Vary: Origin so caching proxies key on origin (M-1).
		w.Header().Add("Vary", "Origin")

		if origin != "" {
			allowed := false
			if len(s.cfg.CORSAllowedOrigins) > 0 {
				if s.originAllowed(origin) {
					allowed = true
				}
			} else {
				// No allowlist configured — reflect origin but do NOT set
				// Allow-Credentials to prevent CSRF-like attacks (H-2).
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}

			// Only set credentials and full CORS headers when origin is explicitly allowed (L-8).
			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Protocol-Version, Mcp-Method, Mcp-Name")
				// Without this a client running in a browser cannot read the
				// challenge of a 401 and has to guess where the metadata is.
				w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate")
				w.Header().Set("Access-Control-Max-Age", "86400")
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next(w, r)
	}
}

// originAllowed checks whether the given origin matches any entry in the
// configured CORS allowlist. Entries can be exact domains or use a "*."
// prefix for subdomain matching.
func (s *Server) originAllowed(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return false
	}

	for _, allowed := range s.cfg.CORSAllowedOrigins {
		if allowed == origin {
			return true
		}
		if strings.HasPrefix(allowed, "*.") {
			// Wildcard subdomain match: "*.example.com" matches "https://foo.example.com"
			// but NOT "https://evil-example.com" (H-1).
			domain := allowed[2:] // "example.com"
			if hostname == domain || strings.HasSuffix(hostname, "."+domain) {
				return true
			}
		}
	}
	return false
}

// handleMCP processes MCP Streamable HTTP requests.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		// A browser that was handed this URL gets a page explaining what the
		// endpoint is, instead of a bare "Method not allowed" that reads like
		// a broken service. Only Accept: text/html takes that branch — MCP
		// clients attempting a server-initiated SSE stream send
		// text/event-stream and keep the 405 below, since we do not support
		// server-initiated events.
		if wantsHTML(r) {
			s.logger.DebugContext(ctx, "mcp browser GET served landing page")
			s.serveLanding(w, r)
			return
		}
		s.logger.DebugContext(ctx, "mcp GET request rejected (SSE not supported)")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// A browser names the page a request comes from. Where the operator has
	// said which pages may talk to this server, a request from any other is
	// refused before its credential is looked at. Clients that are no
	// browser send no Origin and are not affected.
	if origin := r.Header.Get("Origin"); origin != "" && len(s.cfg.CORSAllowedOrigins) > 0 && !s.originAllowed(origin) {
		s.logger.InfoContext(ctx, "mcp request rejected: origin not allowed", logKeyRemote, auth.ClientIP(r), "origin", truncateForLog(origin))
		writeJSON(w, http.StatusForbidden, jsonRPCErrorEnvelope(nil, codeInvalidRequest, "Origin not allowed"))
		return
	}

	// Authenticate
	uc, err := s.authenticate(r)
	if writeThrottled(w, err, func(msg string) {
		writeJSON(w, http.StatusTooManyRequests, jsonRPCErrorEnvelope(nil, -32000, msg))
	}) {
		return
	}
	if err != nil {
		// The credential was not judged, so this is not a 401: a client told
		// that its token is invalid would throw the token away.
		w.Header().Set("Retry-After", authUnavailableRetryAfter)
		writeJSON(w, http.StatusServiceUnavailable, jsonRPCErrorEnvelope(nil, -32000, msgAuthUnavailable))
		return
	}
	if !uc.Authenticated {
		presented := extractBearer(r) != ""
		credential := credentialNone
		if presented {
			credential = credentialRejected
		}
		s.logger.InfoContext(ctx, "mcp request rejected: unauthorized", logKeyRemote, auth.ClientIP(r), logKeyCredential, credential)
		s.writeMCPUnauthorized(w, presented)
		return
	}

	ctx = userctx.WithUserContext(ctx, uc)

	// L-2: Validate Content-Type
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		s.writeJSONRPCError(w, nil, -32700, "Content-Type must be application/json")
		return
	}

	// M-2: Limit request body size
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10 MB

	// Parse JSON-RPC request
	var req jsonRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeJSONRPCError(w, nil, -32700, "Parse error")
		return
	}
	if !validRequestID(req.ID) {
		s.writeJSONRPCError(w, nil, codeInvalidRequest, fmt.Sprintf("the id of a request has to be a number or a string of at most %d bytes", maxRequestIDBytes))
		return
	}

	s.logger.DebugContext(ctx, "mcp request payload", "method", req.Method, "id", req.ID, "params", redactedForLog{req.Params})

	// JSON-RPC notifications have no "id" field.
	// Per MCP Streamable HTTP spec, respond with 202 Accepted (no body).
	// Nothing is done with a notification, and no revision asks for routing
	// headers on one; a header that is there and names another method than
	// the body is refused all the same.
	if req.ID == nil {
		if perr := checkMethodHeader(r, req.Method, false); perr != nil {
			s.rejectRequest(w, r, &req, perr)
			return
		}
		s.recordRequest(r, &req, eraHandshake, false)
		s.logger.InfoContext(ctx, "mcp notification", "method", truncateForLog(req.Method))
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// Which generation of the protocol the request belongs to is decided
	// from the request alone, and what its headers say has to be what its
	// body says before anything is executed.
	era, perr := negotiateProtocol(r, &req)
	if perr == nil {
		perr = validateRequest(r, &req, era, len(s.Guidance().Skills()) > 0)
	}
	if perr != nil {
		s.rejectRequest(w, r, &req, perr)
		return
	}
	req.era = era
	s.recordRequest(r, &req, era, false)
	s.logger.InfoContext(ctx, "mcp request", "method", truncateForLog(req.Method), "id", loggedID(req.ID), "protocol", metricsProtocol(r, era, false))

	switch {
	case req.Method == methodToolsList:
		s.handleToolsList(w, ctx, &req)
	case req.Method == methodToolsCall:
		s.serveToolsCall(w, r, ctx, &req)
	case era == eraStateless && req.Method == methodDiscover:
		s.handleDiscover(w, &req)
	case era == eraStateless && req.Method == methodSubscriptionsListen:
		s.handleSubscriptionsListen(w, r, &req)
	case era == eraHandshake && req.Method == methodInitialize:
		s.handleInitialize(w, &req)
	case era == eraHandshake && req.Method == methodPing:
		s.writeResult(w, &req, map[string]any{})
	case s.serveSkills(w, ctx, &req):
	default:
		s.writeError(w, &req, codeMethodNotFound, methodNotFoundMessage(&req))
	}
}

// maxRequestIDBytes is how long the id of a request may be. The answer repeats
// it, also one that says nothing else, where it would get around the bound on
// unread answers (see roomForAnswer).
const maxRequestIDBytes = 1024

// validRequestID reports whether id is one that JSON-RPC and MCP allow, or
// nil, which is that of a notification.
func validRequestID(id any) bool {
	switch v := id.(type) {
	case nil, float64:
		return true
	case string:
		return len(v) <= maxRequestIDBytes
	default:
		return false
	}
}

// rejectRequest answers a request that is turned away over its protocol
// revision or its routing headers, before anything of it was executed.
func (s *Server) rejectRequest(w http.ResponseWriter, r *http.Request, req *jsonRPCRequest, perr *rpcError) {
	s.recordRequest(r, req, eraHandshake, true)
	s.logger.InfoContext(r.Context(), "mcp request rejected: protocol",
		"method", truncateForLog(req.Method), "id", loggedID(req.ID), oauthCode, perr.code, logKeyReason, perr.message, logKeyRemote, auth.ClientIP(r))
	envelope := jsonRPCErrorEnvelope(req.ID, perr.code, perr.message)
	if perr.data != nil {
		envelope[outcomeError].(map[string]any)["data"] = perr.data
	}
	writeJSON(w, perr.status, envelope)
}

// methodNotFoundMessage is the answer to a method the endpoint does not
// have in the generation of the request. A client that sends initialize
// while naming the stateless revision is told which revisions are spoken:
// it may have no other way to find out.
func methodNotFoundMessage(req *jsonRPCRequest) string {
	msg := "Method not found: " + echoValue(req.Method)
	if req.era == eraStateless && req.Method == methodInitialize {
		msg += ". Protocol version " + protocolVersion20260728 + " has no initialize handshake; this server speaks " +
			strings.Join(supportedProtocolVersions, " and ") + ", the older one with initialize and without a protocol version in _meta"
	}
	return msg
}

// serveToolsCall runs a tools/call. That the headers of the request name
// the same tool as its body has been checked before it gets here.
func (s *Server) serveToolsCall(w http.ResponseWriter, r *http.Request, ctx context.Context, req *jsonRPCRequest) {
	name, arguments, ok := toolCallParams(req)
	if !ok {
		s.writeError(w, req, codeInvalidParams, "Invalid params")
		return
	}
	if !validToolName(name) && !s.handler.listsTool(s.handler.resolveAlias(name)) {
		// No tool has the name, and it would go into the audit trail and
		// the log as it is.
		s.logger.InfoContext(ctx, "mcp request rejected: tool name", logKeyTool, truncateForLog(name), logKeyRemote, auth.ClientIP(r))
		s.writeError(w, req, codeInvalidParams, fmt.Sprintf("Invalid tool name: it has up to %d characters of A-Z, a-z, 0-9, _, - and .", maxToolNameBytes))
		return
	}

	// A tool call can run far longer than the default WriteTimeout — a
	// reasoning model, a slow upstream, or a committee of backend calls
	// inside execute_code. Clear the per-request write deadline so the
	// transport does not silently truncate a legitimately long call at
	// 60s; the executor and code-runner timeouts remain the real bound.
	// Best-effort: ResponseController returns ErrNotSupported behind a
	// writer that cannot expose the deadline (e.g. a test recorder).
	if derr := http.NewResponseController(w).SetWriteDeadline(time.Time{}); derr != nil && !errors.Is(derr, http.ErrNotSupported) {
		s.logger.DebugContext(ctx, "could not clear write deadline for tool call", outcomeError, derr)
	}
	ctx, answer := withPendingAnswer(ctx)
	defer answer.done()
	// When the client advertises SSE (every MCP Streamable HTTP client
	// does), stream the response and emit keepalives so the client's idle
	// timer cannot fire mid-call. Otherwise fall back to buffered JSON.
	if flusher, ok := unwrapFlusher(w); ok && acceptsSSE(r) {
		s.handleToolsCallStreaming(w, ctx, req, name, arguments, flusher)
	} else {
		s.handleToolsCall(w, ctx, req, name, arguments)
	}
}

// maxToolNameBytes is the length of a tool name the MCP specification
// allows.
const maxToolNameBytes = 128

var toolNameForm = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// validToolName reports whether name has the form the MCP specification
// gives tool names.
func validToolName(name string) bool {
	return len(name) <= maxToolNameBytes && toolNameForm.MatchString(name)
}

// toolCallParams reads the tool name and the arguments from the params of a
// tools/call. It reports false when the params do not have that form. The
// keys count only as they are written: decoding into a struct would take
// "Name" for "name", and the check of the Mcp-Name header, or a proxy that
// reads the body, would have seen a call without a name.
func toolCallParams(req *jsonRPCRequest) (name string, arguments map[string]any, ok bool) {
	params, isObject := req.Params.(map[string]any)
	if req.Params != nil && !isObject {
		return "", nil, false
	}
	name, isString := params[jsonKeyName].(string)
	if params[jsonKeyName] != nil && !isString {
		return "", nil, false
	}
	arguments, isObject = params[jsonKeyArguments].(map[string]any)
	if params[jsonKeyArguments] != nil && !isObject {
		return "", nil, false
	}
	return name, arguments, true
}

// credentialConfigured reports whether any credential is configured: a
// password, users.yaml, an API key or apikeys.yaml. Authentication does not
// depend on it; without one, every request is rejected.
func (s *Server) credentialConfigured() bool {
	return s.cfg.AuthPassword != "" || s.cfg.APIKey != "" || s.users.Load() != nil || s.apiKeys.Load() != nil
}

// handleInitialize answers the handshake of the revisions up to 2025-11-25,
// with that revision. A client of the stateless revision does not send it.
func (s *Server) handleInitialize(w http.ResponseWriter, req *jsonRPCRequest) {
	s.writeResult(w, req, s.describe(map[string]any{
		"protocolVersion": protocolVersion20251125,
		"serverInfo":      serverInfo(),
	}))
}

func (s *Server) handleToolsList(w http.ResponseWriter, ctx context.Context, req *jsonRPCRequest) {
	tools, err := s.handler.BuildToolList(ctx)
	if err != nil {
		s.writeError(w, req, -32603, fmt.Sprintf("Failed to list tools: %s", err))
		return
	}

	mcpTools := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		entry := map[string]any{
			"name":               t.Name,
			schemaKeyDescription: t.Description,
			"inputSchema":        t.InputSchema,
		}
		if t.Annotations != nil {
			entry["annotations"] = t.Annotations
		}
		mcpTools = append(mcpTools, entry)
	}

	result := map[string]any{
		"tools": mcpTools,
	}
	if req.era == eraStateless {
		// The list is the caller's own: it holds only what they may use.
		cacheable(result)
	}
	s.writeLargeResult(w, ctx, req, result)
}

// writeLargeResult answers a request whose result can be large enough to
// count towards the answers that wait to be read (see roomForAnswer).
func (s *Server) writeLargeResult(w http.ResponseWriter, ctx context.Context, req *jsonRPCRequest, result map[string]any) {
	body := s.marshalResult(ctx, req, result)
	release, err := s.roomForAnswer(ctx, len(body))
	if err != nil {
		s.logger.WarnContext(ctx, "answer not sent: the client does not read its answers", "method", req.Method, "bytes", len(body), outcomeError, err)
		s.writeError(w, req, -32603, "the answers to your other requests that have not been read yet leave no room for this one")
		return
	}
	defer release()
	writeJSONBody(w, http.StatusOK, body)
}

func (s *Server) handleToolsCall(w http.ResponseWriter, ctx context.Context, req *jsonRPCRequest, name string, arguments map[string]any) {
	result, err := s.handler.HandleToolCall(ctx, name, arguments)
	if err != nil {
		// M-17: Log full error server-side, return a safe message to client.
		s.logger.ErrorContext(ctx, "tool call failed", logKeyTool, name, outcomeError, err)
		s.writeError(w, req, -32603, toolCallErrorMessage(err))
		return
	}

	body, release := s.toolAnswer(ctx, req, name, result)
	defer release()
	writeJSONBody(w, http.StatusOK, body)
}

// sseKeepaliveInterval is how often a comment ping is written to a streaming
// tool-call response to keep the connection alive. It must stay well below
// typical MCP client idle timeouts (observed ~30s) so that slow backends
// (reasoning models, committees) do not trip a "connector not responding"
// error before the real result arrives.
const sseKeepaliveInterval = 10 * time.Second

// errToolCallPanicked is the outcome of a streaming tool call that ended in
// a panic. The caller is told what it is told for any other internal error.
var errToolCallPanicked = errors.New("tool call ended in a panic")

// handleToolsCallStreaming executes a tool call while holding the HTTP response
// open as an MCP Streamable HTTP SSE stream. It flushes the response headers
// immediately, emits a keepalive comment every sseKeepaliveInterval while the
// call runs, and finally writes the JSON-RPC response as an SSE "message"
// event. This keeps the client's idle timer from firing during long calls and
// — because the result is delivered the moment the call returns — preserves
// partial results from execute_code that the buffered path would lose if the
// client gave up early.
func (s *Server) handleToolsCallStreaming(w http.ResponseWriter, ctx context.Context, req *jsonRPCRequest, name string, arguments map[string]any, flusher http.Flusher) {
	// SSE handshake: announce the stream and flush headers immediately so the
	// client starts reading before the (possibly slow) tool call completes.
	h := w.Header()
	h.Set("Content-Type", mimeEventStream)
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // disable response buffering in nginx-style proxies
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// Run the call in the background; stream keepalives until it returns.
	type callResult struct {
		result *backend.ToolResult
		err    error
	}
	resCh := make(chan callResult, 1)
	go func() {
		// The PanicRecovery middleware guards the goroutine of the request,
		// not this one: a panic here would end the process. The caller gets
		// the answer of a failed call instead, and the log gets the stack.
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.ErrorContext(ctx, "panic recovered in streaming tool call",
					"panic", panicText(rec),
					logKeyTool, name,
					"stack", string(debug.Stack()),
				)
				resCh <- callResult{nil, errToolCallPanicked}
			}
		}()
		result, callErr := s.handler.HandleToolCall(ctx, name, arguments)
		resCh <- callResult{result, callErr}
	}()

	ticker := time.NewTicker(sseKeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Client disconnected or server is shutting down; the background
			// call observes the same canceled context and unwinds.
			s.logger.DebugContext(ctx, "sse tool call canceled before completion", logKeyTool, name)
			return
		case <-ticker.C:
			boundWrite(w, 0)
			// SSE comment line: invisible to the JSON-RPC layer but the bytes
			// reset the client's read-idle timer (the standard SSE keepalive).
			if _, werr := io.WriteString(w, ": keepalive\n\n"); werr != nil {
				s.logger.DebugContext(ctx, "sse keepalive write failed; client gone", logKeyTool, name, outcomeError, werr)
				return
			}
			flusher.Flush()
		case cr := <-resCh:
			var data []byte
			release := func() {}
			if cr.err != nil {
				// M-17: log full error server-side, return a safe message.
				s.logger.ErrorContext(ctx, "tool call failed", logKeyTool, name, outcomeError, cr.err)
				data, _ = json.Marshal(jsonRPCErrorEnvelope(req.ID, -32603, toolCallErrorMessage(cr.err)))
			} else {
				data, release = s.toolAnswer(ctx, req, name, cr.result)
			}
			werr := writeSSEMessage(w, flusher, data)
			release()
			if werr != nil {
				s.logger.DebugContext(ctx, "sse final message write failed; client gone", logKeyTool, name, outcomeError, werr)
			}
			return
		}
	}
}

// acceptsSSE reports whether the client explicitly accepts an event-stream
// response. Per MCP Streamable HTTP, clients advertise
// "Accept: application/json, text/event-stream". A client that does not list
// text/event-stream gets the buffered JSON response instead.
func acceptsSSE(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), mimeEventStream)
}

// unwrapFlusher walks the ResponseWriter's Unwrap chain to find an
// http.Flusher. A direct type assertion does not work here because the
// logging middleware embeds the http.ResponseWriter interface (which does not
// promote Flush) but exposes the underlying writer via Unwrap.
func unwrapFlusher(w http.ResponseWriter) (http.Flusher, bool) {
	for {
		if f, ok := w.(http.Flusher); ok {
			return f, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil, false
		}
		w = u.Unwrap()
	}
}

// writeSSEMessage writes a JSON-RPC message, as json.Marshal returns it, as a
// single SSE "message" event with one data line and flushes it.
func writeSSEMessage(w http.ResponseWriter, flusher http.Flusher, data []byte) error {
	boundWrite(w, len(data))
	// Three writes: formatting the event would copy a large answer.
	for _, part := range [][]byte{[]byte("event: message\ndata: "), data, []byte("\n\n")} {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	flusher.Flush()
	return nil
}

const (
	// maxUnsentBytes is what the answers to one user may take while they wait
	// for the client to read them. As much again may wait for that room.
	maxUnsentBytes = 64 << 20
	// freeUnsentBytes is the size up to which an answer does not count.
	freeUnsentBytes = 64 << 10
	// unsentWait is how long an answer waits for the room.
	unsentWait = 10 * time.Second
)

// toolAnswer returns the answer to a tool call that returned result, and the
// function to call once it has been sent. A client that does not read its
// answers makes the server keep them: when those of a user take
// maxUnsentBytes, the answer says instead that the result was left out.
func (s *Server) toolAnswer(ctx context.Context, req *jsonRPCRequest, name string, result *backend.ToolResult) (body []byte, release func()) {
	body = s.marshalResult(ctx, req, toolResultToMCP(result))
	size := len(body)
	release, err := s.roomForAnswer(ctx, size)
	if err != nil {
		s.logger.WarnContext(ctx, "tool result left out: the client does not read its answers", logKeyTool, name, "bytes", size, outcomeError, err)
		return s.marshalResult(ctx, req, toolResultToMCP(&backend.ToolResult{IsError: true, Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: fmt.Sprintf("The call ran, but its result of %s is left out: the answers to your other calls that have not been read yet take %s. Read them first, or make fewer calls at a time.", dadl.FormatByteSize(int64(size)), dadl.FormatByteSize(maxUnsentBytes)),
		}}})), func() {}
	}
	return body, release
}

// marshalResult returns the answer to a request with a result, in the form
// the protocol revision of the request asks for.
func (s *Server) marshalResult(ctx context.Context, req *jsonRPCRequest, result map[string]any) []byte {
	result = finishResult(req, result)
	s.logger.DebugContext(ctx, "mcp response", "id", req.ID, "result", redactedForLog{result})
	body, err := json.Marshal(jsonRPCResultEnvelope(req.ID, result))
	if err != nil {
		s.logger.ErrorContext(ctx, "result has no JSON form", "method", truncateForLog(req.Method), outcomeError, err)
		body, _ = json.Marshal(jsonRPCErrorEnvelope(req.ID, -32603, msgInternalError))
	}
	return body
}

// roomForAnswer waits for room for an answer of size bytes, which release gives
// back once the answer has been sent. The answers that do not ask for it are
// small.
func (s *Server) roomForAnswer(ctx context.Context, size int) (release func(), err error) {
	if size <= freeUnsentBytes {
		return func() {}, nil
	}
	wait, cancel := context.WithTimeout(ctx, unsentWait)
	defer cancel()
	return s.unsent.Acquire(wait, int64(size))
}

// boundWrite gives the client time to take the next size bytes of the answer:
// a minute, and a second more for each 64 KiB. The answer of a tool call has
// no write deadline while the call runs; without one here, a client that
// reads nothing would keep the answer in memory for as long as it stays
// connected. Best effort, since a test recorder cannot set deadlines.
func boundWrite(w http.ResponseWriter, size int) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute + time.Duration(size>>16)*time.Second))
}

// msgInternalError is what a client is told about a failure whose details
// stay in the log.
const msgInternalError = "Internal error"

// toolCallErrorMessage maps a handler error to a client-safe JSON-RPC message.
// Timeouts and cancellations get a specific, actionable message; every other
// error stays generic so internal details are not leaked (M-17). A failure
// that looks like an unfinished setup adds where the operator gets help, a
// text of ToolMesh's own that quotes nothing of the error.
func toolCallErrorMessage(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "Tool call timed out before the backend responded"
	case errors.Is(err, context.Canceled):
		return "Tool call was canceled"
	}
	var failure *toolerr.Error
	if errors.As(err, &failure) && failure.SetupHelp != "" {
		return msgInternalError + ". " + failure.SetupHelp
	}
	return msgInternalError
}

func toolResultToMCP(result *backend.ToolResult) map[string]any {
	return map[string]any{
		"content": result.Content,
		"isError": result.IsError,
	}
}

// authenticate extracts user context from the request. It returns an error
// when a bearer credential was presented that no method accepted and at least
// one method could not look at it, because a part of the server was not
// available. That is not a verdict on the credential: the request is answered
// 503, not 401.
//
// A bearer credential is tried in order of cost. First what is decided in
// memory: the index of the API keys, and the single API key from the
// environment. Then the access tokens in the token store. Only what is still
// unknown after that is compared with bcrypt, against the API key entries
// that are not in the index yet. A valid access token therefore never costs a
// bcrypt comparison, and neither does a value that is no credential at all
// once every key has been seen (see auth.APIKeyStore).
//
// The index comes before the token store, although it is the API keys that
// used to cost the most, so that a caller with an API key does not depend on
// the token store being reachable.
func (s *Server) authenticate(r *http.Request) (*userctx.UserContext, error) {
	bearer := extractBearer(r)

	// Guessing at API keys from one address is throttled like password
	// logins: a slot is reserved before the credential is looked at, so
	// concurrent guesses cannot all pass a check made before any of them was
	// counted. A wrong credential keeps its slot; a right one hands it back.
	// Values shaped like the access tokens issued here reserve no slot up
	// front: they cannot be guessed, and expired ones arrive routinely, often
	// from the shared addresses of hosted clients. They reserve one only
	// before a bcrypt comparison (see checkBearer).
	var slot bearerSlot
	if bearer != "" && !isIssuedTokenShape(bearer) {
		if err := s.reserveBearerSlot(r, &slot); err != nil {
			return nil, err
		}
	}
	uc, err := s.checkBearer(r, bearer, &slot)
	s.settleBearerSlot(r, &slot, uc, err)
	return uc, err
}

// bearerSlot is a reservation against the per-address limit of failed bearer
// credentials.
type bearerSlot struct {
	attempt  auth.LoginAttempt
	reserved bool
}

// reserveBearerSlot reserves a slot for one bearer check from the request's
// client address, or returns errBearerThrottled when the address has used up
// its failed attempts.
func (s *Server) reserveBearerSlot(r *http.Request, slot *bearerSlot) error {
	if s.bearerThrottle == nil {
		return nil
	}
	ip := auth.ClientIP(r)
	a := s.bearerThrottle.Acquire(r.Context(), "", ip)
	if !a.Allowed {
		s.logger.InfoContext(r.Context(), "bearer authentication throttled",
			logKeyRemote, ip, "retry_after", retryAfterSeconds(a.RetryAfter))
		s.warnLimitBehindUnlistedProxy(r, ip, "failed API keys")
		return &errBearerThrottled{retryAfter: a.RetryAfter}
	}
	slot.attempt, slot.reserved = a, true
	return nil
}

// unlistedProxyWarnInterval spaces out the warning of
// warnLimitBehindUnlistedProxy.
const unlistedProxyWarnInterval = time.Minute

// msgLimitBehindUnlistedProxy is the warning of warnLimitBehindUnlistedProxy.
const msgLimitBehindUnlistedProxy = "a per-address limit is refusing requests from an address that sends X-Forwarded-For but is not a trusted proxy; " +
	"if this address is your reverse proxy, all clients behind it are counted as one and are locked out together: " +
	"add the proxy's address to TOOLMESH_TRUSTED_PROXIES"

// warnLimitBehindUnlistedProxy logs, at most once a minute, that a
// per-address limit has just refused a request that carries an
// X-Forwarded-For header ToolMesh does not honor. That is the picture of a
// reverse proxy missing from TOOLMESH_TRUSTED_PROXIES: all clients behind
// it are counted under its address, so the failures of one of them, or of
// anyone who reaches the proxy, lock every one of them out. The hourly note
// about an ignored header says that this can happen; this line says that it
// is happening, when it does, and names the limit.
func (s *Server) warnLimitBehindUnlistedProxy(r *http.Request, ip, limit string) {
	if !auth.ForwardedForIgnored(r) {
		return
	}
	now := time.Now().UnixNano()
	last := s.unlistedProxyWarned.Load()
	if last != 0 && now-last < int64(unlistedProxyWarnInterval) {
		return
	}
	if !s.unlistedProxyWarned.CompareAndSwap(last, now) {
		return
	}
	s.logger.WarnContext(r.Context(), msgLimitBehindUnlistedProxy, logKeyRemote, ip, "limit", limit)
}

// settleBearerSlot settles a reservation once the bearer was checked: an
// accepted credential hands the slot back, one that could not be checked
// cancels it, and a rejected one keeps it as a failure.
func (s *Server) settleBearerSlot(r *http.Request, slot *bearerSlot, uc *userctx.UserContext, err error) {
	if !slot.reserved {
		return
	}
	switch {
	case err != nil:
		s.bearerThrottle.Cancel(r.Context(), slot.attempt)
	case uc != nil && uc.Authenticated:
		s.bearerThrottle.Success(r.Context(), slot.attempt)
	}
}

// checkBearer resolves the bearer credential of r. slot is the throttle
// reservation; a token-shaped value that reached no verdict by lookup
// reserves one here before it costs bcrypt comparisons.
func (s *Server) checkBearer(r *http.Request, bearer string, slot *bearerSlot) (*userctx.UserContext, error) {
	// Which methods the bearer was checked against, so that a credential no
	// method accepts is counted as a failure of one that could have.
	var checkedAPIKey, checkedOAuth, expiredToken bool
	// revokedUser is set for a valid token whose user is no longer configured.
	var revokedUser bool
	// unchecked is set when a method could not look at the bearer at all.
	var unchecked error
	// One snapshot of the stores for the whole check: a reload in the middle
	// must not make the request see two configurations.
	users, keys := s.users.Load(), s.apiKeys.Load()

	// The key of an approver never connects as an MCP caller, whichever
	// store would accept it. The answer is the 401 of an unknown credential.
	// A refusal counts against the bearer throttle like any rejected value
	// when the request reserved a slot; a token-shaped value reserves none
	// (see authenticate), which gives a guesser nothing: the answer is the
	// same either way.
	if s.isApproverKey(bearer) {
		s.metrics.RecordLogin(loginMethodAPIKey, "failure")
		s.logger.WarnContext(r.Context(), "bearer refused: it is the key of an approver, which is for the approver API only",
			logKeyRemote, auth.ClientIP(r))
		return anonymousCaller(), nil
	}

	if bearer != "" {
		// 1. API keys from apikeys.yaml that are in the index.
		if keys != nil {
			checkedAPIKey = true
			if entry := keys.Find(bearer); entry != nil {
				return s.apiKeyCaller(entry), nil
			}
		}

		// 2. Single API key (env var), compared in constant time.
		if s.cfg.APIKey != "" && keys == nil {
			checkedAPIKey = true
			if secretsEqual(bearer, s.cfg.APIKey) {
				s.metrics.RecordLogin(loginMethodAPIKey, "success")
				return &userctx.UserContext{
					UserID:        s.cfg.AuthUser,
					CompanyID:     OwnerCompany,
					Roles:         s.cfg.AuthRolesList(),
					Plan:          s.cfg.AuthPlan,
					Authenticated: true,
					CallerID:      s.cfg.AuthUser,
					CallerClass:   s.callerClasses.Resolve(s.cfg.AuthUser),
				}, nil
			}
		}

		// 3. OAuth Bearer Token (from Redis). Access tokens come out of the
		// password login and are honored only where there is one: a token
		// still in the store from a time when the configuration was
		// different is not a credential anymore.
		if s.tokenStore != nil && s.passwordLoginConfiguredIn(users) {
			ti, err := s.tokenStore.GetToken(r.Context(), bearer)
			// The identity a token stands for is resolved against the
			// configuration in force now: a user removed or disabled since
			// the login loses access at once, and changed roles or plans
			// apply to tokens already issued.
			var id tokenIdentity
			current := false
			valid := err == nil && time.Now().Before(ti.ExpiresAt)
			if valid {
				var reason string
				id, reason = s.tokenRefusal(users, ti.UserID, ti.CredentialFP)
				if reason == "" && (!s.clientAccepted(ti.ClientID) || !signInBound(ti)) {
					reason = refusalClientNotAccepted
				}
				current = reason == ""
				if !current {
					// The pair ends as a whole: a user who is added again
					// must log in, not resume the old refresh chain.
					_ = s.tokenStore.DeleteToken(r.Context(), bearer)
					if ti.RefreshToken != "" {
						_, _ = s.tokenStore.ConsumeRefreshToken(r.Context(), ti.RefreshToken)
					}
					s.logger.InfoContext(r.Context(), "access token refused",
						logKeyReason, reason, "user", truncateForLog(ti.UserID), logKeyClientID, truncateForLog(ti.ClientID), logKeyRemote, auth.ClientIP(r))
				}
			}
			switch {
			case current:
				callerID := ti.CallerID
				if callerID == "" {
					callerID = ti.ClientID
				}
				s.metrics.RecordLogin(loginMethodOAuthBearer, "success")
				return &userctx.UserContext{
					UserID:        ti.UserID,
					CompanyID:     id.companyID,
					Roles:         id.roles,
					Plan:          id.plan,
					Authenticated: true,
					CallerID:      callerID,
					CallerName:    ti.CallerName,
					CallerClass:   s.callerClasses.Resolve(callerID),
					GrantKey:      ti.GrantKey,
				}, nil
			case valid:
				// A valid token of a user who is gone: not accepted.
				checkedOAuth = true
				revokedUser = true
			case err == nil:
				checkedOAuth = true
				expiredToken = true
			case errors.Is(err, auth.ErrNotFound):
				checkedOAuth = true
			default:
				// The store failed, not the credential: logged, but not
				// counted as a login failure.
				unchecked = err
				s.logger.ErrorContext(r.Context(), "token lookup failed", outcomeError, err)
			}
		}

		// 4. API keys from apikeys.yaml that are not in the index yet. A
		// value the token store knows as an expired token is not a key.
		// A token-shaped value comes here without a reservation. bcrypt
		// comparisons cost CPU, so it takes a slot now; when its address is
		// throttled the comparison is skipped and the value is rejected like
		// any unknown credential, which keeps a client that holds an expired
		// token able to refresh it.
		skipComparison := false
		if keys != nil && !expiredToken && !revokedUser && !slot.reserved && keys.NeedsComparison() {
			skipComparison = s.reserveBearerSlot(r, slot) != nil
		}
		if keys != nil && !expiredToken && !revokedUser && !skipComparison {
			entry, err := keys.Verify(r.Context(), bearer)
			switch {
			case err != nil:
				unchecked = err
				s.compareDeferred(r, loginMethodAPIKey, err)
			case entry != nil:
				return s.apiKeyCaller(entry), nil
			}
		}
	}

	// Nothing accepted the request. That includes a server without any
	// credential configured: it is not open, it rejects every request.
	switch {
	case bearer == "":
		// No credential at all: not a failed login of any method, but a
		// request that was turned away, and counted as that.
		s.metrics.RecordLogin(loginMethodAnonymous, "failure")
	case unchecked != nil:
		return nil, fmt.Errorf("credential could not be checked: %w", unchecked)
	default:
		// A credential was presented and nothing accepted it.
		s.bearerRejected(r, bearer, checkedAPIKey, checkedOAuth, expiredToken)
	}

	return anonymousCaller(), nil
}

// anonymousCaller is the caller of a request that no credential was accepted
// for.
func anonymousCaller() *userctx.UserContext {
	return &userctx.UserContext{
		UserID:        userAnonymous,
		Authenticated: false,
		CallerID:      userAnonymous,
		CallerClass:   "untrusted",
	}
}

// SetApproverKeyCheck makes the MCP endpoint refuse every bearer credential
// that isApproverKey reports as the key of an approver, by its SHA-256 in
// lower-case hex. An approver key is for the approver API only: accepted as
// an MCP credential, it would let a caller approve its own requests for kits.
// The check holds whatever apikeys.yaml says, also for entries that are known
// only by a bcrypt key_hash and so cannot be compared when the file is
// loaded. Call it before the server handles requests.
func (s *Server) SetApproverKeyCheck(isApproverKey func(keySHA256 string) bool) {
	s.approverKey = isApproverKey
}

// isApproverKey reports whether bearer is the key of an approver in force.
func (s *Server) isApproverKey(bearer string) bool {
	if s.approverKey == nil || bearer == "" {
		return false
	}
	sum := sha256.Sum256([]byte(bearer))
	return s.approverKey(hex.EncodeToString(sum[:]))
}

// apiKeyCaller counts an accepted API key from apikeys.yaml and returns the
// caller it stands for.
func (s *Server) apiKeyCaller(entry *auth.APIKeyEntry) *userctx.UserContext {
	callerID := entry.CallerID
	var grantKey string
	if callerID == "" {
		callerID = entry.UserID
		// Two keys of one user without caller_id share the caller id, so
		// grants of kits are bound to the key instead.
		grantKey = entry.GrantKey()
	}
	s.metrics.RecordLogin(loginMethodAPIKey, "success")
	return &userctx.UserContext{
		UserID:        entry.UserID,
		CompanyID:     entry.CompanyID,
		Roles:         entry.Roles,
		Plan:          entry.Plan,
		Authenticated: true,
		CallerID:      callerID,
		CallerName:    callerID, // API key CallerID is admin-configured, use as display name
		CallerClass:   s.callerClasses.Resolve(callerID),
		GrantKey:      grantKey,
	}
}

// compareDeferred logs a credential that was not checked because no bcrypt
// comparison could be started for it (see auth.CompareLimiter). That is not a
// failed login, so nothing is counted.
func (s *Server) compareDeferred(r *http.Request, method string, err error) {
	s.logger.WarnContext(r.Context(), "authentication deferred: no password hash comparison could be started",
		"method", method, logKeyRemote, auth.ClientIP(r), outcomeError, err)
}

// writeMCPUnauthorized answers an MCP request without a valid credential: 401
// with a Bearer challenge that names the protected resource metadata of this
// endpoint. That is what the MCP authorization specification asks of a server
// (RFC 9728, section 5.1) and what clients act on; they start or refresh an
// authorization on the status code, not on the JSON-RPC error in the body,
// which is kept as it was. presented says whether the request carried a
// bearer credential: only then does the challenge name an error (RFC 6750,
// section 3).
func (s *Server) writeMCPUnauthorized(w http.ResponseWriter, presented bool) {
	challenge := authSchemeBearer + ` realm="toolmesh"`
	if presented {
		challenge += `, error="invalid_token"`
	}
	challenge += `, resource_metadata="` + s.issuerBase() + pathProtectedResource + pathMCP + `"`
	w.Header().Set("WWW-Authenticate", challenge)
	writeJSON(w, http.StatusUnauthorized, jsonRPCErrorEnvelope(nil, -32001, "Unauthorized"))
}

// bearerRejected records a bearer credential that no method accepted: one
// failure on the login counter and one log line. The credential itself is
// never logged.
//
// A rejected credential does not say which method the caller meant, so it is
// attributed by what it looks like. A token that was found but has expired,
// or a value with the shape of an access token issued here, counts as a
// failed oauth_bearer — an expired token that the store has already dropped
// looks exactly like that, which makes this the routine case and an INFO
// line. Anything else counts as a failed api_key and is logged at WARN. If
// only one of the two methods comes into question — no API key is configured,
// or access tokens are not honored because there is no password login — the
// failure goes to that one.
func (s *Server) bearerRejected(r *http.Request, bearer string, checkedAPIKey, checkedOAuth, expiredToken bool) {
	tokenShaped := expiredToken || isIssuedTokenShape(bearer)

	var method string
	switch {
	case checkedOAuth && (tokenShaped || !checkedAPIKey):
		method = loginMethodOAuthBearer
	case checkedAPIKey:
		method = loginMethodAPIKey
	default:
		return // no method was in a position to accept it
	}
	s.metrics.RecordLogin(method, "failure")

	level, reason := slog.LevelWarn, loginReasonUnknownCredential
	switch {
	case expiredToken:
		level, reason = slog.LevelInfo, loginReasonExpiredToken
	case tokenShaped && checkedOAuth:
		level, reason = slog.LevelInfo, loginReasonUnknownToken
	}
	s.logger.Log(r.Context(), level, "bearer authentication failed",
		"method", method, logKeyRemote, auth.ClientIP(r), logKeyReason, reason)
}

// isIssuedTokenShape reports whether v has the form generateID gives the
// access tokens issued here: 32 random bytes in lowercase hex.
func isIssuedTokenShape(v string) bool {
	if len(v) != 2*generatedIDBytes {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// loginFailed records a failed password login at /authorize: one WARN line
// and one failure on the login counter. The password is not a parameter, so
// it cannot end up in the log.
func (s *Server) loginFailed(r *http.Request, username, reason string) {
	s.metrics.RecordLogin(loginMethodPassword, "failure")
	s.loginRejected(r, username, reason)
}

// loginRejected logs a password login that was turned away. On its own it is
// for requests rejected before any credential was looked at, which are not
// login failures in the metric's sense.
func (s *Server) loginRejected(r *http.Request, username, reason string) {
	s.logger.WarnContext(r.Context(), "login failed",
		"username", truncateForLog(username), logKeyRemote, auth.ClientIP(r), logKeyReason, reason)
}

// tokenGrantRefused records a token request on a server that has no password
// login, where no grant can be valid: one WARN line and one failure for the
// grant's method.
func (s *Server) tokenGrantRefused(r *http.Request, method string) {
	s.metrics.RecordLogin(method, "failure")
	s.logger.WarnContext(r.Context(), "token grant refused",
		"method", method, logKeyRemote, auth.ClientIP(r), logKeyReason, loginReasonPasswordLoginDisabled)
}

// truncateForLog bounds an attacker-chosen value before it is logged.
func truncateForLog(v string) string {
	if len(v) <= maxLoggedValueLen {
		return v
	}
	return strings.ToValidUTF8(v[:maxLoggedValueLen], "") + "…"
}

// loggedID bounds the ID of a request for the log: the client chooses it.
func loggedID(id any) any {
	switch v := id.(type) {
	case nil, bool, float64:
		return v
	case string:
		return truncateForLog(v)
	default:
		return truncateForLog(fmt.Sprint(v))
	}
}

func extractBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	// L-1: Do not return raw header for non-Bearer auth types.
	return ""
}

// OAuth 2.1 Endpoints

func (s *Server) handleOAuthMetadata(w http.ResponseWriter, _ *http.Request) {
	iss := s.issuerBase()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                 s.issuerID(),
		"authorization_endpoint": iss + "/authorize",
		"token_endpoint":         iss + "/token",
		"registration_endpoint":  iss + "/register",
		"revocation_endpoint":    iss + pathRevoke,
		"revocation_endpoint_auth_methods_supported": []string{tokenAuthMethodNone},
		"response_types_supported":                   []string{oauthCode},
		"grant_types_supported":                      []string{oauthGrantAuthCode, oauthRefreshToken},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      []string{"none"},
		"scopes_supported":                           []string{clientClaudeAI},
		// A client may name itself by the URL of its metadata document
		// instead of registering at registration_endpoint first.
		"client_id_metadata_document_supported": s.cfg.CIMDEnabled,
		// Every redirect back to the client carries iss (RFC 9207).
		"authorization_response_iss_parameter_supported": true,
	})
}

func (s *Server) handleProtectedResource(w http.ResponseWriter, _ *http.Request) {
	s.writeProtectedResource(w, s.issuerID())
}

// handleProtectedResourceMCP serves the protected resource metadata of the
// MCP endpoint itself, at the well-known URI RFC 9728 derives for a resource
// with a path. This is the document the 401 challenge of the endpoint points
// to. Its resource is the URL of the endpoint, because a client compares that
// value with the URL it connects to.
func (s *Server) handleProtectedResourceMCP(w http.ResponseWriter, _ *http.Request) {
	s.writeProtectedResource(w, s.issuerBase()+pathMCP)
}

func (s *Server) writeProtectedResource(w http.ResponseWriter, resource string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{s.issuerID()},
		"bearer_methods_supported": []string{"header"},
	})
}

// issuerBase returns the public URL of this server without a trailing slash.
func (s *Server) issuerBase() string {
	return strings.TrimRight(s.cfg.Issuer, "/")
}

// issuerID returns the issuer identifier of this authorization server
// (RFC 8414). The metadata, the protected resource metadata and the iss
// parameter of the authorization response all take it from here: a client
// compares these as strings, so they must not differ by as much as a slash.
func (s *Server) issuerID() string {
	return s.issuerBase() + "/"
}

// Bounds on a client registration. Real clients send a short name and a
// handful of redirect URIs; the limits are generous for them and keep a
// stored registration small.
const (
	// maxRegisterBodyBytes bounds the request body.
	maxRegisterBodyBytes = 64 << 10
	// maxClientNameBytes bounds client_name. The login page shows less.
	maxClientNameBytes = 256
	// maxRedirectURIs bounds the number of redirect_uris.
	maxRedirectURIs = 16
	// maxRedirectURIBytes bounds one redirect_uri.
	maxRedirectURIBytes = 2048
)

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// DCR rate limit. When Redis cannot be asked, the limiter's count in
	// process memory decides: an outage of Redis neither lifts the limit
	// nor takes registration, and with it every new connection, down.
	if s.rateLimiter != nil {
		ip := auth.ClientIP(r)
		allowed, err := s.rateLimiter.Allow(ctx, ip)
		if err != nil {
			s.logger.WarnContext(ctx, "dcr rate limit: redis unavailable, registrations counted in process memory",
				outcomeError, err, logKeyRemote, ip)
		}
		if !allowed {
			s.warnLimitBehindUnlistedProxy(r, ip, "client registrations")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{outcomeError: oauthErrTooManyRequests})
			return
		}
	}

	// L-2: Validate Content-Type
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq, oauthErrorDescription: "Content-Type must be application/json"})
		return
	}

	// M-3: Limit request body size
	r.Body = http.MaxBytesReader(w, r.Body, maxRegisterBodyBytes)

	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq})
		return
	}

	// What is stored for a client is bounded: every registration is kept
	// until the client expires, and anyone may register.
	if len(req.ClientName) > maxClientNameBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidClientMetadata, oauthErrorDescription: fmt.Sprintf("client_name is longer than %d bytes", maxClientNameBytes)})
		return
	}
	if len(req.RedirectURIs) > maxRedirectURIs {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: fmt.Sprintf("more than %d redirect_uris", maxRedirectURIs)})
		return
	}

	// Validate redirect_uri schemes — only HTTPS (or http://localhost for dev)
	for _, uri := range req.RedirectURIs {
		if len(uri) > maxRedirectURIBytes {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: fmt.Sprintf("a redirect_uri is longer than %d bytes", maxRedirectURIBytes)})
			return
		}
		parsed, err := url.Parse(uri)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: fmt.Sprintf("malformed URI: %s", uri)})
			return
		}
		if msg := redirectURIShapeError(uri, parsed); msg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: msg + ": " + uri})
			return
		}
		if isLoopbackRedirect(parsed) {
			continue // http://localhost is allowed for development
		}
		if parsed.Scheme != schemeHTTPS {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: fmt.Sprintf("redirect_uri must use https scheme: %s", uri)})
			return
		}
		if !redirectHostAllowed(uri, s.cfg.OAuthRedirectHosts) {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: fmt.Sprintf("redirect_uri host is not allowed on this server: %s", parsed.Host)})
			return
		}
	}

	clientID := generateID()
	clientSecret := generateID()

	now := time.Now()
	client := &auth.OAuthClient{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		ClientName:   req.ClientName,
		RedirectURIs: req.RedirectURIs,
		CreatedAt:    now,
	}
	// A client that never obtains a token goes after DCRClientTTL; the first
	// token extends it (extendClient).
	if s.cfg.DCRClientTTL > 0 {
		client.ExpiresAt = now.Add(time.Duration(s.cfg.DCRClientTTL) * time.Second)
	}

	if s.tokenStore != nil {
		if err := s.tokenStore.SaveClient(ctx, client); err != nil {
			s.logger.ErrorContext(ctx, "failed to save client", outcomeError, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{outcomeError: oauthErrServerError})
			return
		}
	}

	s.logger.InfoContext(ctx, "registered oauth client", "clientId", clientID)

	writeJSON(w, http.StatusCreated, map[string]any{
		oauthClientID:                clientID,
		"client_secret":              clientSecret,
		"redirect_uris":              req.RedirectURIs,
		"token_endpoint_auth_method": tokenAuthMethodNone,
	})
}

// extendClient keeps a client that just obtained a token for
// DCRClientIdleTTL from now, or forever when that is 0. The token is issued
// either way: a client that cannot be extended only has to register again
// once it expires.
func (s *Server) extendClient(ctx context.Context, clientID string) {
	if isClientIDURL(clientID) {
		return // identified by its metadata document: nothing is stored that could expire
	}
	var until time.Time
	if s.cfg.DCRClientIdleTTL > 0 {
		// Never shorter than a refresh token lives, whatever the config.
		idle := max(s.cfg.DCRClientIdleTTL, config.MinDCRClientIdleTTL)
		until = time.Now().Add(time.Duration(idle) * time.Second)
	}
	if err := auth.ExtendClient(ctx, s.tokenStore, clientID, until); err != nil {
		level := slog.LevelWarn
		if errors.Is(err, auth.ErrNotFound) {
			level = slog.LevelInfo
		}
		s.logger.Log(ctx, level, "could not extend oauth client lifetime", "clientId", clientID, outcomeError, err)
	}
}

// passwordLoginConfigured reports whether a password login can succeed at all:
// either users.yaml is loaded or a single password is set. Without one — an
// API-key-only deployment, say — the authorization endpoint has nothing to
// check a password against and must refuse instead of comparing with an empty
// value. The same goes for what follows from a login: authorization codes are
// not exchanged, and access and refresh tokens are not honored.
func (s *Server) passwordLoginConfigured() bool {
	return s.passwordLoginConfiguredIn(s.users.Load())
}

// passwordLoginConfiguredIn is passwordLoginConfigured for a snapshot of the
// users in force.
func (s *Server) passwordLoginConfiguredIn(users *auth.UserStore) bool {
	return users != nil || s.cfg.AuthPassword != ""
}

// clientRejection says why the client or the redirect_uri of an authorization
// request was turned away.
type clientRejection struct {
	// reason is one of the loginReason constants, for the log.
	reason string
	// status, code and description are the answer to the request. A zero
	// status leaves the answer to the reason (see rejectClientRedirect).
	status      int
	code        string
	description string
	// retryAfter is the Retry-After header in seconds; 0 sends none.
	retryAfter int
}

// clientForRedirect checks the client of an authorization request and its
// redirect_uri. The client is either registered (/register) or names itself
// by the URL of its client ID metadata document. redirectURI must be one of
// the client's redirect URIs and its host must pass the
// TOOLMESH_OAUTH_REDIRECT_HOSTS allowlist (which also covers clients
// registered before the allowlist was set). It returns the client (nil
// without a token store) or why the request is turned away.
func (s *Server) clientForRedirect(r *http.Request, clientID, redirectURI string) (*auth.OAuthClient, *clientRejection) {
	if u, err := url.Parse(redirectURI); err != nil || redirectURIShapeError(redirectURI, u) != "" {
		return nil, &clientRejection{reason: loginReasonInvalidRedirectURI}
	}
	if !redirectHostAllowed(redirectURI, s.cfg.OAuthRedirectHosts) {
		return nil, &clientRejection{reason: loginReasonRedirectHostDenied}
	}
	// With metadata documents switched off, a URL is a client_id nobody
	// registered, and nothing is fetched.
	if s.cfg.CIMDEnabled && isClientIDURL(clientID) {
		return s.metadataClient(r, clientID, redirectURI)
	}
	if s.tokenStore == nil {
		return nil, nil
	}
	registered, err := s.tokenStore.GetClient(r.Context(), clientID)
	if err != nil {
		return nil, &clientRejection{reason: loginReasonUnknownClient}
	}
	if slices.Contains(registered.RedirectURIs, redirectURI) {
		return registered, nil
	}
	return nil, &clientRejection{reason: loginReasonInvalidRedirectURI}
}

// metadataClient resolves a client that names itself by the URL of its
// client ID metadata document: it obtains the document and checks that
// redirectURI is listed in it. The caller has checked the shape of
// redirectURI and its host against the redirect host allowlist.
//
// Everything that can turn the request away without a fetch comes first, so
// that a request causes a fetch only when a login could follow from it. A
// fetch counts against the limit of the client address; a document that is
// still cached costs nothing.
func (s *Server) metadataClient(r *http.Request, clientID, redirectURI string) (*auth.OAuthClient, *clientRejection) {
	ctx := r.Context()
	refuse := func(reason, description string) (*auth.OAuthClient, *clientRejection) {
		return nil, &clientRejection{reason: reason, status: http.StatusBadRequest, code: oauthErrInvalidClient, description: description}
	}

	// A registration checks the scheme of its redirect URIs when it is
	// made. Here nothing has: only https and the loopback http of native
	// clients are redirected to, whatever a document lists.
	if u, err := url.Parse(redirectURI); err != nil || (u.Scheme != schemeHTTPS && !isLoopbackRedirect(u)) {
		return nil, &clientRejection{reason: loginReasonInvalidRedirectURI}
	}
	if why := clientIDURLError(clientID, s.cfg.Issuer); why != "" {
		return refuse(loginReasonInvalidClientID, "client_id cannot be used as the URL of a client metadata document: "+why)
	}
	if !clientIDHostAllowed(clientID, s.cfg.CIMDHosts) {
		return refuse(loginReasonClientHostDenied, "client_id host is not allowed on this server")
	}
	if !s.passwordLoginConfigured() {
		return nil, &clientRejection{reason: loginReasonPasswordLoginDisabled, status: http.StatusForbidden, code: oauthErrAccessDenied, description: descPasswordLoginDisabled}
	}

	metadata, ok := s.cimd.cached(clientID)
	if !ok {
		ip := auth.ClientIP(r)
		allowed, err := s.cimdLimiter.Allow(ctx, ip)
		if err != nil {
			s.logger.WarnContext(ctx, "client metadata rate limit: redis unavailable, fetches counted in process memory",
				outcomeError, err, logKeyRemote, ip)
		}
		if !allowed {
			s.warnLimitBehindUnlistedProxy(r, ip, "client metadata fetches")
			return nil, &clientRejection{
				reason: loginReasonClientMetadataLimit, status: http.StatusTooManyRequests, code: oauthErrTooManyRequests,
				description: "too many client metadata documents were requested from this address",
				retryAfter:  retryAfterSeconds(s.cimdLimiter.Window()),
			}
		}
		metadata, err = s.cimd.fetch(ctx, clientID)
		if err != nil {
			return nil, s.metadataRejection(r, clientID, err)
		}
		s.logger.InfoContext(ctx, "client metadata document fetched",
			logKeyClientID, truncateForLog(clientID), logKeyRemote, ip)
	}
	if !redirectListed(metadata.redirectURIs, redirectURI) {
		return nil, &clientRejection{reason: loginReasonInvalidRedirectURI}
	}
	return &auth.OAuthClient{ClientID: clientID, ClientName: metadata.clientName, RedirectURIs: metadata.redirectURIs}, nil
}

// metadataRejection logs why the metadata document of clientID could not be
// obtained and returns the answer to the request. The log line has the
// reason in full. The requester gets it only for a document that is this
// client's own (see cimdErrorKind), and never anything read from a response.
func (s *Server) metadataRejection(r *http.Request, clientID string, err error) *clientRejection {
	var ce *cimdError
	if !errors.As(err, &ce) {
		ce = &cimdError{kind: cimdUnavailable, reason: "the fetch failed", cause: err}
	}
	s.logger.WarnContext(r.Context(), "client metadata document not usable",
		logKeyClientID, truncateForLog(clientID), logKeyReason, truncateForLog(ce.Error()), logKeyRemote, auth.ClientIP(r))
	switch ce.kind {
	case cimdBusy:
		return &clientRejection{
			reason: loginReasonClientMetadataBusy, status: http.StatusServiceUnavailable, code: oauthErrTemporarilyUnavailable,
			description: "client metadata documents cannot be fetched right now; try again in a moment",
			retryAfter:  1,
		}
	case cimdInvalid:
		return &clientRejection{
			reason: loginReasonClientMetadataInvalid, status: http.StatusBadRequest, code: oauthErrInvalidClient,
			description: "the client metadata document cannot be used: " + ce.reason,
		}
	default:
		return &clientRejection{
			reason: loginReasonClientMetadataUnavailable, status: http.StatusBadRequest, code: oauthErrInvalidClient,
			description: descClientMetadataUnavailable,
		}
	}
}

// clientAccepted reports whether clientID is a client this server issues and
// honors tokens for under the configuration in force now. A registered
// client always is. A client that names itself by the URL of its metadata
// document is while such clients are accepted and its host is allowed, so
// that switching them off, or narrowing the hosts, also ends the sessions
// that began before.
func (s *Server) clientAccepted(clientID string) bool {
	if !isClientIDURL(clientID) {
		return true
	}
	return s.cfg.CIMDEnabled && clientIDURLError(clientID, s.cfg.Issuer) == "" && clientIDHostAllowed(clientID, s.cfg.CIMDHosts)
}

// signInBound reports whether a token names the sign-in it comes from where
// it has to. The token of a client with a metadata URL always does: the code
// exchange gives it a grant key. One without was issued by a version that
// does not know such clients, as a replica of the version before can during
// an upgrade when it gets to exchange a code. Grants of kits requested with
// such a token would be bound to the URL that every installation of the
// client shares, so the token is not honored and not renewed.
func signInBound(ti *auth.TokenInfo) bool {
	return !isClientIDURL(ti.ClientID) || strings.HasPrefix(ti.GrantKey, userctx.GrantKeyLoginPrefix)
}

// redirectURIShapeError returns why a redirect URI cannot be used, or "".
// RFC 6749 section 3.1.2 forbids a fragment. An opaque URI such as
// "https:evil.example/cb" has no host in Go's reading, while a browser
// treats it as https://evil.example/cb, so the login page could not name
// the real destination. A host with non-ASCII characters is mapped by the
// browser (IDNA: "claude.ai\u3002evil.example" becomes
// "claude.ai.evil.example"), so it would be shown differently from where
// the browser goes; the ASCII (punycode) form is required instead.
func redirectURIShapeError(raw string, u *url.URL) string {
	switch {
	case strings.Contains(raw, "#"):
		return "redirect_uri must not contain a fragment"
	case u.Opaque != "" || u.Host == "":
		return "redirect_uri must be an absolute URI with a host"
	}
	for i := 0; i < len(u.Host); i++ {
		if u.Host[i] >= 0x80 {
			return "redirect_uri host must be written in ASCII (punycode)"
		}
	}
	return ""
}

// isLoopbackRedirect reports whether u is an http redirect URI on a loopback
// host, as native clients use them (RFC 8252 section 7.3).
func isLoopbackRedirect(u *url.URL) bool {
	if u.Scheme != schemeHTTP {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// redirectHostAllowed reports whether redirectURI may be used under the
// configured host allowlist. An empty allowlist allows every host; loopback
// redirect URIs are always allowed. Entries match the host name exactly, or
// any subdomain when written as "*.example.com".
func redirectHostAllowed(redirectURI string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	if isLoopbackRedirect(u) {
		return true
	}
	return hostListed(u.Hostname(), allowed)
}

// redirectDisplayHost returns the host (with a non-default port) the login
// page names as the destination of the authorization: the party that will
// receive the code and, through it, access on the user's behalf.
func redirectDisplayHost(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil || u.Host == "" {
		return redirectURI
	}
	return strings.ToLower(u.Host)
}

// rejectClientRedirect answers a /authorize request whose client or
// redirect_uri check failed and reports whether it did.
func rejectClientRedirect(w http.ResponseWriter, rej *clientRejection) bool {
	if rej == nil {
		return false
	}
	if rej.status != 0 {
		if rej.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(rej.retryAfter))
		}
		writeJSON(w, rej.status, map[string]string{outcomeError: rej.code, oauthErrorDescription: rej.description})
		return true
	}
	switch rej.reason {
	case loginReasonUnknownClient:
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq, oauthErrorDescription: descUnknownClient})
	case loginReasonRedirectHostDenied:
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: "redirect_uri host is not allowed on this server"})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI})
	}
	return true
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Method == http.MethodGet {
		clientID := r.URL.Query().Get(oauthClientID)
		redirectURI := r.URL.Query().Get(oauthRedirectURI)
		state := r.URL.Query().Get(oauthState)
		codeChallenge := r.URL.Query().Get(oauthCodeChallenge)
		codeChallengeMethod := r.URL.Query().Get("code_challenge_method")
		scope := r.URL.Query().Get(oauthScope)

		// PKCE is mandatory (OAuth 2.1)
		if codeChallenge == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq, oauthErrorDescription: "code_challenge is required (PKCE)"})
			return
		}
		if codeChallengeMethod != "" && codeChallengeMethod != "S256" {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq, oauthErrorDescription: "only S256 code_challenge_method is supported"})
			return
		}

		// Validate redirect_uri against registered client before rendering login form
		client, rejection := s.clientForRedirect(r, clientID, redirectURI)
		if rejectClientRedirect(w, rejection) {
			return
		}
		if !s.passwordLoginConfigured() {
			writeJSON(w, http.StatusForbidden, map[string]string{outcomeError: oauthErrAccessDenied, oauthErrorDescription: descPasswordLoginDisabled})
			return
		}

		form := loginForm{ClientID: clientID, RedirectURI: redirectURI, State: state, CodeChallenge: codeChallenge, Scope: scope}
		form.describeClient(client)
		s.renderLoginForm(w, http.StatusOK, form)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB limit
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	form := loginForm{
		ClientID:      r.FormValue(oauthClientID),
		RedirectURI:   r.FormValue(oauthRedirectURI),
		State:         r.FormValue(oauthState),
		CodeChallenge: r.FormValue(oauthCodeChallenge),
		Scope:         r.FormValue(oauthScope),
	}

	// PKCE is mandatory (OAuth 2.1)
	if form.CodeChallenge == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq, oauthErrorDescription: "code_challenge is required (PKCE)"})
		return
	}

	// Whatever the outcome, the answer to a credential submission is not for
	// caches.
	w.Header().Set("Cache-Control", "no-store")

	// The checks below turn the request away before any credential is looked
	// at, so they are logged but are not login failures. The client and its
	// redirect_uri come first: the password check is not reachable without a
	// registered client.
	client, rejection := s.clientForRedirect(r, form.ClientID, form.RedirectURI)
	if rejection != nil {
		s.loginRejected(r, username, rejection.reason)
		if rejection.reason == loginReasonUnknownClient {
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidRedURI, oauthErrorDescription: descUnknownClient})
			return
		}
		rejectClientRedirect(w, rejection)
		return
	}
	if !s.passwordLoginConfigured() {
		s.loginRejected(r, username, loginReasonPasswordLoginDisabled)
		writeJSON(w, http.StatusForbidden, map[string]string{outcomeError: oauthErrAccessDenied, oauthErrorDescription: descPasswordLoginDisabled})
		return
	}

	// The user must confirm the destination of the authorization. The page
	// names the redirect host, and the confirmation carries it back, so a
	// login started from a link the user did not expect is not completed by
	// typing the password alone.
	form.describeClient(client)
	if !strings.EqualFold(r.FormValue(oauthConfirmHost), form.RedirectHost) {
		s.loginRejected(r, username, loginReasonConsentMissing)
		form.Error = "Confirm that you trust " + form.RedirectHost + " before you sign in."
		s.renderLoginForm(w, http.StatusBadRequest, form)
		return
	}

	// Check the password (failed-login limits included, see checkPassword).
	check := s.checkPassword(r, username, password)
	switch check.Outcome {
	case auth.PasswordOK:
	case auth.PasswordThrottled:
		wait := retryAfterSeconds(check.RetryAfter)
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		form.Error = fmt.Sprintf("Too many failed login attempts. Try again in %s.", humanWait(wait))
		s.renderLoginForm(w, http.StatusTooManyRequests, form)
		return
	case auth.PasswordBusy:
		w.Header().Set("Retry-After", authUnavailableRetryAfter)
		form.Error = msgLoginBusy
		s.renderLoginForm(w, http.StatusServiceUnavailable, form)
		return
	default:
		form.Error = msgInvalidCredentials
		s.renderLoginForm(w, http.StatusUnauthorized, form)
		return
	}

	code := generateID()
	ac := &auth.AuthCode{
		Code:          code,
		ClientID:      form.ClientID,
		RedirectURI:   form.RedirectURI,
		CodeChallenge: form.CodeChallenge,
		Scope:         form.Scope,
		UserID:        check.UserID,
		CompanyID:     check.CompanyID,
		Plan:          check.Plan,
		Roles:         check.Roles,
		ExpiresAt:     time.Now().Add(5 * time.Minute),
		CredentialFP:  check.Fingerprint,
	}
	if client != nil && isClientIDURL(form.ClientID) {
		// No registration holds the name of this client; the code takes it
		// to the token endpoint, which then needs no document.
		ac.ClientName = client.ClientName
	}

	if s.tokenStore != nil {
		if err := s.tokenStore.SaveAuthCode(r.Context(), ac); err != nil {
			s.logger.ErrorContext(r.Context(), "failed to save auth code", outcomeError, err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}
	s.metrics.RecordLogin(loginMethodPassword, "success")

	// iss tells the client which authorization server answered (RFC 9207).
	// A client that talks to several servers compares it with the issuer it
	// sent the user to, and so cannot be made to take the code of one
	// server to the token endpoint of another.
	sep := "?"
	if strings.Contains(form.RedirectURI, "?") {
		sep = "&"
	}
	http.Redirect(w, r, fmt.Sprintf("%s%scode=%s&state=%s&iss=%s", form.RedirectURI, sep,
		url.QueryEscape(code), url.QueryEscape(form.State), url.QueryEscape(s.issuerID())), http.StatusFound)
}

// secretsEqual compares a submitted secret with the configured one in constant
// time. Both are hashed first so that the comparison does not stop early on a
// length difference and reveal how long the configured secret is. An empty
// configured secret matches nothing.
func secretsEqual(submitted, configured string) bool {
	if configured == "" {
		return false
	}
	a, b := sha256.Sum256([]byte(submitted)), sha256.Sum256([]byte(configured))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// humanWait phrases a lockout's remaining seconds for the login form.
func humanWait(seconds int) string {
	minutes := (seconds + 59) / 60
	if minutes <= 1 {
		return "a minute"
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// retryAfterSeconds rounds a lockout's remaining time up to whole seconds for
// the Retry-After header, so a client that honors it never retries early.
func retryAfterSeconds(d time.Duration) int {
	secs := int((d + time.Second - 1) / time.Second)
	return max(secs, 1)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// M-4: Prevent caching of token responses.
	w.Header().Set("Cache-Control", "no-store")

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB limit
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq})
		return
	}

	switch r.FormValue("grant_type") {
	case oauthGrantAuthCode:
		s.handleAuthorizationCodeGrant(w, r)
	case oauthRefreshToken:
		s.handleRefreshTokenGrant(w, r)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: "unsupported_grant_type"})
	}
}

func (s *Server) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	code := r.FormValue("code")                    //nolint:gosec // G120: body size limited in handleToken
	codeVerifier := r.FormValue(oauthCodeVerifier) //nolint:gosec // G120: body size limited in handleToken
	clientID := r.FormValue(oauthClientID)         //nolint:gosec // G120: body size limited in handleToken

	if s.tokenStore == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}
	users := s.users.Load()
	if !s.passwordLoginConfiguredIn(users) {
		s.tokenGrantRefused(r, loginMethodOAuthCode)
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	ac, err := s.tokenStore.ConsumeAuthCode(ctx, code)
	if errors.Is(err, auth.ErrUnavailable) {
		s.tokenStoreUnavailable(w, r, loginMethodOAuthCode, err)
		return
	}
	if err != nil {
		s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	if time.Now().After(ac.ExpiresAt) {
		s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// Verify client_id matches the auth code (H-7).
	if clientID == "" || clientID != ac.ClientID {
		s.logger.WarnContext(ctx, "client_id mismatch in auth code grant",
			"expected", ac.ClientID, "got", clientID)
		s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// PKCE S256 verification — always required (OAuth 2.1).
	// Use a single generic error for all PKCE failures (L-3).
	if ac.CodeChallenge == "" || codeVerifier == "" {
		s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError, oauthErrorDescription: "PKCE verification failed"})
		return
	}
	{
		h := sha256.Sum256([]byte(codeVerifier))
		computed := base64.RawURLEncoding.EncodeToString(h[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(ac.CodeChallenge)) != 1 {
			s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
			writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError, oauthErrorDescription: "PKCE verification failed"})
			return
		}
	}

	// A client that names itself by a metadata URL gets tokens only while
	// such clients, and its host, are accepted (see clientAccepted).
	if !s.clientAccepted(ac.ClientID) {
		s.logger.WarnContext(ctx, "auth code grant refused: the client is no longer accepted",
			logKeyClientID, truncateForLog(ac.ClientID), logKeyRemote, auth.ClientIP(r))
		s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// users.yaml may have been reloaded since the login: a code whose user is
	// gone or whose password changed in the meantime gets no tokens.
	if _, reason := s.tokenRefusal(users, ac.UserID, ac.CredentialFP); reason != "" {
		s.logger.WarnContext(ctx, "auth code grant refused",
			logKeyReason, reason, "user", truncateForLog(ac.UserID), logKeyClientID, truncateForLog(ac.ClientID), logKeyRemote, auth.ClientIP(r))
		s.metrics.RecordLogin(loginMethodOAuthCode, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// CallerID is always the client_id: the identifier from registration, or
	// the URL of the client's metadata document. It is never the
	// self-reported client_name, which is untrusted (like a browser
	// User-Agent). The client_name is stored separately as CallerName for
	// audit/display purposes only.
	callerID := ac.ClientID
	var callerName string
	if isClientIDURL(ac.ClientID) {
		callerName = ac.ClientName
	} else if client, err := s.tokenStore.GetClient(ctx, ac.ClientID); err == nil && client.ClientName != "" {
		callerName = client.ClientName
	}

	accessToken := generateID()
	refreshToken := generateID()

	now := time.Now()
	ti := &auth.TokenInfo{
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		ClientID:         ac.ClientID,
		UserID:           ac.UserID,
		CompanyID:        ac.CompanyID,
		Plan:             ac.Plan,
		Roles:            ac.Roles,
		CredentialFP:     ac.CredentialFP,
		CallerID:         callerID,
		CallerName:       callerName,
		Scope:            ac.Scope,
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	if isClientIDURL(ac.ClientID) {
		// Every installation of this client, and every program that
		// presents its document, has this client_id. A grant of a kit must
		// not pass from one of them to the next, so it is bound to this
		// sign-in instead of to the caller id.
		ti.GrantKey = userctx.GrantKeyLoginPrefix + generateID()[:loginGrantKeyLen]
	}

	if err := s.tokenStore.SaveToken(ctx, ti); err != nil {
		s.logger.ErrorContext(ctx, "failed to save token", outcomeError, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{outcomeError: oauthErrServerError})
		return
	}
	if err := s.tokenStore.SaveRefreshToken(ctx, ti); err != nil {
		s.logger.ErrorContext(ctx, "failed to save refresh token", outcomeError, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{outcomeError: oauthErrServerError})
		return
	}

	s.extendClient(ctx, ti.ClientID)
	s.metrics.RecordLogin(loginMethodOAuthCode, "success")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":    accessToken,
		"token_type":      authSchemeBearer,
		"expires_in":      3600,
		oauthRefreshToken: refreshToken,
		oauthScope:        ac.Scope,
	})
}

// tokenStoreUnavailable answers a request with a code or token this instance
// does not hold while the store the instances share cannot be asked. It may
// be valid: a client told otherwise drops it, or takes it for revoked. method
// names the grant for the metrics, and is empty for a revocation.
func (s *Server) tokenStoreUnavailable(w http.ResponseWriter, r *http.Request, method string, err error) {
	if method != "" {
		s.metrics.RecordLogin(method, "failure")
	}
	s.logger.WarnContext(r.Context(), "token store unavailable, the client has to try again",
		"path", r.URL.Path, outcomeError, err, logKeyRemote, auth.ClientIP(r))
	w.Header().Set("Retry-After", authUnavailableRetryAfter)
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{outcomeError: oauthErrTemporarilyUnavailable})
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	refreshToken := r.FormValue(oauthRefreshToken) //nolint:gosec // G120: body size limited in handleToken
	clientID := r.FormValue(oauthClientID)         //nolint:gosec // G120: body size limited in handleToken

	if s.tokenStore == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}
	users := s.users.Load()
	if !s.passwordLoginConfiguredIn(users) {
		s.tokenGrantRefused(r, loginMethodOAuthRefresh)
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	oldTI, err := s.tokenStore.ConsumeRefreshToken(ctx, refreshToken)
	if errors.Is(err, auth.ErrUnavailable) {
		s.tokenStoreUnavailable(w, r, loginMethodOAuthRefresh, err)
		return
	}
	if err != nil {
		s.metrics.RecordLogin(loginMethodOAuthRefresh, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// The record's own expiry decides, not whether the store still holds it:
	// a store may keep a record past its expiry until its cleanup runs. An
	// expired refresh token is refused like an unknown one, and its access
	// token goes with it.
	if !time.Now().Before(oldTI.RefreshExpiry()) {
		_ = s.tokenStore.DeleteToken(ctx, oldTI.AccessToken)
		s.metrics.RecordLogin(loginMethodOAuthRefresh, "failure")
		s.logger.InfoContext(ctx, "refresh refused: the refresh token has expired",
			"clientId", oldTI.ClientID, logKeyRemote, auth.ClientIP(r))
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// Verify client_id matches the refresh token's client (H-7).
	if clientID == "" || clientID != oldTI.ClientID {
		s.logger.WarnContext(ctx, "client_id mismatch in refresh token grant",
			"expected", oldTI.ClientID, "got", clientID)
		// The refresh token was consumed; its access token goes with it,
		// so the pair ends as a whole.
		_ = s.tokenStore.DeleteToken(ctx, oldTI.AccessToken)
		s.metrics.RecordLogin(loginMethodOAuthRefresh, "failure")
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// Delete old access token
	_ = s.tokenStore.DeleteToken(ctx, oldTI.AccessToken)

	// Renewal re-checks the client as well: one that names itself by a
	// metadata URL is renewed only while such clients, and its host, are
	// accepted, and only when the token names its sign-in.
	if !s.clientAccepted(oldTI.ClientID) || !signInBound(oldTI) {
		s.metrics.RecordLogin(loginMethodOAuthRefresh, "failure")
		s.logger.WarnContext(ctx, "refresh refused: the client is no longer accepted",
			logKeyClientID, truncateForLog(oldTI.ClientID), logKeyRemote, auth.ClientIP(r))
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	// Renewal re-checks the user against the configuration in force now and
	// takes the current company, plan and roles; a user removed or disabled
	// since the login gets no new token.
	id, reason := s.tokenRefusal(users, oldTI.UserID, oldTI.CredentialFP)
	if reason != "" {
		s.metrics.RecordLogin(loginMethodOAuthRefresh, "failure")
		s.logger.WarnContext(ctx, "refresh refused",
			logKeyReason, reason, "user", truncateForLog(oldTI.UserID), "clientId", oldTI.ClientID, logKeyRemote, auth.ClientIP(r))
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: invalidGrantError})
		return
	}

	newAccessToken := generateID()
	newRefreshToken := generateID()

	now := time.Now()
	ti := &auth.TokenInfo{
		AccessToken:      newAccessToken,
		RefreshToken:     newRefreshToken,
		ClientID:         oldTI.ClientID,
		UserID:           oldTI.UserID,
		CompanyID:        id.companyID,
		Plan:             id.plan,
		Roles:            id.roles,
		CredentialFP:     id.fp,
		CallerID:         oldTI.CallerID,
		CallerName:       oldTI.CallerName,
		GrantKey:         oldTI.GrantKey,
		Scope:            oldTI.Scope,
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: now.Add(7 * 24 * time.Hour),
	}

	if err := s.tokenStore.SaveToken(ctx, ti); err != nil {
		s.logger.ErrorContext(ctx, "failed to save token", outcomeError, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{outcomeError: oauthErrServerError})
		return
	}
	if err := s.tokenStore.SaveRefreshToken(ctx, ti); err != nil {
		s.logger.ErrorContext(ctx, "failed to save refresh token", outcomeError, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{outcomeError: oauthErrServerError})
		return
	}

	s.extendClient(ctx, ti.ClientID)
	s.metrics.RecordLogin(loginMethodOAuthRefresh, "success")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":    newAccessToken,
		"token_type":      authSchemeBearer,
		"expires_in":      3600,
		oauthRefreshToken: newRefreshToken,
		oauthScope:        oldTI.Scope,
	})
}

// tokenIdentity is what an OAuth token grants under the configuration in
// force now.
type tokenIdentity struct {
	companyID string
	plan      string
	roles     []string
	// fp fingerprints the user's current credential; a token carrying
	// another fingerprint was issued for a credential that has changed.
	fp string
}

// Why a token or an authorization code no longer stands for its user, as
// logged under "reason".
const (
	refusalUserGone          = "user no longer configured or disabled"
	refusalCredentialChanged = "password changed since the login"
	// refusalNoFingerprint is a token from a version before tokens were
	// bound to the password (before v0.6.0): its user signs in again.
	refusalNoFingerprint     = "token from before the password binding, sign in again"
	refusalClientNotAccepted = "client not accepted"
)

// tokenRefusal resolves userID against users (the users.yaml in force, nil
// in single-password mode) and says why a token or code of that user
// carrying credentialFP may not stand for it, or "" when it may. Every token
// and code carries the fingerprint of the password it was issued for; one
// without a fingerprint comes from a version before that binding and is
// refused, so that it cannot outlive a password change.
func (s *Server) tokenRefusal(users *auth.UserStore, userID, credentialFP string) (id tokenIdentity, reason string) {
	id, ok := s.currentIdentityIn(users, userID)
	switch {
	case !ok:
		return id, refusalUserGone
	case credentialFP == "":
		return id, refusalNoFingerprint
	case id.fp == "" || credentialFP != id.fp:
		return id, refusalCredentialChanged
	}
	return id, ""
}

// credentialFPLen is the length in bytes of a credential fingerprint.
const credentialFPLen = 8

// hashFingerprint fingerprints a users.yaml password_hash. The bcrypt hash
// already contains a salt and costs bcrypt to test a guess against, so a
// short SHA-256 of it reveals nothing useful about the password.
func hashFingerprint(passwordHash string) string {
	sum := sha256.Sum256([]byte("toolmesh/credential-fp/v1\x00" + passwordHash))
	return hex.EncodeToString(sum[:credentialFPLen])
}

// ownerFingerprint fingerprints TOOLMESH_AUTH_PASSWORD. The password is
// plain text, so the fingerprint comes from scrypt rather than a fast hash:
// a copy of the token store must not make guessing the password cheap. It is
// derived once per password value.
func (s *Server) ownerFingerprint() string {
	s.ownerFPMu.Lock()
	defer s.ownerFPMu.Unlock()
	if s.ownerFP != "" && s.ownerFPFor == s.cfg.AuthPassword {
		return s.ownerFP
	}
	key, err := scrypt.Key([]byte(s.cfg.AuthPassword), []byte("toolmesh/credential-fp/v1"), 1<<15, 8, 1, credentialFPLen)
	if err != nil {
		// Only invalid parameters fail, and these are constant.
		s.logger.Error("credential fingerprint could not be derived", outcomeError, err)
		return ""
	}
	s.ownerFP, s.ownerFPFor = hex.EncodeToString(key), s.cfg.AuthPassword
	return s.ownerFP
}

// currentIdentity resolves userID against the configuration in force now:
// users.yaml when it is loaded, the single-password owner otherwise. ok is
// false when the user no longer exists or can no longer log in, so tokens
// issued to it are neither renewed nor honored.
func (s *Server) currentIdentity(userID string) (id tokenIdentity, ok bool) {
	return s.currentIdentityIn(s.users.Load(), userID)
}

// currentIdentityIn is currentIdentity for a snapshot of the users in force.
func (s *Server) currentIdentityIn(users *auth.UserStore, userID string) (id tokenIdentity, ok bool) {
	if users != nil {
		u := users.Lookup(userID)
		if u == nil {
			return tokenIdentity{}, false
		}
		return tokenIdentity{companyID: u.Company, plan: u.Plan, roles: u.Roles, fp: hashFingerprint(u.PasswordHash)}, true
	}
	if s.cfg.AuthPassword == "" || userID != s.cfg.AuthUser {
		return tokenIdentity{}, false
	}
	return tokenIdentity{companyID: OwnerCompany, plan: s.cfg.AuthPlan, roles: s.cfg.AuthRolesList(), fp: s.ownerFingerprint()}, true
}

// handleRevoke implements OAuth 2.0 token revocation (RFC 7009) for the
// access and refresh tokens issued here. Holding a token is enough to revoke
// it: the clients are public (token_endpoint_auth_method none), and revoking
// only takes access away. Revoking either token of a pair revokes both. The
// answer is 200 whether or not the token was known (RFC 7009 section 2.2),
// and 503 when the store cannot tell.
//
// The endpoint takes no credential and every request makes the token store
// look a token up, so the requests of one client address are limited (see
// revocationAllowed). A client revokes when a user signs out; the limit is
// far above that.
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxRevokeBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq})
		return
	}
	token := r.PostFormValue(oauthRevokeToken)
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{outcomeError: oauthErrInvalidReq, oauthErrorDescription: "token is required"})
		return
	}
	if !s.revocationAllowed(w, r, token) {
		return
	}
	if s.tokenStore != nil {
		if err := s.revokeToken(r, token); err != nil {
			// The token may live on: RFC 7009 section 2.2.1 has the client
			// try again after a 503.
			s.tokenStoreUnavailable(w, r, "", err)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// maxRevokeBodyBytes bounds the body of a revocation request, which holds
// one token and at most a hint about its type.
const maxRevokeBodyBytes = 16 << 10

// revocationAllowed counts a revocation request against the limit of its
// client address and reports whether it may go on. When it may not, the
// answer has been written.
//
// A request over the limit is still served when the token is one this
// process holds. A sign-out must not fail because others at the same
// address, behind a shared proxy or a hosted client's egress, have used
// the limit up: the token would stay valid. Telling such a token from a
// made-up one is a lookup in memory, so the limit keeps what it is for:
// requests with tokens nobody holds stop reaching the token store.
func (s *Server) revocationAllowed(w http.ResponseWriter, r *http.Request, token string) bool {
	if s.revokeLimiter == nil {
		return true
	}
	ip := auth.ClientIP(r)
	allowed, err := s.revokeLimiter.Allow(r.Context(), ip)
	if err != nil {
		s.logger.WarnContext(r.Context(), "revocation rate limit: redis unavailable, requests counted in process memory",
			outcomeError, err, logKeyRemote, ip)
	}
	if allowed {
		return true
	}
	if holder, ok := s.tokenStore.(auth.TokenHolder); ok && holder.Holds(token) {
		return true
	}
	s.warnLimitBehindUnlistedProxy(r, ip, "token revocations")
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(s.revokeLimiter.Window())))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{outcomeError: oauthErrTooManyRequests})
	return false
}

// revokeToken removes token, as access or refresh token, together with the
// other token of its pair. It returns an error when the store could not say
// whether it knows the token, or could not remove one of the two. The refresh
// token goes first: the access token still names it when the client tries
// again.
func (s *Server) revokeToken(r *http.Request, token string) error {
	ctx := r.Context()
	if ti, err := s.tokenStore.GetToken(ctx, token); err == nil {
		if ti.RefreshToken != "" {
			if _, err := s.tokenStore.ConsumeRefreshToken(ctx, ti.RefreshToken); errors.Is(err, auth.ErrUnavailable) {
				return err
			}
		}
		if err := s.tokenStore.DeleteToken(ctx, ti.AccessToken); err != nil {
			return err
		}
		s.logTokenRevoked(r, "access_token", ti.ClientID)
		return nil
	}
	ti, err := s.tokenStore.ConsumeRefreshToken(ctx, token)
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		return err
	case err == nil:
		if ti.AccessToken != "" {
			if err := s.tokenStore.DeleteToken(ctx, ti.AccessToken); err != nil {
				return err
			}
		}
		s.logTokenRevoked(r, "refresh_token", ti.ClientID)
		return nil
	}
	// An access token that expired may be gone from the store while its
	// refresh token still lives; find the pair through the refresh token.
	if pl, ok := s.tokenStore.(auth.PairLookup); ok {
		if rt, err := pl.RefreshTokenOf(ctx, token); err == nil {
			if ti, err := s.tokenStore.ConsumeRefreshToken(ctx, rt); err == nil {
				_ = s.tokenStore.DeleteToken(ctx, token)
				s.logTokenRevoked(r, "expired_access_token", ti.ClientID)
			}
		}
	}
	return nil
}

// logTokenRevoked logs a revocation by the kind of token that was sent.
func (s *Server) logTokenRevoked(r *http.Request, kind, clientID string) {
	s.logger.InfoContext(r.Context(), "oauth token revoked", "kind", kind, "clientId", clientID, logKeyRemote, auth.ClientIP(r))
}

// handleHealth reports liveness plus the aggregate backend health. The
// status code is 200 even when a backend is degraded: the endpoint also
// serves container liveness probes, and a failing upstream credential is no
// reason to restart ToolMesh. Monitors match on the status field instead.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if s.health == nil {
		writeJSON(w, http.StatusOK, health.Report{Status: health.StatusOK})
		return
	}
	writeJSON(w, http.StatusOK, s.health.Report())
}

var loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>ToolMesh Login</title>
<style>body{font-family:system-ui;max-width:400px;margin:80px auto;padding:20px}
input{width:100%;padding:8px;margin:8px 0;box-sizing:border-box}
button{width:100%;padding:10px;background:#2563eb;color:white;border:none;border-radius:4px;cursor:pointer}
button:hover{background:#1d4ed8}
.error{color:#b91c1c}
.consent{border:1px solid #d1d5db;border-radius:6px;padding:12px;margin:12px 0}
.host{font-size:1.4em;font-weight:bold;word-break:break-all;margin:4px 0}
.note{color:#6b7280;font-size:.9em;margin:4px 0 0}
.name{margin:12px 0 4px}
.clientname{margin:0;padding:6px 8px;border:1px dashed #9ca3af;border-radius:4px;background:#f9fafb;font-family:ui-monospace,monospace;line-height:2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.clientname.none{color:#6b7280;font-family:inherit}
.confirm{display:block;margin:12px 0}
.confirm input{width:auto;margin-right:6px}</style></head>
<body>
<h2>ToolMesh</h2>
<div class="consent">
<p>An application asks for access to your ToolMesh tools.</p>
{{if .ClientIDHost}}<p>It describes itself in a document that ToolMesh read from:</p>
<p class="host">{{.ClientIDHost}}</p>
<p class="note">Whoever can publish a document on that host can describe an application this way.</p>
{{end}}<p>After you sign in, access is handed to:</p>
<p class="host">{{.RedirectHost}}</p>
{{if .LoopbackRedirect}}<p class="note">That is a program on the device you are using. ToolMesh cannot tell which one: any program on the device can present the document above as its own.</p>
{{end}}<p class="name">Name given by the application:</p>
{{if .ClientName}}<p class="clientname"><bdi>{{.ClientName}}</bdi></p>
{{else}}<p class="clientname none">no name given</p>
{{end}}<p class="note">The application chose this name itself; ToolMesh has not verified it.</p>
</div>
<p>Continue only if you started this connection yourself and trust <strong>{{.RedirectHost}}</strong>.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>
{{end}}<form method="POST" action="/authorize">
<input type="hidden" name="client_id" value="{{.ClientID}}">
<input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
<input type="hidden" name="scope" value="{{.Scope}}">
<label class="confirm"><input type="checkbox" name="confirm_host" value="{{.RedirectHost}}" required> I trust {{.RedirectHost}} with access to my ToolMesh tools</label>
<input type="text" name="username" placeholder="Username" autofocus>
<input type="password" name="password" placeholder="Password">
<button type="submit">Authorize {{.RedirectHost}}</button>
</form>
</body>
</html>`))

// loginForm is the data the login page is rendered from: the OAuth request it
// carries along in hidden fields, and an optional message about why the
// previous attempt was turned away.
type loginForm struct {
	ClientID      string
	RedirectURI   string
	State         string
	CodeChallenge string
	Scope         string
	Error         string
	// ClientName is the client_name from registration: self-declared by the
	// client and shown as such, never trusted.
	ClientName string
	// RedirectHost is the host of the redirect_uri, the party that receives
	// the authorization; the user confirms it explicitly.
	RedirectHost string
	// ClientIDHost is the host the metadata document of the client was
	// fetched from; "" for a registered client, which has no document.
	ClientIDHost string
	// LoopbackRedirect marks a client with a metadata document whose
	// redirect_uri is on the loopback interface. The document then proves
	// nothing about who receives the authorization: every program on the
	// device can name the same document and listen on a local port.
	LoopbackRedirect bool
}

// describeClient fills in what the page says about the client and about
// where the authorization goes. The form carries the client_id and the
// redirect_uri already.
func (f *loginForm) describeClient(client *auth.OAuthClient) {
	f.ClientName = clientDisplayName(client)
	f.RedirectHost = redirectDisplayHost(f.RedirectURI)
	if client == nil || !isClientIDURL(client.ClientID) {
		return
	}
	f.ClientIDHost = clientIDDisplayHost(client.ClientID)
	if u, err := url.Parse(f.RedirectURI); err == nil {
		f.LoopbackRedirect = isLoopbackRedirect(u)
	}
}

// renderLoginForm writes the login page with the given status. A 401 goes out
// without a WWW-Authenticate challenge on purpose: there is no scheme that
// describes an HTML form, and "Basic" would make the browser put its own
// password dialog in front of the page. The charset is stated, so a browser
// never guesses an encoding from the text the client supplied.
func (s *Server) renderLoginForm(w http.ResponseWriter, status int, form loginForm) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := loginTmpl.Execute(w, form); err != nil {
		s.logger.Error("failed to render login form", outcomeError, err)
	}
}

// jsonRPCResultEnvelope builds a JSON-RPC 2.0 success response object. It is
// shared by the buffered (writeJSONRPCResult) and streaming (SSE) paths so both
// emit byte-identical envelopes.
func jsonRPCResultEnvelope(id, result any) map[string]any {
	return map[string]any{
		jsonRPCKey: jsonRPCVersion,
		"id":       id,
		"result":   result,
	}
}

// jsonRPCErrorEnvelope builds a JSON-RPC 2.0 error response object.
func jsonRPCErrorEnvelope(id any, code int, message string) map[string]any {
	return map[string]any{
		jsonRPCKey: jsonRPCVersion,
		"id":       id,
		outcomeError: map[string]any{
			oauthCode: code,
			"message": message,
		},
	}
}

func (s *Server) writeJSONRPCResult(w http.ResponseWriter, id, result any) {
	s.logger.Debug("mcp response", "id", id, "result", redactedForLog{result})
	writeJSON(w, http.StatusOK, jsonRPCResultEnvelope(id, result))
}

func (s *Server) writeJSONRPCError(w http.ResponseWriter, id any, code int, message string) {
	s.logger.Debug("mcp error response", "id", id, "code", code, "message", message)
	writeJSON(w, http.StatusOK, jsonRPCErrorEnvelope(id, code, message))
}

// writeResult answers a request with a result, in the form the protocol
// revision of the request asks for.
func (s *Server) writeResult(w http.ResponseWriter, req *jsonRPCRequest, result map[string]any) {
	s.writeJSONRPCResult(w, req.ID, finishResult(req, result))
}

// writeError answers a request with a JSON-RPC error, with the HTTP status
// the protocol revision of the request asks for.
func (s *Server) writeError(w http.ResponseWriter, req *jsonRPCRequest, code int, message string) {
	s.logger.Debug("mcp error response", "id", req.ID, "code", code, "message", message)
	writeJSON(w, rpcErrorStatus(req.era, code), jsonRPCErrorEnvelope(req.ID, code, message))
}

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`

	// era is the generation of the protocol the request is served in. It is
	// set once the request has been checked, never read from the body.
	era protocolEra
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	body, err := json.Marshal(data)
	if err != nil {
		w.Header().Set("Content-Type", mimeJSON)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeJSONBody(w, status, append(body, '\n'))
}

// writeJSONBody answers with body, which is JSON.
func writeJSONBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", mimeJSON)
	boundWrite(w, len(body))
	w.WriteHeader(status)
	_, _ = w.Write(body) // error is client-disconnect; nothing to do
}

func generateID() string {
	b := make([]byte, generatedIDBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
