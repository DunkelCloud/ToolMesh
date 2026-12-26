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

import "github.com/DunkelCloud/ToolMesh/internal/executor"

// maxJSCallStackDepth bounds the code-mode goja runtime call stack so
// unbounded JS recursion throws a catchable RangeError rather than growing
// the runtime stack toward an out-of-memory condition.
const maxJSCallStackDepth = 2000

// JSON Schema and MCP content-block string literals used in many
// places across the package. Centralized so the goconst linter does not
// flag each occurrence.
const (
	// MCP content-block keys / values.
	contentKeyType = "type"
	contentKeyText = "text"

	// JSON Schema property keys used when assembling input schemas.
	schemaKeyProperties  = "properties"
	schemaKeyRequired    = "required"
	schemaKeyDescription = "description"
	schemaKeyEnum        = "enum"

	// Common JSON object key shared by tool listings, serverInfo, and the
	// in-sandbox discovery helpers.
	jsonKeyName      = "name"
	jsonKeyArguments = "arguments"
	// jsonKeyGrantRequired lists, in discovery results, the kits that cover
	// a tool the caller cannot execute yet.
	jsonKeyGrantRequired = "grant_required"

	// MCP tool argument names referenced in built-in tool schemas.
	argNamePattern        = "pattern"
	argNameQuery          = "query"
	argNameDetail         = "detail"
	argNameLimit          = "limit"
	argNameCode           = "code"
	argNameIncludeResults = "include_results"
	argNameProofs         = "proofs"
	argNameOnError        = "on_error"
	argNamePayload        = "payload"
	argNameTools          = "tools"
	argNameBackend        = "backend"

	// Common debug_generate pattern values.
	debugPatternASCII = "ascii"

	// Outcome / log field literals.
	outcomeError   = "error"
	outcomeSuccess = "success"
	logKeyTool     = "tool"
	logKeyRemote   = "remote"
	logKeyReason   = "reason"
	logKeyClientID = "clientId"

	// Backend labels of the metrics for calls no backend owns: the built-in
	// tools, and a tool no backend claims (the executor's label for it).
	metricsBackendBuiltin = executor.MetricsBackendBuiltin
	metricsBackendUnknown = "unknown"

	// logKeyCredential says what an unauthorized request carried: nothing,
	// or a bearer credential that was rejected.
	logKeyCredential   = "credential"
	credentialNone     = "none"
	credentialRejected = "rejected"

	// maxLoggedValueLen bounds attacker-chosen values (such as a submitted
	// username) before they are written to the log.
	maxLoggedValueLen = 128

	// generatedIDBytes is the amount of randomness in an identifier from
	// generateID (client IDs, auth codes, access and refresh tokens).
	generatedIDBytes = 32

	// loginGrantKeyLen is the length in hex characters of the identifier of
	// one sign-in that grants of kits are bound to. It tells sign-ins apart
	// and is no secret; 64 bits, like the grant key of an API key.
	loginGrantKeyLen = 16

	// toolmesh_logins_total method labels recorded by the server.
	loginMethodPassword     = "password" //nolint:gosec // metric label, not a credential
	loginMethodOAuthCode    = "oauth_code"
	loginMethodOAuthRefresh = "oauth_refresh"
	loginMethodAPIKey       = "api_key"
	loginMethodOAuthBearer  = "oauth_bearer" //nolint:gosec // metric label, not a credential
	loginMethodAnonymous    = "anonymous"

	// Reasons reported in the log line of a failed authentication.
	loginReasonInvalidCredentials    = "invalid_credentials" //nolint:gosec // log reason, not a credential
	loginReasonThrottledPrefix       = "throttled_"          // + one of the auth.LoginScope constants
	loginReasonPasswordLoginDisabled = "password_login_disabled"
	loginReasonUnknownClient         = "unknown_client"
	loginReasonInvalidRedirectURI    = "invalid_redirect_uri"
	loginReasonRedirectHostDenied    = "redirect_host_not_allowed"
	loginReasonConsentMissing        = "consent_not_confirmed"
	// Reasons for turning away a client that names itself by the URL of its
	// client ID metadata document.
	loginReasonInvalidClientID           = "invalid_client_id"
	loginReasonClientHostDenied          = "client_host_not_allowed"
	loginReasonClientMetadataLimit       = "client_metadata_rate_limited"
	loginReasonClientMetadataBusy        = "client_metadata_busy"
	loginReasonClientMetadataUnavailable = "client_metadata_unavailable"
	loginReasonClientMetadataInvalid     = "client_metadata_invalid"
	loginReasonUnknownCredential         = "unknown_credential"
	loginReasonUnknownToken              = "unknown_token"
	loginReasonExpiredToken              = "expired_token"

	// Texts shown to the person at the login form or returned to the client.
	msgInvalidCredentials     = "Invalid username or password."
	msgLoginBusy              = "The server is busy. Try again in a moment."
	descPasswordLoginDisabled = "password login is not configured on this server"
	descUnknownClient         = "unknown client"
	// descClientMetadataUnavailable is all a requester learns when no
	// metadata document of the client was obtained; the log has the reason.
	descClientMetadataUnavailable = "the client metadata document could not be fetched from the client_id URL, or what the URL serves is not the document of this client_id"

	// OAuth 2.1 / authorization endpoint fields.
	oauthClientID         = "client_id"
	oauthRedirectURI      = "redirect_uri"
	oauthState            = "state"
	oauthConfirmHost      = "confirm_host"
	oauthRevokeToken      = "token"
	oauthScope            = "scope"
	oauthCode             = "code"
	oauthCodeChallenge    = "code_challenge"
	oauthCodeVerifier     = "code_verifier"
	oauthRefreshToken     = "refresh_token" //nolint:gosec // OAuth field name, not a credential
	oauthGrantAuthCode    = "authorization_code"
	oauthErrorDescription = "error_description"
	oauthErrInvalidRedURI = "invalid_redirect_uri"
	oauthErrServerError   = "server_error"
	oauthErrAccessDenied  = "access_denied"
	invalidGrantError     = "invalid_grant"
	oauthErrInvalidReq    = "invalid_request"
	// oauthErrInvalidClient refuses a client_id that is the URL of a client
	// ID metadata document, or the document itself.
	oauthErrInvalidClient = "invalid_client"
	// oauthErrTemporarilyUnavailable is the body of a 503 from the
	// authorization endpoint.
	oauthErrTemporarilyUnavailable = "temporarily_unavailable"
	// oauthErrInvalidClientMetadata refuses a registration over one of its
	// metadata fields (RFC 7591 section 3.2.2).
	oauthErrInvalidClientMetadata = "invalid_client_metadata"
	// oauthErrTooManyRequests is the body of a 429 from the registration
	// and revocation endpoints.
	oauthErrTooManyRequests = "too_many_requests"

	// DADL ParamDef "in:" value reused in built-in tool fixtures.
	paramInQuery = "query"

	// OAuth 2.1 token-endpoint form field.
	oauthGrantType = "grant_type"

	// Authorization scheme literal.
	authSchemeBearer = "Bearer"

	// Paths that are also named in responses: the MCP endpoint and the
	// well-known prefix of the protected resource metadata (RFC 9728).
	pathMCP    = "/mcp"
	pathRevoke = "/revoke"
	// tokenAuthMethodNone is the only client authentication method: clients
	// registered here are public clients.
	tokenAuthMethodNone   = "none"
	pathProtectedResource = "/.well-known/oauth-protected-resource"

	// Answer to a request whose credential could not be checked right now,
	// and the Retry-After that goes with it, in seconds.
	msgAuthUnavailable        = "Authentication temporarily unavailable"
	authUnavailableRetryAfter = "1"

	// Anonymous user identifier and other common MCP literals.
	userAnonymous  = "anonymous"
	clientClaudeAI = "claudeai"

	// URL schemes checked when validating redirect URIs, file-broker URLs,
	// and when reconstructing the endpoint URL for the landing page.
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// Media types negotiated on the MCP endpoint.
	mimeTextHTML    = "text/html"
	mimeEventStream = "text/event-stream"
	// mimeJSON is the media type a client ID metadata document is asked
	// for and served with.
	mimeJSON = "application/json"
)

// OwnerCompany is the company of the caller TOOLMESH_AUTH_PASSWORD and
// TOOLMESH_API_KEY stand for.
const OwnerCompany = "default"
