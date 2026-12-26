# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| main    | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in ToolMesh, please report it
responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email: **security@dunkel.cloud**

You will receive an acknowledgment within 48 hours, and we aim to provide
a detailed response within 5 business days.

### What to include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Scope

The following are in scope:
- Authentication/authorization bypass
- Credential leakage through the Output Gate
- Injection attacks via tool parameters
- Policy engine (goja) sandbox escapes

The following are out of scope:
- Vulnerabilities in upstream dependencies (report to the dependency maintainer)
- Vulnerabilities in external MCP servers connected via MCPAdapter
- Denial of service through legitimate API usage

## Security Architecture

ToolMesh follows a security-by-default design:

- **Fail-Closed:** An authorization check, a policy or a credential lookup that fails ends the call. A credential that is not set is no failure: the call goes out without authentication, as public endpoints of an API need it, and ToolMesh reports the missing credential when it loads the backend. Backends that log in for a session or use the credentials of their users make no call without them.
- **Output Gate:** Every tool result passes through the policy engine
- **Credential Isolation:** Secrets are injected at runtime, never exposed in prompts
- **Audit Trail:** Every call of a tool of a backend, and of `upload_file` and `create_upload_url`, is recorded, a refused one too: as a log line, in a SQLite database or in both (`AUDIT_STORE`). Values a policy masks and parameters named like a secret are recorded as `[REDACTED]`. The calls a composite makes are not recorded one by one. An entry that cannot be written does not stop the call; it is logged and counted.
- **Authorization on by default:** Every tool call is checked by OpenFGA, built into ToolMesh (user, role, plan or company -> tool). Switching it off takes `TOOLMESH_AUTHZ_MODE=disabled`, which is reported at every start and recorded in the audit trail.
- **Authentication required:** With no `TOOLMESH_AUTH_PASSWORD`/`TOOLMESH_API_KEY` (or `users.yaml`/`apikeys.yaml`), every request is rejected — the server is never open by default.
- **Login throttling:** Failed password logins are limited per account and per client address, logged, and counted; an unknown username costs the same work and gets the same answer as a wrong password.
- **Bounded password hashing:** The number of bcrypt comparisons running at once is limited for the whole process. API keys are found by lookup and an access token never costs a comparison. Only API key entries that are configured as a bcrypt hash and have not been used since startup are still compared, one request at a time; configuring them with `key_sha256` removes that.
- **Unauthenticated requests are answered `401`** with a `WWW-Authenticate` challenge on `/mcp`, logged, and counted.
- **Safe defaults:** Logging defaults to `info` (no request payloads); the unauthenticated metrics port is bound to loopback by the Compose file; caller-supplied `file_url` fetches fail closed against private/internal addresses.
- **Composite children checked:** Nested `api.*` calls inside a composite go through authorization and the pre-execution gate; a REST adapter without that guard refuses them, also after a reload of `backends.yaml`.
- **Credentials bound to their backend:** A DADL reads only the credentials in the namespace of its `backends.yaml` entry (the longest matching entry name owns a credential; plus what the entry lists) and sends them only to its `base_url` host and port, its registrable domain and the entry's `allowed_hosts`, over https when `base_url` is https; a DADL that reaches further is refused at load, and every request is checked again.
- **Credentials stay with their backend:** A redirect to another origin never carries injected credentials or the `Referer`, and is never followed from `https` to `http`; token and login requests follow no redirects and use the backend's connection rules; tool paths and the session login URL cannot leave the host and path of `base_url`.
- **No secrets in error texts:** Transport errors name only scheme and host of a request, so a query-injected credential reaches neither the audit log nor a tool result, and the debug trace of a request shows it as `[REDACTED]`. A credential that an API or an MCP server quotes in its answer is replaced by `[REDACTED]` in the result and the error text, within [documented limits](docs/configuration.md#requests-to-rest-backends).
- **Typed arguments before the gate:** Parameters of REST tools are checked against their declared DADL types before any policy sees them, declared defaults included; a DADL with a parameter of no or an unknown type is refused when it is parsed.
- **Explicit OAuth consent:** The login page names the host that receives the authorization and requires a confirmation; `TOOLMESH_OAUTH_REDIRECT_HOSTS` can restrict redirect hosts. Token refresh and every access token are resolved against the current user configuration, and `/revoke` revokes tokens (RFC 7009); a revocation holds when Redis was unreachable at the time. With several instances on one Redis it holds at all of them while Redis answers and keeps its data; an instance that cannot reach Redis does not learn what was revoked at another, and answers `503` when it is asked to revoke a token it does not hold.
- **Client address from trusted proxies only:** `X-Forwarded-For` is honored only from `TOOLMESH_TRUSTED_PROXIES`; failed API keys, client registrations and token revocations are limited per address, also without Redis and while Redis cannot be reached.
- **Bounded code execution:** `execute_code` runs are limited in time, tool calls, stack depth and number in progress (`TOOLMESH_CODE_MAX_CONCURRENT`, at most half of it per user). Each script, an `execute_code` run or a call of a composite or unit tool, runs in a process of its own with a memory limit (`TOOLMESH_CODE_MEMORY_LIMIT`) and without the server's environment; a script that passes a limit ends with an error and does not affect the server. That process bounds memory, stack and time. It is not a privilege boundary: it runs as the same user as the server, and what keeps a script from files, the network and other processes is the sandbox, which offers none of them.

### Startup security posture

No default silently relaxes a control. At boot ToolMesh logs a single
**security-posture summary** listing every control still in a relaxed state
(missing auth credential, authorization disabled or open to everyone, open CORS, debug tools, login limits
switched off) with a remediation hint. These are logged at `WARN` in the default production posture;
set `TOOLMESH_DEV=true` on a development machine to report the same facts once at
`INFO`. `TOOLMESH_DEV` changes only the log level of this summary — it never
relaxes a setting.

For details, see [docs/architecture.md](docs/architecture.md).
