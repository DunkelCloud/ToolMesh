# ToolMesh Architecture

## Overview

ToolMesh is a secure, durable execution layer (middleware) between AI agents and enterprise infrastructure. It is **not** a tool itself — it orchestrates, authorizes, and secures the execution of tool calls on external MCP servers.

## The Six Pillars

### 1. Code Mode

LLMs can write typed JavaScript instead of error-prone JSON for tool calls. ToolMesh exposes two special tools:

- `discover_tools` — searches the tool catalog by regex (`pattern`) or BM25-ranked free text (`query`); output detail auto-scales from full TypeScript signatures down to a per-backend overview as the match count grows, capped at 50 KB per response
- `execute_code` — accepts JavaScript code and runs it in a sandboxed runtime (goja), in a process of its own with a memory and a time limit ([Timeouts](configuration.md#timeouts)); `toolmesh.*` calls are dispatched through the execution pipeline in the server, and `toolmesh.discover()` / `toolmesh.describe()` provide in-sandbox discovery without an extra MCP round-trip. The sandbox has the standard text codecs (`atob`, `btoa`, `TextEncoder`, `TextDecoder`) and no network or timer access. A failed call throws a `ToolError` with a semantic `code` (`not_found`, `denied`, `gate_rejected`, ...), the same error a composite's `api.*` call throws; the script decides with `try`/`catch` whether it goes on ([Errors in execute_code](configuration.md#errors-in-execute_code)). The arguments of a `toolmesh.*` call are one plain object, and they and the script's return value are JSON values: of an object its own enumerable members, `undefined` as `null`; a `Date` becomes the text its `toJSON` gives (no other `toJSON` is called), a `Map` the list of its `[key, value]` pairs, a `Set` or a typed array such as a `Uint8Array` the list of values it holds. `NaN`, `Infinity`, a `BigInt`, a `BigInt64Array` or `BigUint64Array`, an `ArrayBuffer`, a `Symbol`, a function (also as a member, such as a `toJSON` method), a `Promise`, a `Proxy` and an object, `Map` or `Set` that contains itself have no JSON form, and more than 1,000,000 values or more than 1,000 levels of nesting are too large: such an argument, or a first argument that is not a plain object, is refused before the gate with an error that names the path to the value (`argument "ids[1]" is NaN`), and the call is not made. The result lists every call in order; a failed call's entry carries the arguments it was made with (`params`), secrets redacted, and the fields of its error (`toolError`).

Before a script runs, ToolMesh parses it and refuses it if it uses a global that a script has no business with: `require`, `fetch`, `process`, `fs`, `os`, the timers, `globalThis`, `window`, `self` and the other globals of Node.js and browsers, and calls of `eval` and `Function`. The sandbox binds none of these globals, and `eval` and `Function` only as stubs that throw; the check is a second line of defense and names the cause before anything runs. It reads the whole script, loop heads, default values of parameters and destructuring patterns included, but it cannot see a key built at run time (`obj["con" + "structor"]`) or an alias (`const g = this; g.require`): the sandbox, not the check, is the boundary. A script runs as the body of a function in strict mode, so `this` is never the global object; the check refuses a script that closes that function early and goes on outside it (`return 1; })(); ...`), and a script it cannot parse. `lint-dadl` runs the same check on the code of DADL composites.

- As the key of a data object, such a name is allowed: `pkg.require?.php`, `pkg["require"]` and `const {require: deps} = pkg` read the `require` section of a parsed `composer.json`, `device.os` and `links.self.href` read fields of an API response.
- As a variable, as in `require("fs")`, and as a member of `this`, `globalThis`, `window`, `self` or `global`, as in `this.require`, `globalThis["fetch"]` or `const {require: r} = this`, it is refused. A script cannot use one of these names for a variable of its own either: `const os = device.os` is refused where `os` is used.
- `constructor`, `__proto__`, `getOwnPropertyDescriptor`, `getOwnPropertyDescriptors` and `Reflect` lead into the runtime itself and are refused on every object, as `obj.constructor`, `obj["constructor"]`, ``obj[`constructor`]`` and `const {constructor: c} = obj`. A key of one of these names in data is read through `Object.entries`: `Object.entries(obj).find(([k]) => k === "constructor")?.[1]`.

### 2. Audit (Execution Trail)

Every tool execution is recorded as an audit entry. The audit store is pluggable:

- **`log` (default)** — structured slog output, zero dependencies, write-only
- **`sqlite`** — append-only SQLite database with indexed columns, queryable via SQL
- **Both at once** (`AUDIT_STORE=log,sqlite`) — every entry goes to each store in
  the list (`audit.MultiStore`): the log line keeps reaching a log pipeline, the
  database answers queries. A store that fails to write an entry does not keep
  it from the other; queries go to the first store that answers them.
- **Timeout enforcement** via `context.WithTimeout` on backend calls (`TOOLMESH_EXEC_TIMEOUT`)
- **Retries** handled by DADL `errors.retry_strategy` for REST backends

### 3. OpenFGA (Authorization)

Fine-grained, relationship-based authorization, on by default. In the default
`embedded` mode ToolMesh runs OpenFGA as a library inside its own process, on
a SQLite datastore in the data directory (`authz.db`). It creates the store
and the model on first start and writes the model again when a new version
changes it. In `external` mode it checks against an OpenFGA server operated
separately and never writes to it.

The embedded model keeps only the rules from configuration in the store:
**grants**, which user, role, plan, company or everyone may execute all tools,
the tools of a backend, the tools of a DADL access class, or single tools,
**denies** of the same form, which win over every grant, and **kits**, named
bundles of tools that a caller is granted as a whole. A kit is a role: the
store holds what its holders may execute, and holding it is a contextual
tuple. Grants come from a preset or from `config/authz.yaml`, denies and kits
from that file; ToolMesh writes them at startup and whenever the file
changes. Everything else is passed with each check as contextual tuples, so it
cannot drift from where it is configured:

```
caller (from authentication)      tool (from routing and DADL)
  user:<id> ─ member ─▶ company     tool:<name> ─ instance ─▶ instance:toolmesh
           ─ subscriber ─▶ plan                ─ backend ──▶ backend:<name>
           ─ assignee ─▶ role                  ─ access_class ▶ access_class:<class>
           ─ holder ─▶ kit                     ─ backend_access ▶ backend_access:<name>:<class>

tool#can_execute = (executor on the tool, its instance, its backend, its access class
                    or its backend_access) but not blocked on any of them
```

`backend_access` stands for the tools of one backend with one access
classification, so a kit can cover `graylog:read` without two kits ever
combining into more than each covers.

The backend is the one the call is routed to (longest-prefix match), not the
first part of the tool name. A tool listing is filtered with one check per
group of tools that share a backend and access class and have no grants of
their own, which gives the same result as checking every tool.

The authorization check happens before any tool execution (fail-closed): an
error in the check denies the call. If the check denies, the pipeline stops
immediately and the call is audited as `denied`; the denial names the kits
that would allow the call. Discovery also lists the tools a kit covers,
marked `grant_required`, and the meta-tool `tell_me_my_rights` answers what a
caller may do, per backend or as a preflight over the tools of a task. Both
are information only. A caller asks for a kit with the meta-tool
`request_grant`; an approver from `config/authz.yaml` approves it on the
approver API (`/grants`) with a key of its own, or on the approval page
(`/approve/<id>`) by signing a statement ToolMesh writes for the request with
the key of its BIP-322 address, possibly for fewer entries of the kit and less
time. The grant lives in Redis, or in process memory without one, until it
expires or is revoked, and every check passes the caller's granted kits as
contextual tuples: a whole kit as its role, a part of one as the entries
granted. A signed approval is also kept as a record (statement, signature,
address, time) in `data/grant-anchors.db` and anchored with OpenTimestamps
(`internal/grantanchor`, `internal/ots`): the record's SHA-256 digest goes to
public calendars, which put it into Bitcoin, so that the approval stays
provable on SHA-256 and proof of work alone should the signature scheme ever
be broken. The anchoring runs beside the approval and never decides about
access; `toolmesh proof list|export|verify` checks the evidence without a
running ToolMesh. `TOOLMESH_AUTHZ_MODE=disabled`
is the only way to skip the check; it is reported at startup and recorded in
the audit trail.

### 4. MCP Aggregation

The MCPAdapter connects to multiple external MCP servers and aggregates their tools:

- Tools are prefixed with the backend name: `memorizer_retrieve_knowledge`
- Routing is automatic based on the prefix
- Both HTTP (Streamable HTTP) and STDIO transports are supported
- Servers of MCP revision 2026-07-28 and of the older revisions with the `initialize` handshake are connected alike; see [ADR-0006](adr/0006-two-generations-of-mcp-on-one-endpoint.md)

### 5. Credential Store

Credentials are injected at execution time within the executor pipeline scope. They never appear in prompts, logs, or model context.

Two stores for the instance's credentials are built in. `embedded` reads `CREDENTIAL_<NAME>` environment
variables. `command` runs a configured command (for example a sops
decryption), keeps the dotenv lines it prints in memory only and refreshes
them on an interval or when the output asks for it with `RELOAD_IN`. Under
Docker the environment ends up in the container configuration on disk; the
`command` store keeps credentials out of it, and stdio backends receive only
the values their `credential_env` names. See
[configuration.md](configuration.md#command-store).

A backend can also use credentials of the calling user: names listed under
`user_credentials` in its `backends.yaml` entry are read from a separate,
encrypted store that users fill on the page `/credentials`, and never from the
instance's store. See
[Credentials of Users](configuration.md#credentials-of-users).

### 6. Gate

A JavaScript policy engine (powered by goja) evaluates every tool call twice: before the backend runs (pre-execution, with the tool name and parameters) and on its result (post-execution, with the response). Policies can:

- Reject requests (throw an error)
- Check rate limits
- Validate authentication state
- Rewrite parameters before the call and filter or modify response content after it

A kit the caller holds (see [Kits](configuration.md#kits)) replaces the pre-execution gate for the tools it covers: only policies that declare `// toolmesh: enforce-with-kit` still run, the rest yield to the approver's decision. The post-execution gate runs for every call.

## Execution Pipeline

```mermaid
sequenceDiagram
    participant Agent as AI Agent
    participant MCP as MCP Server
    participant Exec as Executor
    participant FGA as OpenFGA
    participant Cred as Credential Store
    participant Gate as Gate (JS policies)
    participant Back as Backend

    Agent->>MCP: tools/call
    MCP->>Exec: ExecuteTool()
    Exec->>FGA: Check(user + held kits, can_execute, tool)
    FGA-->>Exec: allowed/denied
    alt denied
        Exec-->>MCP: Error: unauthorized (names the kits that would allow it)
    end
    Exec->>Cred: Get(api_key, tenant)
    Cred-->>Exec: credential
    Exec->>Gate: EvaluatePre(context)
    Note over Exec,Gate: a held kit that covers the tool skips every policy without "toolmesh: enforce-with-kit"
    Gate-->>Exec: pass/reject
    Exec->>Back: Execute(tool, params)
    Back-->>Exec: ToolResult
    Exec->>Gate: EvaluatePost(context)
    Gate-->>Exec: pass/reject/modified
    Exec-->>MCP: ToolResult
    MCP-->>Agent: response
```

Every step fails closed, and every exit writes an audit entry. The
authorization step decides first, with the kits the caller holds passed as
contextual tuples, so a deny blocks the call before any policy is asked.
When a held kit covers the tool, the executor marks the pre-execution gate
context as kit-covered: the gate then runs only the policies with the
directive and reports the rest as skipped, which the audit entry records as
`kit_applied` (the kit) and `gate_skipped` (the policies), next to
`held_kits`. Nested `api.*` calls inside a composite go through the same
authorization and pre-execution checks (`CheckChild`), kit included.

## Project Structure

```
toolmesh/
├── cmd/
│   ├── toolmesh/       # Main entrypoint (MCP Server), `toolmesh check`, `toolmesh doctor`, `toolmesh proof`, `toolmesh init`, `toolmesh user`, `toolmesh apikey`, `toolmesh backend`
│   ├── lint-dadl/      # CLI: Validate DADL composite files
│   └── openapi2dadl/   # CLI: Convert an OpenAPI document into a DADL
├── internal/
│   ├── mcp/            # MCP Server (Streamable HTTP + STDIO)
│   ├── backend/        # ToolBackend interface + MCPAdapter
│   ├── executor/       # ExecuteTool pipeline (AuthZ → Creds → Gate → Exec → Audit)
│   ├── audit/          # Audit store interface + log/sqlite implementations, several at once
│   ├── authz/          # Authorization: embedded OpenFGA, external client, presets, grants
│   ├── grants/         # Kit requests, approvals and grants (request_grant, /grants)
│   ├── grantanchor/    # Signed approvals kept and anchored (toolmesh proof)
│   ├── ots/            # OpenTimestamps proofs, calendar client, merkle paths
│   ├── credentials/    # Credential store interface, EmbeddedStore, CommandStore
│   ├── gate/           # Output Gate (goja policy engine)
│   ├── guidance/       # Instructions and skills of the operator
│   ├── telemetry/      # Counts per DADL and the daily report
│   ├── updatecheck/    # Daily check for a newer release
│   ├── ownrequest/     # HTTP requests of ToolMesh itself: telemetry, release check
│   ├── diagnostics/    # Record of how calls ended, setup help (toolmesh doctor)
│   ├── yamlfile/       # Lines of a YAML file for messages about its content, edits that keep its comments
│   ├── atomicfile/     # Replaces a file in one step
│   ├── userctx/        # UserContext propagation
│   └── config/         # Environment-based configuration
├── config/             # Backend configuration (backends.yaml)
├── tools/              # TypeScript tool definitions (canonical source)
└── docs/               # Documentation
```

## Extension Model

ToolMesh uses a registry-based extension model inspired by Go's `database/sql`
driver pattern. Three component types are extensible:

| Component | Registry | Built-in | Extension Point |
|-----------|----------|----------|-----------------|
| Credential Store | `credentials.Register()` | `embedded`, `command` | `CREDENTIAL_STORE=<name>` |
| Tool Backend | `backend.Register()` | `mcp`, `echo` | `config/backends.yaml` |
| Output Gate Evaluator | `gate.RegisterEvaluator()` | `goja` | `GATE_EVALUATORS=<list>` |

Extensions register themselves via `init()` functions. Enterprise extensions
live in a separate module and are included via Go build tags:

```
go build -tags enterprise ./cmd/toolmesh
```

The open-source core includes all interfaces and the built-in implementations.
Enterprise implementations (InfisicalStore, VaultStore, Compliance-LLM evaluator,
etc.) are available separately.
