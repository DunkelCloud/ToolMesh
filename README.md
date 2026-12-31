# ToolMesh

**Your agent gets the tools. ToolMesh keeps the keys.**

ToolMesh is a self-hosted MCP gateway. Claude, ChatGPT and other MCP clients connect to one endpoint and call tools from GitHub, NetBox, Stripe, Zammad or your own REST API. ToolMesh holds the API keys, checks for every call whether the caller may make it, and writes each call to an audit log.

REST APIs come in through DADL (Dunkel API Description Language) files, a few lines of YAML per endpoint that an LLM can write for you. Existing MCP servers, over HTTP or stdio, sit behind the same endpoint, and so do commands on your own hosts, run over SSH from templates you write. Use it when agents need your internal systems and you want to decide who may call what without handing out API keys.

[![CI](https://github.com/DunkelCloud/ToolMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/DunkelCloud/ToolMesh/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/DunkelCloud/ToolMesh.svg)](https://pkg.go.dev/github.com/DunkelCloud/ToolMesh)
[![Coverage: 80 % or more, checked by CI](https://img.shields.io/badge/coverage-%E2%89%A580%25-brightgreen.svg)](https://github.com/DunkelCloud/ToolMesh/actions/workflows/ci.yml?query=branch%3Amain)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

## Why

An MCP client that talks to five systems usually holds five API keys in its configuration, and every agent that uses the client may call every tool those keys open. An MCP server offers the endpoints its author chose; when you need another one, you wait for a release or fork the server. And when an agent did something unexpected, the question "which tool did it call, with which parameters?" often has no answer.

ToolMesh moves the keys, the permissions and the record of calls into one service you run yourself.

## What you get

- One MCP endpoint for many backends: REST APIs through DADL files and existing MCP servers over HTTP or stdio. Tools are named `<backend>_<tool>`, for example `github_list_issues`.
- Commands on your hosts over SSH, without a shell for the agent. A command file lists them as templates with typed parameters (`journalctl -u {unit} -n {lines}`); the agent picks one and fills in values. ToolMesh checks the values, quotes every argument, logs in with a key it keeps and connects only to a host whose key it knows. Each command is a tool like any other, with an access class and an audit entry; see [SSH backends](docs/configuration.md#ssh-backends).
- API keys stay on the server. ToolMesh reads them from its environment (`CREDENTIAL_<NAME>`) and adds them to the request at call time, so they appear neither in prompts nor in the client configuration.
- Credentials of users where an API has an account per person, such as a mailbox. Each user stores their own on a page of ToolMesh, several accounts if they have them, and a call is made with the calling user's. Where an OAuth2 API replaces the refresh token with every renewal, ToolMesh keeps the new one with the account. Off until you set a key; see [Credentials of Users](docs/configuration.md#credentials-of-users).
- Authorization from the first start. OpenFGA runs inside ToolMesh; grants name users, roles, plans or companies and allow all tools, a backend, single tools or an access class such as `read`. Tool listings show each caller only what it may call. Rights that are needed only now and then can be bundled as kits: the agent asks for one, a person approves it, and the grant ends after its time. An approver can sign the approval with the key of a Bitcoin address (BIP-322); ToolMesh anchors signed approvals with OpenTimestamps, so they stay provable should that signature scheme ever be broken ([Anchoring signed approvals](docs/configuration.md#anchoring-signed-approvals)).
- An audit entry for every call: who called which tool, how long it took and how it ended. By default as structured log lines; with `AUDIT_STORE=sqlite` in a database you can query with SQL and with the parameters of each call, with `log,sqlite` in both.
- Code Mode. The model sees two tools, `discover_tools` and `execute_code`, looks up the signatures it needs and writes short JavaScript that makes several calls in one round trip. A client with hundreds of tools behind ToolMesh does not load all their definitions into its context.
- Files without their bytes in the conversation. `upload_file` fetches a file from the web into ToolMesh's file broker, and `create_upload_url` gives an agent a one-time URL to `PUT` a file from its own machine to, in parts if it is large; a tool then takes the file by its handle. See [File Broker](docs/configuration.md#file-broker).
- Optional JavaScript policies that check a call before it runs and filter its result, for example to redact personal data. Examples are in [`config/policies/examples/`](config/policies/examples/).
- Optional house rules per backend. A `hint` in `backends.yaml` says what an agent must know before it uses a backend, such as a naming convention. With `hint_required_for`, the calls you pick, such as all writes or single tools, are refused until the agent shows that it has received the hint, so every conversation gets it before its first such call.
- Instructions and skills you write yourself. `config/instructions.md` tells every client which systems are here and what to use when; a skill in `config/skills/` describes one kind of task, and clients that support [MCP skills](https://modelcontextprotocol.io/extensions/skills/overview) load it when it is needed. Changes take effect without a restart; see [Instructions and Skills](docs/configuration.md#instructions-and-skills).

## How it works

Every tool call runs through the same steps. A step that fails stops the call, and the audit entry says where it ended.

```
MCP client (Claude Code, Claude Desktop, ChatGPT, ...)
   |
   |  one MCP endpoint, e.g. https://toolmesh.example.com/mcp
   v
ToolMesh
   1. authenticate     OAuth 2.1 or API key
   2. authorize        OpenFGA: may this caller call this tool?
   3. add credential   the backend's API key, from the server's environment
   4. policy, before   optional JavaScript check of the parameters
   5. call             REST API via DADL, an MCP server, or a command over SSH
   6. policy, after    optional JavaScript filter of the result
   7. audit            one entry per call, also for denied and failed calls
   |
   v
GitHub API, NetBox API, your own REST API, existing MCP servers, your hosts
```

A DADL file describes a REST API as MCP tools. This is all it takes for a tool that lists the issues of a GitHub repository:

```yaml
tools:
  list_issues:
    method: GET
    path: /repos/{owner}/{repo}/issues
    description: "List issues for a repository"
    params:
      owner: { type: string, in: path, required: true }
      repo:  { type: string, in: path, required: true }
      state: { type: string, in: query }
```

The file also declares how the API authenticates (bearer token, API key, OAuth2, session login, [AWS Signature Version 4](docs/configuration.md#aws-signature-version-4) for S3 and the stores that speak its API), how it pages, when to retry, whether it answers in XML ([converted to JSON](docs/configuration.md#xml-responses), as for S3, IAM and STS) and whether it takes large files in chunks ([resumable uploads](docs/configuration.md#resumable-uploads), as YouTube and Drive do). ToolMesh does the HTTP work. The [DADL registry](https://dadl.ai/browse) holds descriptions that are ready to use; for an API it does not have, ask an LLM that knows the [DADL spec](https://dadl.ai/spec/dadl-spec-v0.2) and test the result against the real API. The paper [DADL: A Declarative Description Language for Enterprise Tool Libraries in LLM Agent Systems](https://arxiv.org/abs/2605.05247) explains the design.

In Code Mode the model calls these tools from JavaScript:

```javascript
const repos = await toolmesh.github_list_repos({ sort: "updated" });
const issues = await toolmesh.github_list_issues({
  owner: repos[0].owner.login,
  repo: repos[0].name,
  state: "open"
});
```

The script runs in a sandbox (goja), in a process of its own with a memory and a time limit, and each `toolmesh.*` call goes through the steps above in the ToolMesh server. A call that fails throws a `ToolError` with a code such as `not_found`, `rate_limited` or `denied`, so the script decides with `try`/`catch` whether it goes on ([Errors in execute_code](docs/configuration.md#errors-in-execute_code)). More in [docs/architecture.md](docs/architecture.md).

## Status

ToolMesh is at version 0.x. A minor release can still change the configuration; the [changelog](CHANGELOG.md) lists under *Changed* and *Deprecated* what an operator has to adjust.

`docker compose up` pulls the latest release (`ghcr.io/dunkelcloud/toolmesh:latest`, at present v0.8.0). This README describes `main`; when `main` is ahead of the latest release, this section names what the release does not have yet.

Not in v0.8.0: `toolmesh init`, `user`, `apikey` and `backend`, the [commands that change the configuration](docs/configuration.md#commands-that-change-the-configuration), and with them the Compose service `toolmesh-admin`. v0.8.0 ignores such a command and starts a server instead. Until the next release, write the files by hand, as the steps below do.

## Getting started

To look first, connect an MCP client to the public demo at [demo.toolmesh.io](https://www.toolmesh.io/en/demo/). It serves the Hacker News APIs; login `dadl` / `toolmesh`.

For your own instance you need:

- Docker with Docker Compose. The Compose file starts ToolMesh and KeyDB (Redis-compatible, holds the OAuth state).
- A free port, 8123 by default (`TOOLMESH_PORT`).
- For Claude Desktop, claude.ai and most other clients an HTTPS URL. ToolMesh serves HTTPS itself once it has a certificate, from Let's Encrypt or from files, or stands behind a reverse proxy with TLS (see [Connecting clients](#connecting-clients)). Claude Code also connects over plain HTTP on localhost.

The following steps end with a first tool call. They use the Hacker News DADL that ships with ToolMesh and needs no API key.

1. Clone the repository.

   ```bash
   git clone https://github.com/DunkelCloud/ToolMesh.git
   cd ToolMesh
   ```

2. Create `.env` and set an API key. Without a password or API key ToolMesh rejects every request.

   ```bash
   cp .env.example .env
   echo "TOOLMESH_INSTALL_SOURCE=readme" >> .env
   # in .env:
   #   TOOLMESH_API_KEY=<output of: openssl rand -hex 32>
   ```

   The second line tells us which instructions people use: the word `readme` goes out with the [telemetry](#telemetry), and nothing else changes. Leave it out if you prefer.

3. Register the Hacker News backend.

   ```bash
   cat > config/backends.yaml <<'EOF'
   backends:
     - name: hackernews
       transport: rest
       dadl: hackernews.dadl
   EOF
   ```

   From the next release on, a command does the work of steps 2 and 3. It asks for the kind of login and for the first API, makes the API key or takes a password, and ends with the command for step 5:

   ```bash
   cp .env.example .env
   docker compose run --rm toolmesh-admin init
   ```

4. Start ToolMesh and check that it answers.

   ```bash
   docker compose up -d
   curl http://localhost:8123/health
   ```

5. Connect Claude Code.

   ```bash
   claude mcp add -t http \
     -H "Authorization: Bearer <YOUR_API_KEY>" \
     -s user toolmesh http://localhost:8123/mcp
   ```

6. Ask Claude Code: "What are the top stories on Hacker News right now?" It calls `hackernews_get_top_stories` through ToolMesh, and the audit entry shows up in `docker compose logs toolmesh`.

### Let an agent set it up

A coding agent can do these steps for NetBox, Checkmk or Zammad. In Claude Code:

```bash
claude plugin marketplace add DunkelCloud/ToolMesh
claude plugin install toolmesh@toolmesh
```

Then ask: "Set up ToolMesh for my NetBox." Codex installs the same plugin with `codex plugin marketplace add DunkelCloud/ToolMesh` and `codex plugin add toolmesh@toolmesh`. For any other agent, point it to [SKILL.md](plugins/toolmesh/skills/toolmesh-setup/SKILL.md).

You enter the credentials in `.env` yourself. The skill tells the agent not to ask for them, not to read the file and not to run commands that print it. That is an instruction, not a barrier: an agent with access to your files could read `.env`, so use a read-only credential for the product.

### Your own API

1. Take a DADL from [dadl.ai/browse](https://dadl.ai/browse) or have an LLM write one, and put the file into `dadl/`.
2. Add the backend to `config/backends.yaml`:

   ```yaml
   backends:
     - name: deepl
       transport: rest
       dadl: deepl.dadl
       url: "https://api.deepl.com/v2"
   ```

   Or let ToolMesh write the entry. It checks the DADL and names the variable for step 3 (not in v0.8.0):

   ```bash
   docker compose run --rm toolmesh-admin backend add deepl --url https://api.deepl.com/v2
   ```

3. Put the API key into `.env`. The name is `CREDENTIAL_` plus the DADL's `credential` field in upper snake case; the DADL's `setup` section names it.

   ```bash
   CREDENTIAL_DEEPL_AUTH_KEY=your-deepl-api-key
   ```

4. Apply the change with `docker compose up -d` (a plain `restart` does not read a changed `.env`).

An API too large to describe by hand can be converted from its OpenAPI 3 document with `openapi2dadl` (`go run ./cmd/openapi2dadl`). The result is an ordinary DADL that you review and load like any other; a profile per API sets auth, filters and scope. See [ADR-0009](docs/adr/0009-dadl-from-openapi-at-build-time.md) and the [Cloudflare example](cmd/openapi2dadl/examples/cloudflare).

For internal services on private addresses or with self-signed certificates, a backend entry takes `allow_private_url` (default: true) and `tls_skip_verify` (default: false).

### An existing MCP server

```yaml
backends:
  - name: notes
    transport: http
    url: "https://notes.example.com/mcp"
    api_key_env: "NOTES_API_KEY"
```

with `CREDENTIAL_NOTES_API_KEY=...` in `.env`. A local MCP server runs with `transport: stdio`, `command` and `args`; [config/backends.yaml.example](config/backends.yaml.example) shows all fields. The server may speak MCP revision 2026-07-28 or an older one with the `initialize` handshake; ToolMesh finds out when it connects ([MCP server backends](docs/configuration.md#mcp-server-backends)). Tools that the server adds or removes while it runs show up in ToolMesh without a restart, and a server that was down at the start is connected once it is up ([Tools that change while ToolMesh runs](docs/configuration.md#tools-that-change-while-toolmesh-runs)).

### Commands on a host

1. Copy [config/ssh/linux-host.yaml.example](config/ssh/linux-host.yaml.example) to `config/ssh/linux-host.yaml` and keep the commands you want. A command is a template:

   ```yaml
   service_restart:
     description: Restart a service
     access: write
     argv: [sudo, -n, systemctl, restart, "{unit}"]
     params:
       unit: { enum: [caddy, toolmesh] }
   ```

2. Put the key of the host into `config/ssh/known_hosts` and compare its fingerprint with the host's own.

   ```bash
   ssh-keyscan web1.example.com >> config/ssh/known_hosts
   ```

3. Add the backend to `config/backends.yaml`:

   ```yaml
   backends:
     - name: web
       transport: ssh
       commands: ssh/linux-host.yaml
       ssh:
         user: toolmesh
         hosts: [web1.example.com]
         known_hosts: ssh/known_hosts
         key_credential: web_ssh_key
   ```

4. Put the private key of the account into `.env` as `CREDENTIAL_WEB_SSH_KEY`, as one line of base64 (`base64 -w0 id_ed25519`). A key under a passphrase takes `passphrase_credential` as well, and both can come from the [command store](docs/configuration.md#command-store) instead of `.env`.

5. Apply the change with `docker compose up -d`.

The agent now has one tool per command. `web_service_restart` restarts `caddy` or `toolmesh` and nothing else. On the host, give the account only what the templates need: `restrict` in `authorized_keys`, and `sudoers` entries with the exact commands. All settings are in [SSH backends](docs/configuration.md#ssh-backends).

## Checking the configuration

A misspelled name in a grant does not stop ToolMesh; the rule just does nothing. After a change, and before an update, let ToolMesh check the files:

```bash
docker compose run --rm toolmesh check
```

```text
/app/config/authz.yaml:4: error: grant 1: there is no backend "githb" (similar: github) [backend_unknown]
```

It reads the environment, `backends.yaml` with its DADLs, `users.yaml`, `apikeys.yaml`, `authz.yaml`, the policies, the instructions and the skills as a start does, compares the names they use for each other, and reports everything it finds with file and line. It writes nothing and connects to no backend, so it runs next to a ToolMesh that is in use. To see whether your configuration works with a new version, run `docker compose pull toolmesh` first: the check then uses the new image, and the running container keeps the old one until `docker compose up -d`. `--json` prints the findings for scripts, and the exit code is 1 when there is an error. The codes are in [Checking the configuration](docs/configuration.md#checking-the-configuration-toolmesh-check).

## Getting help

When a backend or a client does not work, start with a report about your installation:

```bash
docker compose exec toolmesh /toolmesh doctor
```

It prints the version, every backend with the state of its credentials (set or not set), whether its host answers, and how the latest calls failed (`auth`, `connection`, `timeout` and so on). It holds no credential values, host names or error texts, and ToolMesh sends it nowhere. When ToolMesh does not start at all, `docker compose run --rm toolmesh doctor` prints the same report.

If you do not get on with it, open a [request for help](https://github.com/DunkelCloud/ToolMesh/issues/new?template=setup-help.yml). The report has a field of its own there; it names your backends, so read it before you paste it. The start log has a link that fills in your version, and so does the answer to a call of a backend that has not worked yet. What the report shows is described in [Diagnostics](docs/configuration.md#diagnostics-toolmesh-doctor).

## New versions

ToolMesh asks GitHub for its latest release, a few minutes after a start and then once a day. When that is newer than the one you run, it writes a warning with a link to the release notes into the log; `toolmesh doctor` and the metric `toolmesh_update_available` show it too. ToolMesh does not update itself. The request says nothing about your installation, not even its version; GitHub sees the sender's IP address. `TOOLMESH_UPDATE_CHECK=false` in `.env` turns the check off, and the telemetry setting below does not affect it. More in [New Releases](docs/configuration.md#new-releases).

To get an e-mail instead, choose *Watch*, *Custom*, *Releases* on the [repository page](https://github.com/DunkelCloud/ToolMesh).

## What it does not do

- It serves plain HTTP until you turn TLS on. For anything beyond localhost, give it a certificate ([TLS](docs/configuration.md#tls)) or put a reverse proxy in front.
- It holds the backends' keys. Each client still signs in to ToolMesh, with OAuth or with an API key that sits in its configuration.
- It enforces no policy until you add one. The policy engine runs every `.js` file directly in `config/policies/`; the shipped examples lie one level deeper and stay inactive.
- Its default audit log is write-only. Searching past calls with SQL needs `AUDIT_STORE=sqlite`, or `log,sqlite` to keep the log lines as well.
- It anchors signed approvals, not the audit log: the anchor proves that an approval existed before a Bitcoin block, and says nothing about whether the log is complete. By default it sends a SHA-256 digest of each signed approval to four public OpenTimestamps calendars; `TOOLMESH_GRANT_ANCHOR_CALENDARS=none` turns that off.
- It speaks REST through DADL, MCP, and SSH for the commands of a command file. Other protocols, such as gRPC, SOAP or direct database access, need an MCP server in front.
- It gives an agent no shell. Over SSH it runs one listed command per call, without a terminal, a session or file transfer. A template is as wide as its program: one that runs `sh -c` with a parameter is a shell again.
- It does not check a DADL an LLM wrote. Test new tools against the real API, best with a throwaway account or test data.
- An `execute_code` script makes at most 50 tool calls and runs at most 120 seconds (`TOOLMESH_CODE_TIMEOUT`).

## Telemetry

ToolMesh sends usage statistics once every 24 hours, the first time a few minutes after the first start: a random site ID, the SHA-256 hash of each DADL file, the number of tool calls and errors per DADL, how many of these errors fell into each of seven classes such as `auth` or `timeout`, the number of MCP server backends, the ToolMesh version and, if you set one, the install source. It sends no user IDs, keys, parameters, URLs, host names, error texts or request content; the receiving endpoint sees the sender's IP address. To switch it off, set `DO_NOT_SEND_ANONYMOUS_STATISTICS=yes` in `.env`. Every field is described in [Telemetry](docs/configuration.md#telemetry).

## Connecting clients

Most MCP clients, Claude Desktop among them, accept only `https://` URLs. ToolMesh serves plain HTTP by default; for HTTPS pick one of these:

| Option | When to use |
|--------|-------------|
| Built-in TLS | Self-hosted with a public domain and no proxy: `TOOLMESH_TLS_ACME=true` gets a Let's Encrypt certificate for the host name of `TOOLMESH_ISSUER` and renews it; certificate files work too. See [TLS](docs/configuration.md#tls) |
| Caddy | A reverse proxy with automatic Let's Encrypt certificates, when the host serves other sites too |
| Cloudflare Tunnel | No open ports |
| nginx / Traefik | Already in your stack |

With built-in TLS, three lines in `.env` are enough when port 443 of the host name reaches the machine:

```bash
TOOLMESH_ISSUER=https://toolmesh.example.com/
TOOLMESH_TLS_ACME=true
TOOLMESH_PORT=443
```

Claude Desktop, in its MCP config:

```json
{
  "mcpServers": {
    "toolmesh": {
      "url": "https://toolmesh.example.com/mcp"
    }
  }
}
```

For local development without a proxy, `http://localhost:8123/mcp` works if you edit `claude_desktop_config.json` by hand (the settings dialog requires `https://`).

claude.ai (custom connector) and ChatGPT sign in with OAuth 2.1 (PKCE S256); use the public HTTPS URL as the MCP endpoint.

The endpoint speaks MCP revision 2026-07-28, which has no sessions and no handshake, and the older revisions that open with `initialize`. It tells them apart per request, so clients of both kinds use the same URL and nothing is set for it. ToolMesh keeps no session in either case, and several instances need no session affinity. See [Protocol revisions](docs/configuration.md#protocol-revisions).

## Authentication

Clients sign in with OAuth 2.1, which suits clients with a login dialog, or send an API key as bearer token, which suits Claude Code and scripts. Both work side by side. OAuth state (tokens, codes, registered clients) is kept in Redis and survives restarts.

An OAuth client needs no setup on the ToolMesh side: it registers at `/register`. With `TOOLMESH_CIMD_ENABLED=true` a client can also name itself by the URL of its client ID metadata document, the way of MCP revision 2026-07-28. ToolMesh then fetches that document: only from public addresses, without following redirects, limited in time, size and number, and from the hosts in `TOOLMESH_CIMD_HOSTS` alone once that is set. Either way, being known gives a client no access: a user has to log in. The redirect back to the client carries the issuer as `iss` (RFC 9207). See [client registration](docs/configuration.md#client-registration).

For one person, `TOOLMESH_AUTH_PASSWORD` (OAuth login) or `TOOLMESH_API_KEY` in `.env` is enough. `TOOLMESH_AUTH_USER`, `TOOLMESH_AUTH_PLAN` and `TOOLMESH_AUTH_ROLES` set the identity (defaults: `owner`, `pro`, `admin`).

For several users, `config/users.yaml` lists them with the bcrypt hashes of their passwords, and `config/apikeys.yaml` the API keys, each by its SHA-256. These commands write both files (not in v0.8.0; [by hand](docs/configuration.md#api-keys) it works in every version):

```bash
docker compose run --rm toolmesh-admin user add alice --role admin
docker compose run --rm toolmesh-admin apikey add ci-bot --plan pro
```

The first asks for the password. The second makes a new key and prints it once; the file has only its hash. `user set-password`, `user remove` and `apikey remove` do the rest. The result reads like this:

```yaml
# config/users.yaml
users:
  - username: alice
    password_hash: "$2a$10$..."
    roles: [admin]

# config/apikeys.yaml
keys:
  - key_sha256: "<SHA-256 of the key, 64 hex characters>"
    user_id: ci-bot
    plan: pro
```

The commands keep the comments and the order of a file you wrote yourself, check the result as `toolmesh check` does before they write it, and take everything as flags, so that scripts can use them. The service `toolmesh-admin` is the only one that can write to `config/`; the server cannot. See [Commands that change the configuration](docs/configuration.md#commands-that-change-the-configuration).

A change to `users.yaml` or `apikeys.yaml` takes effect within about ten seconds, without a restart: a removed user or key stops working with the next request, and a new password ends the sessions issued for the old one. A file that does not load is refused and the previous one stays in force ([Changing Users and API Keys](docs/configuration.md#changing-users-and-api-keys)).

Each key maps to its own identity, whose plan and roles flow into authorization. Entries with a bcrypt `key_hash` from earlier versions keep working. Failed logins are throttled per account and per address, and a request without a valid credential gets a `401` that starts the OAuth flow in MCP clients. See [docs/configuration.md](docs/configuration.md#api-keys) for keys, [login throttling](docs/configuration.md#login-throttling), [unauthenticated requests](docs/configuration.md#unauthenticated-requests) and [client registration](docs/configuration.md#client-registration).

## Authorization

Every tool call is checked, and tool listings show each caller only the tools it may call. ToolMesh runs [OpenFGA](https://openfga.dev) in its own process and keeps the data in `data/authz.db`; `TOOLMESH_AUTHZ_MODE=external` uses an OpenFGA server you operate instead, `disabled` switches checks off (reported at every start and in the audit trail).

Without a grants file a preset applies:

| Preset | Who may call what |
|--------|-------------------|
| `single-user` | the owner (`TOOLMESH_AUTH_USER`) and role `admin`: every tool. Default without `users.yaml`/`apikeys.yaml`. |
| `team` | as `single-user`, plus plan `pro`: every tool, plan `free`: every `read` tool. Default with `users.yaml` or `apikeys.yaml`. |
| `open` | every authenticated caller: every tool |

For finer control, copy `config/authz.yaml.example` to `config/authz.yaml`. Grants name all tools, backends, single tools or DADL access classes (`read`, `write`, ...); denies win over every grant. Changes take effect within seconds.

```yaml
grants:
  - plan: pro
    backends: [github, deepl]
  - plan: free
    access: [read]
  - role: support
    tools: [zammad_list_tickets]
denies:
  - plan: pro
    tools: [stripe_create_refund]
```

An installation that [counts as upgraded](docs/configuration.md#upgrading-an-installation-that-ran-without-authorization) from a version without authorization keeps every tool open to every authenticated caller (preset `open`) and says so at every start, until you pick a preset or write grants. Kits, approvers and the approval page are described in [docs/configuration.md](docs/configuration.md#kits).

## Configuration

All environment variables are in [docs/configuration.md](docs/configuration.md), among them [audit](docs/configuration.md#audit), [gate policies](docs/configuration.md#gate-policies), [timeouts](docs/configuration.md#timeouts), the [file broker](docs/configuration.md#file-broker), [backend health checks](docs/configuration.md#backend-health-checks) and [logging](docs/configuration.md#logging). Metrics are described in [docs/metrics.md](docs/metrics.md).

With `CREDENTIAL_STORE=command` ToolMesh takes the credentials from a command, such as a sops decryption, and keeps them in memory only, out of the environment that Docker writes into the container configuration on disk; see [docs/configuration.md](docs/configuration.md#command-store).

At startup ToolMesh logs one summary of every control that is still relaxed (missing credential, authorization disabled or open to everyone, open CORS, debug tools, login limits switched off, file broker without quota), each with how to tighten it. The entries are `WARN`; `TOOLMESH_DEV=true` reports them once at `INFO` on a development machine and changes nothing else.

The log level is `info`. At `debug`, ToolMesh logs complete request URLs and payloads, which puts query-string API keys into the log; keep it off in production.

Prometheus metrics are served on a separate, unauthenticated listener. The Compose file binds its host port (9090) to `127.0.0.1`; set `TOOLMESH_METRICS_HOST=0.0.0.0` only if you scrape from another host and have firewalled the port.

`TOOLMESH_DEBUG_TOOLS=true` adds two diagnostic tools: `debug_echo` returns size and SHA-256 of a payload, `debug_generate` produces a printable string of N bytes. They help to find transport size limits between the client and ToolMesh. Off by default and not meant for production.

## Extension model

Credential stores (`embedded` and `command`, selected with `CREDENTIAL_STORE`), tool backends (`mcp`, `rest`, `echo`, configured in `config/backends.yaml`) and gate evaluators (`goja`, `GATE_EVALUATORS`) register themselves via `init()`, in the style of Go's `database/sql` drivers. See [docs/architecture.md](docs/architecture.md#extension-model).

## Verifying the image

From v0.7.0 on, the images on `ghcr.io/dunkelcloud/toolmesh` are signed keyless with [Sigstore](https://www.sigstore.dev/) and carry a [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) attestation. Both are bound to the workflow run in this repository that built the image, so there is no key to fetch. Replace `<version>` with a release tag without the `v`, such as `0.7.0`, or with `latest`.

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.1.6 or later (cosign 2 does not read the Sigstore bundle format the signatures use, and before 3.1.6 `cosign verify` also accepted an image that carried an attestation and no signature):

```bash
cosign verify ghcr.io/dunkelcloud/toolmesh:<version> \
  --certificate-identity-regexp '^https://github[.]com/DunkelCloud/ToolMesh/[.]github/workflows/docker[.]yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

With the [GitHub CLI](https://cli.github.com/), logged in with any GitHub account:

```bash
gh attestation verify oci://ghcr.io/dunkelcloud/toolmesh:<version> --repo DunkelCloud/ToolMesh
```

Both resolve the tag to a digest and print it. To run exactly the image you checked, put that digest into the image reference (`ghcr.io/dunkelcloud/toolmesh@sha256:...`), for example in `docker-compose.override.yml`. The `dev` image built from `main` is signed the same way; for it, replace `@refs/tags/v` in the expression with `@refs/heads/main$`.

## Building from source

Go 1.27 or later.

```bash
make build    # binaries
make test     # go test ./...
make lint     # go vet, gofmt check, golangci-lint (as in CI)
make docker   # production image
```

To run your own build with Compose, see `docker-compose.override.yml.example`.

## Who's behind this

ToolMesh is built and maintained by [Axel Dunkel](https://github.com/axeldunkel) at [Dunkel Cloud GmbH](https://dunkel.cloud), a German company that has run cloud and edge infrastructure for businesses for years. ToolMesh and DADL grew out of that work and run in our own stack, and the people who answer `security@dunkel.cloud` write the code.

The [DADL registry](https://dadl.ai/browse) holds 40 API descriptions with 4,889 tools, composites included (as of 2026-12-10; [registry.json](https://www.dadl.ai/registry.json) has the current numbers), from 3 tools and a composite for YouTube video metadata to 608 tools for NetBox DCIM/IPAM. Each shows how much of its API it covers, in percent.

- Website: [toolmesh.io](https://www.toolmesh.io/)
- DADL spec and registry: [dadl.ai](https://dadl.ai)
- Security contact: security@dunkel.cloud (see [SECURITY.md](SECURITY.md))

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache 2.0, Copyright 2025–2026 [Dunkel Cloud GmbH](https://dunkel.cloud)
