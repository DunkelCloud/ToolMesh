# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries here are kept short; see the corresponding
[GitHub Release](https://github.com/DunkelCloud/ToolMesh/releases)
for the full narrative and details.

## [Unreleased]

**Behavior change:** `toolmesh` with an argument that is no command prints
the list of commands and exits with code 2. It used to ignore the argument
and start the server. A container whose `command:` passes such an argument
no longer starts until that line is removed.

### Added

- Commands that change the configuration: `toolmesh user add`,
  `set-password` and `remove`, `toolmesh apikey add` and `remove`, and
  `toolmesh backend add`. They hash passwords, generate API keys and write
  `users.yaml`, `apikeys.yaml` and `backends.yaml` in one step, with the
  comments, the order of the entries, the owner and the mode as they were,
  after the same check as `toolmesh check`. `--dry-run` prints the new file
  instead. They ask only at a terminal; scripts pass everything as flags and
  the password on stdin.
- `toolmesh init`, which sets up a new installation up to the first tool
  call: a login and a first API.
- The Compose service `toolmesh-admin` for these commands. It can write to
  `./config`, has no network and gets no secrets, while the server keeps
  reading its configuration read-only. `docker compose up` does not start
  it. An installation with a `docker-compose.yml` of its own has to add it.

### Fixed

- A bcrypt hash whose cost is mistyped as a high number, such as `$2b$31$`,
  could keep ToolMesh from starting or requests from an answer for days. A
  hash with a cost above 18 in `users.yaml` or `apikeys.yaml` is now unusable
  like any other broken one, which the log and `toolmesh check` report.

## [0.8.0] - 2026-12-30

**New in this release** (details under Added):

- Instructions and skills that you write for the models using ToolMesh.
- `toolmesh check`, which checks the configuration before a start.
- `toolmesh doctor`, a report about an installation.
- Setup by a coding agent, for NetBox, Checkmk or Zammad.
- Approving only a part of a kit: the approver takes single backends out.
- OAuth2 APIs that replace the refresh token with every token request.
- A notice in the log when a newer release of ToolMesh is out.

The notes that follow say what to look at before you upgrade. The security
fixes are under Security.

**Behavior change:** `upload_file` and `create_upload_url` need a right of
their own. A caller whose grants only list backends can no longer call them,
nor can plan `free` of the preset `team`. Grant the two tools by name, or
with `access: [write]` or `all_tools`; an own OpenFGA server needs
`can_execute` on `tool:upload_file` and `tool:create_upload_url`. The gate
policies decide about both tools as well. See Security.

**Behavior change:** this release refuses configuration that 0.7.0 loaded.
A pattern listed under two classes in `caller-classes.yaml` stops ToolMesh
at startup; keep it under one of them. A DADL that lists `redact` in
`requires.features` does not load when its masking may not take effect as
written. A DADL that declares `rotates_refresh_token` does not load unless
`requires.features` lists `refresh_token_rotation` and the refresh token is
one of the `user_credentials` of its entry in `backends.yaml`. An entry of
`backends.yaml` whose `transport` is missing or unknown is refused; 0.7.0
treated it as a backend that does not answer. `toolmesh check` finds all of
these with the new image before you upgrade. An installation that comes
from 0.4 or older, used API keys only and keeps its audit trail in the log
starts with the default preset instead of `open`. See Security, Added and
Changed.

**Behavior change:** policies cover more than in 0.7.0, and some of their
results now refuse a call. They see the value a `tm-blob://` handle with
`#base64` or `#dataurl` stands for, or the size and SHA-256 of the file when
it is longer than 4 KiB. They get the text of a failed call, and they decide
about every redirect of `upload_file`. A policy that sets `ctx.response` or
its `content` to `null`, or deletes it, withholds the result. One that
leaves something there that is no array, no object in `ctx.params`, or a
number that is not exact as a float refuses the call, and so does a call or
a result that takes more than about 128 MB as objects of the policy. With a
policy loaded, the console output of a composite and the list of its API
calls are no longer handed out. See Security.

**Behavior change:** requests and calls that 0.7.0 accepted are refused.
Request headers may have 64 KiB in total. The `id` of a request is a number
or a string of at most 1024 bytes, and `tools/call` spells its keys `name`
and `arguments`. `#base64` and `#dataurl` are refused in path, query and
header parameters, and the handles of one call may expand to 50 MB. An
answer of an MCP backend over HTTP may have 16 MiB, a tool list 5000 tools,
the return value of an `execute_code` run 10 MB, and the query and the
pattern of `discover_tools` 500 bytes each. While the Redis that `REDIS_URL`
names has not answered since the start, kits cannot be requested, granted or
revoked. While an instance cannot reach Redis, its `/revoke` and `/token`
answer `503` about a token it does not hold. See Security.

**Behavior change:** what results and the audit trail hold is different. A
credential that an API or an MCP server quotes in its answer is replaced by
`[REDACTED]`, also where it is an ordinary word: use generated ones. The
audit entry about a response that a policy changed has sizes and a digest
instead of both texts, which `AUDIT_POLICY_SNAPSHOTS=true` brings back. The
lines of `AUDIT_STORE=log` are written at every `LOG_LEVEL`, also with
`warn` and `error`. A shutdown gives the calls in flight 10 seconds, so a
Compose file of your own needs `stop_grace_period: 20s`. See Security.

**Behavior change:** ToolMesh asks GitHub for its latest release once a day.
The request goes to `api.github.com` and says nothing about the
installation; `TOOLMESH_UPDATE_CHECK=false` turns it off. The telemetry also
reports how many failed calls fell into each error class, and
`TOOLMESH_INSTALL_SOURCE` when it is set;
`DO_NOT_SEND_ANONYMOUS_STATISTICS=yes` still turns all of it off. Building
from source needs Go 1.27.5. See Added and Security.

### Added

- Instructions and skills for the models that use ToolMesh, written by the
  operator. `config/instructions.md` is sent to every client that connects
  and says which systems are here and what to use when. A skill is a
  directory in `config/skills/` with a `SKILL.md`; ToolMesh serves it with
  the MCP extension `io.modelcontextprotocol/skills`, and clients that support
  it load the skill when a task calls for it. Changes take effect within
  seconds, without a restart. Every authenticated caller can read both. See
  [Instructions and Skills](docs/configuration.md#instructions-and-skills).
- `toolmesh check` checks the configuration before a start: the
  environment, `backends.yaml` with its DADLs and SSH command files, units,
  `users.yaml`, `apikeys.yaml`, `authz.yaml`, `caller-classes.yaml`,
  policies, instructions and skills, and whether the backends, tools and
  callers they name exist. It reports everything it finds in one run, as
  text or with `--json`, with file, line and a documented code, and exits
  with 1 when there is an error. It writes nothing and connects to no
  backend. See
  [Checking the Configuration](docs/configuration.md#checking-the-configuration-toolmesh-check).
- `toolmesh doctor` prints a report about an installation: version,
  backends, whether their credentials are set and their hosts answer, and
  the class of the latest failures. It asks the running server for its
  health, also when ToolMesh serves https itself, with certificate files or
  with a certificate it obtains by ACME. It holds no credential values, host
  names or error texts and is sent nowhere; the operator reads it and passes
  it on by hand. For the latest failures ToolMesh keeps `diagnostics.json`
  in the data directory. See
  [Diagnostics](docs/configuration.md#diagnostics-toolmesh-doctor).
- A setup skill for coding agents, `plugins/toolmesh`: an agent such as
  Claude Code or Codex installs ToolMesh for NetBox, Checkmk or Zammad, up to
  the first successful read-only call, and connects the client. The user
  enters the credentials; the skill tells the agent not to ask for them and
  not to read them. It installs as a plugin
  (`claude plugin marketplace add DunkelCloud/ToolMesh`, then
  `claude plugin install toolmesh@toolmesh`), and other agents read the one
  file `SKILL.md`. See
  [Let an agent set it up](README.md#let-an-agent-set-it-up).
- The approval page has a checkbox for each backend of a kit that names
  several, so that an approver takes a backend out without looking for its
  entries in the technical details. The summary before signing names the
  backends granted and those left out. What is signed is as before. A kit
  with an entry for every backend, such as `"*:admin"`, has no checkboxes, as
  that entry would still cover a backend taken out. The coverage of a request
  names the backend of a single tool (`backend`), on the approver API as well.
- OAuth2 APIs that issue a new refresh token with every token request and no
  longer accept the one that was sent (`rotates_refresh_token: true` in the
  DADL's auth block, DADL spec v0.2 section 5.3, feature identifier
  `refresh_token_rotation`). ToolMesh stores the new refresh token in place
  of the one it sent before it uses anything else of the answer. A new
  refresh token that cannot be stored ends the call with the error code
  `user_credential_superseded`; no further request is sent with the old one,
  and every call of the account tries to store the new one again. The token
  requests of one account run one at a time, also across a reload of
  `backends.yaml`, and such a request is not cut short when its caller gives
  up. The refresh token of such a backend has to be listed under
  `user_credentials`, because only the store for credentials of users is
  written at run time; a backend that reads it from the instance's
  credential store is not loaded, and the `backend refused` line names the
  credential to list. A DADL that declares it has to list
  `refresh_token_rotation` in `requires.features` or it does not load, and
  `lint-dadl` reports it; one that lists the feature without the declaration
  loads with a warning. With this, ToolMesh implements every
  feature identifier of DADL spec v0.2; the key `auth.token_auth` of the same
  section is still reported as not implemented. See
  [Refresh tokens that the API replaces](docs/configuration.md#refresh-tokens-that-the-api-replaces).
- A `WARN` line when a token endpoint issues another refresh token than the
  one sent while the DADL does not declare `rotates_refresh_token`. Such a
  backend worked until its first token request and failed from the second
  one on, without a hint at the cause.
- ToolMesh tells the operator about a new release. It asks GitHub for the
  latest one, a few minutes after a start and then once a day, and when that
  is newer than the running version, it writes a warning with a link to the
  release notes into the log; `toolmesh doctor` and the metric
  `toolmesh_update_available` show it too. ToolMesh does not update itself.
  The check is on by default: it is a request to `api.github.com` that says
  nothing about the installation, and `TOOLMESH_UPDATE_CHECK=false` turns it
  off. The telemetry setting does not affect it. See
  [New Releases](docs/configuration.md#new-releases).
- A link to a prefilled request for help on GitHub: in the start log, in the
  answer to a call that fails with a matter of the setup on a backend that
  has not worked yet, and in the log 24 hours after a start when no tool has
  been called yet.
- The telemetry reports how many of the failed calls per DADL fell into each
  of seven classes: `auth`, `permission`, `schema`, `timeout`, `connection`,
  `target` and `policy` (`error_classes`). It also reports the word in
  `TOOLMESH_INSTALL_SOURCE` that says which instructions an installation was
  set up with (`install_source`), when one is set. No error texts, status
  codes, host names or URLs are sent, and
  `DO_NOT_SEND_ANONYMOUS_STATISTICS=yes` still turns everything off. See
  [Telemetry](docs/configuration.md#telemetry).
- `test/agentinstall` runs coding agents with the setup skill in fresh
  containers against test instances of NetBox, Checkmk and Zammad and reports
  for each how far it got, how long it took and whether a credential reached
  its transcript.

### Security

- The log no longer holds the whole ID of a stored file, which is all it
  takes to download the file, nor a password in the `url` of a REST backend.
  Long request paths are cut off in it.
- A `tools/call` names its tool and its arguments with the keys `name` and
  `arguments`, spelled like that. `Name` was taken for `name`, but not by the
  check of the `Mcp-Name` header.
- Request headers may have 64 KiB in total, 1 MiB before.
- With several instances on one Redis, a token revoked, or a refresh token or
  authorization code used, at one instance is refused at all of them, also at
  the one that issued it, once every instance runs this version. An instance
  that cannot reach Redis does not learn what was revoked at another;
  `SECURITY.md` and the documentation say so.
- An instance that cannot reach Redis and does not hold the token it is asked
  about answers `503` with `Retry-After` at `/revoke` and `/token`. Before,
  `/revoke` answered `200` although nothing was revoked, and `/token` refused
  a refresh token that was valid.
- A ToolMesh that starts while Redis does not answer uses Redis as soon as it
  does. Before, it kept its tokens in its own file until the next start, and
  did not learn what was revoked at other instances. After an outage of Redis,
  the tokens, codes and clients of that time are copied there, also without a
  restart.
- When `REDIS_URL` names a Redis that does not answer at the start, kits
  cannot be requested, granted or revoked until it does, and the approver API
  answers `503`. Before, they were kept in process memory meanwhile: a
  revocation found nothing, and the grant in Redis was in force again after
  the next start. `REDIS_URL=none` keeps them in process memory.
- An error an MCP backend sends no longer replaces the session all callers
  share, and no longer has the call sent a second time, whatever words or
  code it has. Nor does a call that an HTTP backend refuses with a status
  alone, such as `413` for a large argument, or answers with something that
  is no MCP message, nor one whose answer breaks off and is not continued:
  only that call fails. ToolMesh then asks the backend itself, and connects
  it again when the server refuses that too, but not when it refuses pings
  alone. A call whose HTTP connection breaks is not sent again either, since
  the backend may have run it. Of the answers to requests an HTTP backend
  sends to ToolMesh, 16 are under way at a time.
- Answers of MCP backends over HTTP are bounded at 16 MiB after unpacking, as
  JSON and as one event of a stream, like those over `stdio` were before, and
  a tool list at 5000 tools and 16 MiB, with at most 256 KiB for one tool. An
  answer and a tool list may have about a million JSON values, over every
  transport. A notification with more is ignored, or fails the call on whose
  stream it comes.
- An `execute_code` run answers at most 10 MB: a larger return value fails
  the run, and of the calls it lists, those that no longer fit appear with
  the size of their result. The arguments of one call in a script have at
  most 10 MB as JSON. A client that does not read the answer of a tool call is
  disconnected after a minute, and a second more for each 64 KiB; an
  `execute_code` run keeps its slot until its answer has been sent. The
  answers of one user that wait to be read may take 64 MB, tool lists
  included: beyond that a call ends with an error which says that it ran and
  that its result is left out.
- **Behavior change:** with a policy loaded, a call or a result that would take
  more than about 128 MB as objects of the policy is refused, which is some
  100,000 lists and objects or 500,000 numbers. Long texts are not concerned.
  Large ones of one user wait for each other. The 5 seconds a policy may run
  begin when it starts, no longer while its `ctx` is built.
- The `id` of a request to the MCP endpoint is a number or a string of at most
  1024 bytes, as the answer repeats it. Any other is refused with `-32600`.
- **Behavior change:** a policy that sets `ctx.response.content` or
  `ctx.response` to `null`, or deletes it, withholds the result, and one that
  leaves something there that is no array refuses the call. A policy that
  leaves no object in `ctx.params` refuses the call too. Such a change had no
  effect, nor had one that made a list in `ctx` longer in place, as `push`
  does: it now counts like any other. A number a policy sets that is not exact
  as a float, such as a `BigInt` above 2^53, refuses the call.
- The approval page (`/approve/<id>`) answers for an id without a pending
  request with `404` and nothing else: no audit entry, and no hint whether
  an approver exists.
- Output policies now cover everything a caller or a script gets from a call.
  A call that ends with an error instead of a result went past them, such as
  one an MCP server answers with a JSON-RPC error; they now get its text as
  they get that of an error result, and what they leave of it goes to the
  caller and into the audit trail. The error that `execute_code` throws
  repeated the API's message (`api_message`, `provider_code`) as it was
  before a policy masked it, and the listing of a composite's call held its
  console output. Both fields now say what the policies left in the error
  text. With a policy loaded, the console output of a composite and the list
  of its API calls are no longer handed out.
- Policies and the audit log see the value a `tm-blob://` handle with
  `#base64` or `#dataurl` stands for, not the handle: ToolMesh puts it into
  the arguments before the argument check and the pre-execution gate. For a
  value longer than 4 KiB, and for `#url`, they see the handle with the size
  and SHA-256 of the file, and the request carries exactly that file. In
  path, query and header parameters `#base64` and `#dataurl` are refused
  now, a data URL carries the media type of the file without parameters, and
  the handles of one call together may expand to 50 MB or the tool's
  `max_body_size`, those of all calls at a time to 100 MB and those of one
  user to 50 MB: a further call waits. The requests that carry files as
  `multipart/form-data` may take 100 MB for one user and 200 MB for all in the
  same way. The script of a composite or unit tool
  may send the files its arguments name with a handle of their own, not those
  whose handle it takes out of a longer text. See
  [File handles in tool arguments](docs/configuration.md#file-handles-in-tool-arguments).
- **Behavior change:** `upload_file` and `create_upload_url` go through
  authorization, the gate policies and the audit trail like the tools of a
  backend. Both count as `access: write` and belong to no backend: callers
  with `all_tools`, `access: [write]` or a grant that names the tools may
  call them, others may not any more, such as plan `free` of the preset
  `team` or a caller whose grants only list backends. With an own OpenFGA
  server the store needs `can_execute` on `tool:upload_file` and
  `tool:create_upload_url`. The policies decide about every redirect of
  `upload_file` too. Its audit entry names the hosts of the URL and of the
  redirects and leaves the query out. Scripts reach both tools as
  `toolmesh.upload_file()` and `toolmesh.create_upload_url()`. See
  [Rights of the file tools](docs/configuration.md#rights-of-the-file-tools).
- A credential that an API quotes in its answer no longer reaches the
  caller: ToolMesh replaces what it sent with the call by `[REDACTED]` in
  results, error texts and metadata, for every `auth.type` and every status,
  not only a `sigv4` session token in an error answer. The key sent to an
  MCP server (`api_key_env`) is replaced in the server's answers too.
  Downloaded files stay as sent. A credential that is an ordinary word is
  replaced wherever that word stands: use generated ones. See
  [Requests to REST backends](docs/configuration.md#requests-to-rest-backends).
- The answer to a login or token request may have 1 MiB at most, and a
  health check that fails inside ToolMesh counts as failed instead of ending
  the process.
- The audit trail records more of what happened and less of what it must not
  hold:
  - A call is recorded also when the caller closed the connection before it
    ended, or when the `execute_code` run it belongs to was over. Calls that
    end at the same time no longer push each other's entries out of the
    `sqlite` store. A shutdown gives the calls in flight their 10 seconds,
    then cancels what still runs and records it as failed. The Compose file
    sets `stop_grace_period: 20s` for that; take it over into your own.
  - The lines of the `log` store are written at every `LOG_LEVEL`. Until now
    `LOG_LEVEL=warn` and `error` switched the audit log off.
  - An entry about a response that a policy changed has the sizes before and
    after the change and a digest of the result instead of both texts. A
    masking policy no longer puts what it masks into the audit trail.
    `AUDIT_POLICY_SNAPSHOTS=true` records both texts, for checking a new
    policy.
  - Secrets among the parameters are redacted by the last words of their name
    (`client_secret`, `new_password`, `x-api-key`) and also inside objects,
    lists and pairs such as `{"name": "DB_PASSWORD", "value": "..."}`. Long
    parameters are cut to their start, size and digest, and those of a denied
    call are kept in short form.
  - The entry of a refused signature on the approval page says which request,
    kit and caller it was for and from which address it came, and has the
    name of the approver as `approver_claimed`.
  - Entries that could not be written are counted in the new metric
    `toolmesh_audit_write_failures_total`.
- When patterns of two classes in `caller-classes.yaml` match a caller, the
  most exact one decides: an exact match before a wildcard, and the longest
  wildcard before a shorter one. Until now the class could differ from request
  to request. A pattern listed under two classes stops the start.
- What a caller can make ToolMesh keep and search is bounded: a tool name in
  `tools/call` that no backend lists has the form the MCP specification gives
  it (at most 128 characters of `A-Z a-z 0-9 _ - .`) or is refused, and is
  counted in the metrics under `tool="unlisted"`. A discovery query and the
  `pattern` of `discover_tools` have at most 500 bytes each, and a pattern
  with large repeat counts is refused. An `execute_code` script may call
  `toolmesh.discover()` and `toolmesh.describe()` 100 times together, and a
  search ends with the run. A user runs two searches of `discover_tools` at a
  time; a further one waits. The log shows long request IDs, method names,
  script errors and names of unknown arguments cut.
- An installation counts as upgraded from a version without authorization,
  and gets the preset `open`, only when the data directory holds
  `oauth-state.json` or `audit.db` of an earlier run (or
  `OPENFGA_MODE=bypass` is set). Until now any file there counted, also one
  that a first start left which ended early by a mistake in the
  configuration. If ToolMesh reports at the start that authorization keeps
  every tool open and the installation was never upgraded, set
  `TOOLMESH_AUTHZ_PRESET`. An upgraded installation with neither file (API
  keys only, audit trail in the log) starts with the default preset now;
  `TOOLMESH_AUTHZ_PRESET=open` keeps every tool open to every caller. See
  [Upgrading](docs/configuration.md#upgrading-an-installation-that-ran-without-authorization).
- A DADL that lists `redact` in `requires.features` is no longer loaded when
  its masking may not take effect as written: with an unknown key in a
  `response` block, such as a misspelled `redact`, with `redact` at a place
  where nothing reads it, or without any `redact` path. Until now ToolMesh
  logged a warning and served the results unmasked. The error names the key
  and its line. A file without the entry still loads with a warning. See
  [Unknown keys in a DADL](docs/configuration.md#unknown-keys-in-a-dadl).
- The embedded OpenFGA is v1.23.1 (was v1.22.0), with the fixes of the five
  OpenFGA advisories that v1.23.0 resolves. One of them concerns the
  embedded engine:
  [GHSA-637h-v79h-mvqf](https://github.com/openfga/openfga/security/advisories/GHSA-637h-v79h-mvqf).
  A check that ends before its evaluation has finished could answer wrongly
  when the model combines relations with `or`, `and` or `but not`, as the
  ToolMesh model does. ToolMesh sets no deadline of its own on a check and
  leaves OpenFGA's check query cache off, so a wrong answer was possible
  only for a check whose caller's context ended while it ran. The other
  four advisories (GHSA-m562-64rh-w5h6, GHSA-ff83-98vv-96mp,
  GHSA-vqr9-86pc-9932, GHSA-jrgh-3793-rjvj) concern conditions and the
  ListUsers API, which the ToolMesh model and engine do not use. The
  database of the embedded engine keeps its schema, so an earlier image
  still opens it.
- `golang.org/x/net` is v0.65.0 (was v0.59.0) and `golang.org/x/crypto`
  v0.62.0 (was v0.57.0). `govulncheck ./...` reported six advisories of
  `golang.org/x/net` in code that ToolMesh reaches (HTTP/2 and IDNA) besides
  the OpenFGA one above; it reports none now. OpenFGA v1.23.1 also raises
  `modernc.org/sqlite` to v1.62.0 (was v1.60.1), which the SQLite audit
  store and `grant-anchors.db` use as well.
- With `golang.org/x/crypto` v0.62.0 the SSH backends prefer other key
  exchanges: after `mlkem768x25519-sha256` they now offer
  `ecdh-sha2-nistp384` and `ecdh-sha2-nistp521` before `curve25519-sha256`
  and `ecdh-sha2-nistp256`. A server without ML-KEM, such as OpenSSH before
  9.9, agrees on P-384 instead of Curve25519. ToolMesh does not set the key
  exchanges itself.
- Building ToolMesh requires Go 1.27.5 or later (was 1.26); the Docker
  image is built with `golang:1.27-alpine`. Go 1.27.5 and 1.26.12 are the
  first releases in their lines that prefer P-384 and P-521 to X25519 and
  P-256 in TLS clients when no hybrid post-quantum key exchange is
  possible; the `go` line keeps toolchains before them from building
  ToolMesh. Outgoing TLS connections still agree on `X25519MLKEM768` with
  servers that offer it, and nothing in ToolMesh sets the curves itself.
- When a telemetry report could not be sent, the log line quoted the error,
  in which a proxy or a server on the way could place text of its own, of any
  length. What a server sent after its answer reached the log as well. The
  line now gives the reason in words of ToolMesh. A report also no longer
  follows a redirect, which could have taken it to another host.

### Changed

- `lint-dadl` reports two more mistakes as errors: a key that DADL defines
  only at another place, such as `redact` directly under a tool, which was a
  warning about a gap in ToolMesh, and `redact` or `idempotency` used without
  the entry in `requires.features` that the DADL spec demands.
- The store for credentials of users (`user-credentials.json`) asks the
  operating system to write its directory to disk after each change, where
  the system can do that for a directory, so that a change holds through a
  power loss.
- OAuth2 token requests ask for a JSON answer (`Accept: application/json`).
  A token endpoint that answers in another form unless asked did not work
  before.
- The MCP registry entry (`server.json`) lists ToolMesh as a container image
  that its operator runs: a package of type `oci`,
  `ghcr.io/dunkelcloud/toolmesh:<version>`, with the `docker run` arguments
  of a first start. It no longer lists a remote endpoint with a placeholder
  host, which directories built from the registry showed as a service hosted
  by the publisher whose endpoint does not answer. The entry also carries the
  title `ToolMesh` and a link to the website. The image has the label
  `io.modelcontextprotocol.server.name`, by which the registry checks that
  the image belongs to the entry.
- A REST backend whose credential has no value logs a `WARN` line
  `credential not set` when it is loaded, with the credential name and the
  variable to set. Until now only each call said so, at `INFO`
  (`bearer credential not found, skipping auth header`), while the API
  answered 401 or 403. Credentials a backend works without, such as the
  session token of `sigv4` with long-term keys, are not reported.
- An entry of `config/backends.yaml` whose `transport` is missing or is none
  of `http`, `stdio`, `rest` and `ssh` is refused when it is loaded, with a
  `backend refused` line, and counts as an entry that did not load. Until
  now it was treated as an MCP backend that does not answer.

### Fixed

- A kit granted in part with about 100 entries or more allowed nothing: as
  long as the grant lasted, every call of the caller was denied, also those
  it may make without the kit, because the check exceeded a limit of OpenFGA.
  The check now takes only the entries that matter for the tool. The approval
  page and the approver API refused such a kit from about 200 entries on with
  `the body is too large`; they now take 64 KiB.
- On the approval page, a choice changed right after "Continue to sign", while
  ToolMesh still wrote the statement, showed in the summary beside a statement
  for the choice before. The page now stays on the choice when it changed, and
  the summary shows what the statement was written for. "Back" is off while a
  signed approval is on its way: it did not call the approval back, and the
  page then showed the scope of the new choice as approved.
- On the approval page, an entry that was switched off counted as left out also
  when another one still covered it, as `bank` covers `bank:dangerous`. The
  page now counts its tools as granted and names the entry that covers them.
- "Without dangerous actions" on the approval page switched entries on again
  that the approver had switched off. They now stay off.
- The approval page and its link preview counted a tool once per entry of the
  kit that covers it, so a kit with `bank` and `bank:dangerous` showed more
  actions than it has. Each tool now counts once.
- The description of `execute_code` stays within 16,384 characters. Claude Code
  cuts off what is beyond that, so with many backends the last ones in the list
  were missing for the model, also the hints of MCP servers. The hints now come
  first, and the longest descriptions of backends are shortened to fit.
- The first call to an MCP server that keeps sessions failed after the
  server had been restarted, because it no longer knew the session. When the
  server says so with status `404`, as MCP has it, the call is now sent over a
  new one.
- `LICENSE` has the wording of the official Apache License 2.0 again. Three
  places differed by one word each ("the Licensor", "any notices"), so
  pkg.go.dev showed the license as UNKNOWN and hid the package
  documentation. The license itself does not change.
- A call of an OAuth2 backend with `user_credentials` that was refused
  because a credential is not set named the credential `oauth2`, which does
  not exist. The error now names the one to set, such as the client id; so
  does the `INFO` line of a backend without `user_credentials`.
- The error of an OAuth2 token request that was answered with a status in
  the 2xx range other than 200 quoted the body of the answer, which can
  carry an access token and a refresh token, in the tool result. The body of
  such an answer is no longer shown.
- A reload of `config/backends.yaml` in which an entry did not load, such
  as one whose DADL file is missing, was logged as
  `backends hot-reloaded successfully` while the entry's backend, also one
  that ran before, was gone. Such a reload now ends with the `ERROR` line
  `backends hot-reloaded with errors`, which names the entries left out
  (`backends`, `not_loaded`); at startup the line
  `entries of backends.yaml did not load and their tools are not served`
  sums them up. A reload still goes without such an entry, as a restart
  does. See [Backend Configuration](docs/configuration.md#backend-configuration).
- Every gate policy was compiled anew for each evaluation. A regular
  expression literal costs tens of milliseconds to compile, which every
  call paid per policy, and `tell_me_my_rights`, which asks the policies
  about every tool the caller may use, took minutes with a few thousand
  tools; clients gave up long before. Policies are now compiled once when
  they load, and each evaluation still runs in a fresh runtime of its own,
  so policies keep no state between calls and share none. The verdicts,
  reasons and changes are the same as before. A policy that does not
  compile is logged at startup as the error
  `policy does not compile, every call it runs for is refused` and refuses
  those calls with its `SyntaxError`, as before. A policy with a tagged
  template is still compiled for every evaluation, as goja would share the
  template's strings array between runtimes; the start log names it with a
  warning. See [Gate Policies](docs/configuration.md#gate-policies).
- `tell_me_my_rights` with `backend` asked the policies about every tool and
  left out the tools of other backends afterwards; it now asks about the
  tools of that backend only. When the caller gives up while the policies
  are asked, they stop, and the call ends with an error instead of an
  answer that left tools out. A call whose caller had given up was not
  written to an audit store that refuses an ended request, such as SQLite;
  it now is. See
  [Asking what a caller may do](docs/configuration.md#asking-what-a-caller-may-do-tell_me_my_rights).

## [0.7.0] - 2026-12-11

**Behavior change:** a failed tool call in `execute_code` throws a
`ToolError` where it returned a value, and an uncaught one ends the script.
A script or stored prompt that tests the result of a failed call
(`if (r.error)`, `r === undefined`, a text starting with `Error:`) needs
`try`/`catch` around the call. `TOOLMESH_CODE_ON_ERROR=return` keeps the
old behavior for an instance, the argument `on_error` of `execute_code`
for one run. See the first entry under Changed (BREAKING).

**Behavior change:** this release refuses configuration that 0.6.0 loaded.
A `backends.yaml` in which two entries share a `name` stops ToolMesh at
startup; remove or rename all but one of them before you upgrade (see
Changed). A DADL is refused when a parameter has no `type` of the DADL
schema or a `default` that does not fit its type, when a tool path has a
`{placeholder}` after `?` or `#`, when `defaults.response` declares
`redact` while a tool's own response is `binary` or `type: file_url`, or
when the array default of a query parameter cannot be sent as one pair per
element. No DADL in the registry has such a parameter or path. See
Security, Changed and Fixed.

**Behavior change:** the endpoints refuse requests that 0.6.0 answered.
With `TOOLMESH_CORS_ORIGINS` set, `/mcp` answers `403` to a request whose
`Origin` is outside the list, and it answers `400` to an
`MCP-Protocol-Version` header that names a revision ToolMesh does not know.
A bearer credential that is the key of an approver is refused at `/mcp`.
Tokens without a credential fingerprint, as versions before v0.6.0 issued
them, are refused; clients that still hold one sign in once more. A
registration at `/register` beyond the new size limits gets `400`, and
`/revoke` answers one client address at most 60 times a minute, then `429`.
See Security and Changed.

**Behavior change:** tool calls that 0.6.0 sent or passed on now fail. A
path parameter value is refused before a request is sent when it contains
`;`, a backslash or a control character, holds `.` or `..` between two
`/`, has a `/` with an empty part beside it, or breaks one of these rules
once percent-decoded (`%2e%2e`, `..%3B`); so is a call whose path values
turn a relative tool path into an absolute URL. A non-binary REST response
body over `options.max_response_size` (10 MB unless set) fails the call
with `response_too_large` instead of being cut off and returned as a
result. A `3xx` that ToolMesh does not follow fails a tool without an
`errors` block with `unexpected_status`, and a `response.transform` or
`result_path` that cannot be compiled fails its tool with
`invalid_transform`; both were passed on as results. In `execute_code`,
arguments that JSON cannot carry, such as `NaN` or a `BigInt`, are refused
before the gate, and the limit of 50 tool calls ends a script that catches
errors too. See Security and Fixed.

**Behavior change:** scripts run in a process of their own. Every run of
`execute_code` and every call of a composite or unit tool starts a process
from ToolMesh's own binary, with a memory limit of 512 MB unless
`TOOLMESH_CODE_MEMORY_LIMIT` sets another. Starting it takes about 30 ms on
Linux, and in a container with a memory limit these processes count
against it. ToolMesh must be able to start its own binary and says so in
the log at startup when it cannot. See the first entry under Changed.

**Behavior change:** what clients and APIs see changes in four more places.
`tools/list` carries MCP behavior hints, so a client that asks its user
before every tool not marked read-only no longer asks before
`discover_tools`, `tell_me_my_rights` and the `read` tools under
`expose_tools`; `TOOLMESH_ACCESS_ANNOTATIONS` sets the hints per access
class (see Tool annotations under Added). An `array` query parameter goes
out as one pair per element (`ids=7&ids=9`), no longer as one value in Go
notation. The first retry of a REST call waits `initial_delay`, and
`max_retries` is the number of retries, so a call that keeps failing sends
one request fewer. The example for `TOOLMESH_TRUSTED_PROXIES` no longer
lists the Compose network; if your setting follows the old example, change
it (see Security).

### Changed (BREAKING)

- **A failed tool call in `execute_code` throws.** Until now it resolved to a
  value (`undefined`, an object `{error, tool}` or the error text, depending
  on where the call failed) and the script went on, often without the data
  it had asked for. Now the call throws a `ToolError` with a semantic `code`
  (`not_found`, `rate_limited`, `invalid_input`, `denied`, `gate_rejected`,
  `timeout`, `tool_error`, ...), `message`, `tool`, `backend`, `trace_id`,
  `retryable` and, for an API's answer, `http_status`, `provider_code` and
  `api_message`. Authorization denials and gate rejections carry a code as
  well. An uncaught `ToolError` ends the script; the response lists the calls
  made up to it. Composites throw the same `ToolError` for a failed `api.*`
  call, so `e.code` now exists there for denials, gate rejections and
  transport errors too, and their errors got `name`, `tool`, `backend`,
  `trace_id` and `retryable`. `e instanceof ToolError` holds in both. In
  `execute_code`, when a backend answers a failure with a JSON object or
  array, such as the exit code and output of a command over SSH, the script
  has it as `e.result`. A failed call left in a promise that nothing
  handles (`items.forEach(async ...)`) fails the run instead of getting
  lost.
  **Upgrading:** a script that is meant to go on after a failed call needs
  `try`/`catch` around the call, per item in a loop. A script that tested
  the returned value (`if (r.error)`, `r === undefined`, a text starting with
  `Error:`) no longer gets there: the call throws first. To keep the old
  behavior while scripts and stored prompts are changed, set
  `TOOLMESH_CODE_ON_ERROR=return`; one run can choose with the new argument
  `on_error` of `execute_code`. In both modes the response lists a failed
  call with the fields of its error under `toolError`. See
  [Errors in execute_code](docs/configuration.md#errors-in-execute_code) and
  [ADR-0008](docs/adr/0008-tool-errors-in-execute-code.md).
- `toolmesh_codemode_swallowed_errors_total` counts only where failed calls
  do not throw (`TOOLMESH_CODE_ON_ERROR=return` or `on_error: "return"`).
  With the default it stays at zero.
- In a composite, `e.http_status` of a failed `api.*` call is absent when
  the failure is not an HTTP response. It was `0` for the few errors with a
  code and no status. The text of a composite that fails on a child call it
  does not catch names `ToolError` where it named `GoError`. The message of
  a failed `api.*` call is cut after 4096 bytes, and a URL in it loses its
  userinfo, query and fragment, as error texts do everywhere else; a
  composite that follows a URL an API put into its error message gets that
  URL without its query.
- The limit of 50 tool calls ends an `execute_code` script even when the
  script catches errors. Until now the call beyond the limit threw an error
  the script could catch; with `try`/`catch` around every call it would have
  taken the calls that were never made for failed ones. The limit also ends
  the run when the runtime rather than the script makes the calls, such as
  tool functions that are the getters of the return value, and no call
  follows it.
- Error results carry more in their metadata, which `execute_code` lists:
  a denied or gate-rejected call its `error_code` and `traceId`; a call that
  ran out of time `error_code: timeout`, also when the time ran out between
  retries or in a composite; a temporary failure that is safe to repeat
  `retryable: true`.

### Security

- A script in `execute_code` could end the ToolMesh process through a
  function of its own that the JavaScript engine calls to settle a promise
  (a `Promise` subclass that names its constructor through
  `Symbol.species`). The engine does not catch what such a function throws,
  so it left the run as a panic. Where that panic was recovered, the text
  of the thrown value was taken for the error or the log, which runs the
  script's `toString` once more: one that throws a value whose text throws
  as well could end the process, and one that did not return went on
  running after the call had ended.
  Such a run now fails with an error like any other, lists the calls it
  made, and code that does not return ends at the deadline of the run; a
  composite fails with an error the same way. A panic in a streamed tool
  call is logged with its stack, and no recovery takes the text of a value
  a script threw. Running `execute_code` requires a caller that is signed
  in.
- A URL in the metadata of an error result, such as the message an API gave
  or the audit events of a composite, loses its userinfo, query and
  fragment, as the URLs in the result's text already did. `execute_code`
  lists that metadata in its response.
- The example for `TOOLMESH_TRUSTED_PROXIES` in `.env.example`,
  `docs/configuration.md` and `docker-compose.yml` no longer lists the
  Compose network (`172.18.0.0/16`). The network contains its gateway, and
  with Docker Desktop, rootless Docker or a userland proxy, direct
  connections to ToolMesh's published port come from that gateway; with the
  network listed, such a connection could choose its client address through
  `X-Forwarded-For`. List the proxy container's own fixed address and
  publish ToolMesh's port on `127.0.0.1` only, or not at all. If your
  setting follows the old example, change it. See
  [Proxy in a container](docs/configuration.md#proxy-in-a-container).
- Tokens without a credential fingerprint, as versions before v0.6.0 issued
  them, are refused. Until now such a token was accepted and bound at its
  next refresh to whatever password was in force then, so it outlived a
  password change. **Upgrading:** clients that still hold such a token sign
  in once more; the log lines `access token refused` and `refresh refused`
  give the reason. An authorization code whose user is gone or whose
  password changed between the login and the exchange gets no tokens. See
  [Tokens](docs/configuration.md#tokens).
- A change to `users.yaml` takes effect without a restart (see Added), so a
  changed password ends the sessions issued for the old one within seconds.
- The MCP endpoint refuses a bearer credential that is the key of an
  approver, whatever `apikeys.yaml` holds. Until now an `apikeys.yaml` entry
  known only by its bcrypt `key_hash` could hold an approver's key, since
  the check at startup compares `key_sha256` values only; a caller with that
  key could approve its own requests for kits. While ToolMesh runs, an
  approver whose key is a `key_sha256` entry of `apikeys.yaml` no longer
  makes a change of the authz config fail: the change is applied and the
  clash logged at `ERROR`, so it cannot block, say, the removal of a leaked
  approver key. At startup it still stops the server, and an approver whose
  key is `TOOLMESH_API_KEY` or `TOOLMESH_AUTH_PASSWORD` is still refused.
- The `backend refused` log line no longer offers every line that would
  load the backend as a line to add. Under `add_to_backends_yaml_entry` it
  keeps what leaves the binding as it is: for a credential name outside
  the entry's namespace, an `env:` line that gives the backend a credential
  of its own. The lines that give the DADL what it names come apart under
  `check_before_adding`, with a `warning`: `credentials:` for such a name,
  and `allowed_hosts:` for every host and port the DADL names beyond the
  binding. A host an entry could not name exactly, such as one with a `*`,
  gets no line. Until now a second backend on the DADL of another service
  was told to add `credentials: [<that service's key>]`, which sent that
  key to the second backend's host. If you added such a line, give the
  backend a key of its own. See
  [Lines the refusal names](docs/configuration.md#lines-the-refusal-names).
- A REST backend whose DADL sends credentials to other hosts of its
  `base_url`'s registrable domain says so when it is loaded: an `INFO` line
  lists the hosts. The binding allows them as before. On a domain whose
  customers each have a subdomain, such a host can be another customer's,
  and until now nothing showed that a DADL used one. A host listed in
  `allowed_hosts:` is confirmed and no longer reported.
- A path parameter value that contains `;`, a backslash or a control
  character is refused before a request is sent, like the values `.` and
  `..`, which are now refused with white space around them as well.
  Such a value went out percent-encoded (`%3B`, `%5C`). A server, or a
  proxy in front of it, that decodes these before it routes can cut a `;`
  suffix off a path segment or read a backslash as `/`: `..;` would then
  walk up the path, and `42;x` name another object than the one a gate
  policy saw.
- A path parameter value is also refused when it holds `.` or `..`
  between two `/` (`../admin`), when it is `.` or `..` with `+` around it,
  which a server that form-decodes its path reads as a space, when it has
  a `/` with an empty part at either end or between two `/` (`/`, `a/`,
  `a//b`; until now refused only for a greedy label), and when it breaks
  one of these rules once percent-decoded (`%2e%2e`, `..%3B`,
  `a%2F..%2Fb`, `%2F`), checked through four rounds of decoding; a value
  that still holds escapes after the fourth is refused. ToolMesh sends `%`
  as `%25` and `/` as `%2F`, but a proxy that forwards the decoded path to
  a server that decodes it again would read `%2e%2e` as `..`, one that
  decodes `%2F` would read `..%2Fadmin` as a step up the path, and one that
  also merges slashes would read `/projects/%2F` as the collection
  `/projects/`. An object whose name holds such text, such as an S3 key
  `report%3Bfinal.pdf` or `a%0Ab`, can no longer be addressed through
  ToolMesh.
- A DADL tool path with a `{placeholder}` after `?` or `#`, such as
  `/search?q={q}`, is refused when the DADL is parsed and when the backend
  is loaded; `lint-dadl` reports it. A path parameter is escaped as a path
  segment, which leaves `&` and `=` as they are, so a value there could add
  query parameters that no declaration names and no gate policy sees.
  Declare the parameter with `in: query` instead. No DADL in the registry
  uses such a path. A tool path with a query of its own (`/search?kind=a`)
  is now continued with `&` when the tool also has `in: query` parameters;
  until now a second `?` was sent.
- Client registration (`/register`) keeps its limit of 5 per hour and
  address when Redis cannot be reached: the count in process memory decides
  then, and what it counted still counts when Redis answers again. Until
  now such a registration was allowed without a limit. A
  registration is refused with `400` when its `client_name` is longer than
  256 bytes, when it lists more than 16 `redirect_uris` or one longer than
  2048 bytes, or when its body is larger than 64 KiB (until now 1 MiB,
  stored as sent).
- The login page shows a client's self-declared name on a line of its
  own, set apart in a box, and reduced to what a name is made of: letters
  and digits of any script, single spaces and a little punctuation.
  Quotation marks and what is drawn like one, other symbols, control
  characters, direction overrides and zero-width characters are dropped.
  The page used to set the name in quotation marks within its own
  sentence; a name could close that quotation and continue as if ToolMesh
  said it, or reverse the direction of the line. The page also states its
  charset (`text/html; charset=utf-8`), so a browser does not guess an
  encoding from text a client supplied.
- Token revocation (`/revoke`) answers one client address at most 60 times
  a minute and further requests with `429` and `Retry-After`, unless the
  token is one the instance holds: a real token is always revoked. The
  endpoint takes no credential and was not limited. Without Redis, a revocation with
  an unknown token walked every stored refresh token while it held the
  token store's lock; the pair is now looked up by key.
- A revocation holds through an outage of Redis. When a token was revoked
  while Redis could not be reached, Redis kept its copy, and the token
  worked again once Redis answered; a refresh token or authorization code
  used during the outage could be used a second time afterwards. ToolMesh
  now notes such a removal in `oauth-state.json` until the token expires,
  refuses the copy Redis kept and removes it within half a minute of Redis
  answering again, also after a restart and when it was started while
  Redis did not answer. The Redis store reported an unreachable Redis as
  "not found" when a refresh token or code was consumed, which hid the
  outage from this logic; it now reports the error.
- Logins, token refreshes and client registrations work while Redis cannot
  be reached: what they write is kept in the file store, where reads
  already fall back to. Until now they failed with `500`, and a refresh
  spent its refresh token without returning a new pair. A Redis that
  hangs is left alone for five seconds after a call to it timed out, so a
  request waits for it once and not for each of its calls.
- Behind a reverse proxy that `TOOLMESH_TRUSTED_PROXIES` does not list, all
  clients are counted under the proxy's address, and a few wrong API keys
  from anyone lock out every client behind it. Only an hourly `WARN` about
  the ignored `X-Forwarded-For` header pointed to this. Now, when a
  per-address limit (failed API keys, failed logins, registrations,
  revocations) refuses a request that carries such a header, a `WARN` names
  the address, the limit and the setting, at most once a minute.
- A DADL is refused when it is parsed if a parameter of a tool or composite
  has no `type`, a type other than those of the DADL schema (`string`,
  `integer`, `number`, `boolean`, `array`, `object`, `file_url`), or a
  `default` that does not fit its type, an infinite or NaN number
  included. Such a parameter took any value unchecked, so a gate policy
  saw whatever the caller sent. A default that
  is filled in now takes the same form before the gate as a value the
  caller sends: the default `"5"` of an `integer` parameter becomes `5`,
  the default `42` of a `string` parameter `"42"`. No DADL in the registry
  is affected.
- A call whose path parameter values turn a relative tool path into an
  absolute URL is refused before a request is sent. A path parameter keeps
  its `:`, so a tool path of the form `{a}//{b}/x` became a URL on a host
  the caller chose. The credential binding kept the backend's credentials
  from going there; a backend without credentials sent the request. Only a
  path the DADL writes as an absolute URL names another host.
- An entry of `TOOLMESH_TRUSTED_PROXIES` in IPv4-mapped IPv6 form, such as
  `::ffff:172.18.0.10`, now counts as the IPv4 address or network it stands
  for. Such an entry matched no connection, so the proxy stayed untrusted
  and every client behind it was counted under its address, without a
  message. A mapped prefix shorter than `/96` fails startup.
- The debug trace of a backend request (`LOG_LEVEL=debug`, or the
  per-backend debug file) no longer carries an API key that the backend
  sends in its query string (`auth.inject_into: query`): the value is
  logged as `[REDACTED]`, the parameter name stays. A password in a
  backend URL is logged as `xxxxx`, and the debug line about connecting to
  an MCP server backend shows its URL without the query string.
- The log lines about a failed connect, reconnect or call of an MCP server
  backend no longer carry the query string or the password of the backend's
  URL. The error of a failed request names the URL that was asked, and
  these lines logged it as it was; an API key that a backend takes in its
  `url` (`?api_key=...`) reached the log that way whenever the backend
  could not be reached. The lines now name scheme, host and path. The
  error a caller gets and the audit entry were already free of it.
- The error of a REST call that failed on a status outside `2xx`, on a
  tool without an `errors` block, quoted the API's whole answer and passed
  `response.redact` by: a field that the DADL redacts in results reached
  the caller there as the API sent it. The quote is now redacted with the
  tool's paths, or left out when they cannot be applied to it (an answer
  that is not JSON or larger than 64 KiB, or a tool with `result_path` or
  `transform`, whose result the paths refer to). It is also cut at 4 KiB;
  a binary tool could put up to 100 MB of an answer into the error
  text. See
  [Requests to REST backends](docs/configuration.md#requests-to-rest-backends).

### Added

- The container images on ghcr.io are signed keyless with Sigstore cosign
  and carry a SLSA build provenance attestation. The README section
  "Verifying the image" shows how to check both. Images of 0.6.0 and
  earlier are not signed.
- `openapi2dadl` converts an OpenAPI 3.x document into a DADL file, for
  APIs too large to describe by hand. A profile per API sets the head of
  the file (auth, defaults, setup), filters (deprecated, beta, paths), the
  scope, where SDK names are, and how pagination and the response envelope
  look. Names come from SDK extensions or the path, do not depend on the
  scope, and resolve collisions by a fixed priority. No
  parameter defaults are copied, read-only body properties are left out,
  and every file is loaded with ToolMesh's own parser before it is written.
  A coverage report lists what was generated, filtered and left out, and
  why. `-check` fails when a checked-in output is not up to date. The
  Cloudflare example in `cmd/openapi2dadl/examples/cloudflare` converts 198
  of about 4,000 operations; see ADR-0009 for the rules and their limits.
- `AUDIT_STORE` takes both stores at once, comma-separated: with
  `log,sqlite` every audit entry is a log line for a log pipeline and a row
  in `data/audit.db` that queries find. A store that fails to write an
  entry does not keep it from the other. See
  [Audit](docs/configuration.md#audit).
- Signed approvals of kits are anchored with OpenTimestamps, so that they
  stay provable should the signature scheme behind them, BIP-322 on
  secp256k1, ever be broken. Right after an approval on the approval page,
  ToolMesh keeps a record of it (statement, signature, address, time) in
  `grant-anchors.db` in the data directory and sends a SHA-256 digest of it
  to OpenTimestamps calendars, which put it into Bitcoin within hours. The
  record and its proof show that the approval existed before a certain
  block, on SHA-256 and proof of work alone. `toolmesh proof list`,
  `toolmesh proof export` and `toolmesh proof verify` show, export and
  check the evidence without a running ToolMesh; the proof is a regular
  `.ots` file. Signed approvals already in a SQLite audit trail are
  anchored at the next start. `TOOLMESH_GRANT_ANCHOR_CALENDARS` names the
  calendars (default: four public ones), `none` turns anchoring off. See
  [Anchoring signed approvals](docs/configuration.md#anchoring-signed-approvals).
- Tool annotations. `tools/list` gives the tools the MCP behavior hints
  (`readOnlyHint`, `destructiveHint`, `openWorldHint`) by which a client
  decides whether to ask its user before a call. `discover_tools` and
  `tell_me_my_rights` are read-only; `execute_code`, `request_grant`,
  `upload_file` and `create_upload_url` are not. A tool under
  `expose_tools` gets the hints of its DADL `access` class: `read` is
  read-only; `write` is not, and keeps the protocol's default,
  destructive, since DADLs classify updates and deletions as `write` as
  well; `admin` and `dangerous` are destructive; other classes and tools
  without one get none. A client that asks before every tool not marked
  read-only, as ChatGPT does, no longer asks before the read-only ones,
  also not before one that sends its input outside, such as a web search;
  leave such a tool out of `expose_tools` where the user should be asked.
  `TOOLMESH_ACCESS_ANNOTATIONS` gives an access class other hints for the
  whole instance, as `<class>=<hints>` entries: `write=dangerous` makes the
  `write` tools destructive, `write=additive` tells a client that they
  only add, `billing=write` gives a class of a DADL's own hints, and
  `read=none` takes the hints away. An entry covers its class in every
  DADL and unit. A class other than `read` that gets `read`, and a class
  that gets `additive`, is listed in the startup summary of the security
  posture, and at startup the log names the tools concerned. An invalid
  entry stops the start, as does a class that differs from `read`,
  `write`, `admin` or `dangerous` only in case or holds a character other
  than printable ASCII.
  The hints an MCP
  server backend declares for its own tools are passed on only for an
  entry with `trust_annotations: true` in `backends.yaml`, since a tool
  marked read-only can run without the user being asked. See
  [Tool annotations](docs/configuration.md#tool-annotations).
- `users.yaml` and `apikeys.yaml` are applied without a restart. ToolMesh
  reads both every 5 seconds and puts a change in force once two reads agree
  on it: a removed or disabled user, or a removed key, stops working with
  the next request, changed roles and plans apply to existing tokens, and a
  changed password ends the user's sessions. A file that does not parse,
  has no `users:` or `keys:` list, names a user twice or without a username,
  or cannot be read is refused and the previous one stays in force. A
  removed file is refused as well: ToolMesh does not fall back to
  `TOOLMESH_AUTH_PASSWORD` or `TOOLMESH_API_KEY` while it runs. A file that
  appears is put in force and the default authorization preset follows it.
  Every reload, applied or refused, is logged and recorded in the audit trail
  (tool `toolmesh_auth_config`, status `config_reloaded` or
  `config_reload_refused`). See
  [Changing Users and API Keys](docs/configuration.md#changing-users-and-api-keys).
- XML responses. A DADL tool with `response.format: xml` returns the API's
  XML answer as JSON: `result_path`, `transform` and `redact` read the
  converted answer, and `errors.message_path` and `errors.code_path` read
  XML error answers (also with `errors.format: xml`). Elements become
  objects, text becomes strings, attributes `@name` members; namespaces
  are dropped and repeated elements become arrays. `response.xml_arrays`
  names the elements that are always arrays, such as S3 `Contents` or IAM
  `member`. A redact path matches however often an element occurs, also
  with `[*]`, `[0]` or `.*` after a name or at the start of a path that
  follows `result_path`, and matches a name with a dot written with that
  dot, so an STS `GetSessionToken` or `AssumeRole` tool with `redact` on
  `SecretAccessKey` and `SessionToken` returns neither, and an answer that
  cannot be converted fails such a tool, with an error that quotes nothing
  of it, instead of passing the XML on. `result_path` reaches elements by
  the same rules, its `[*]` and `.*` selecting whole elements, also one
  that occurs once; a `transform` sees the answer as converted, so on a
  tool with `redact` the elements it iterates belong in `xml_arrays`. With
  `auth.type: sigv4` the session token is also searched for in the
  converted error answer, where character references are decoded, also
  on streamed downloads; an error answer replaced by its converted form
  this way has the tool's `redact` paths applied before anything quotes
  it.
  Document type declarations are refused, so no entity is expanded;
  nesting depth and the number of elements are bounded. `format` and
  `xml_arrays` under `defaults.response` apply also to tools with a
  response block of their own. A tool without the key behaves as before.
  A file that uses it must list `xml_response` in `requires.features`; it
  is a ToolMesh extension that DADL spec v0.2 does not define. See
  [XML responses](docs/configuration.md#xml-responses).
- AWS Signature Version 4. A DADL with `auth.type: sigv4` signs every
  request with an access key and secret key from the credential store, for
  the `region` and `service` it names (`s3`, `iam`, `sts`, ...): S3, IAM,
  STS and the object stores that speak the S3 API (Wasabi, MinIO,
  Cloudflare R2, Hetzner and Linode Object Storage) become REST backends.
  An optional `session_token_credential` takes temporary credentials; S3
  error answers that quote the token reach the caller with it replaced by
  `[REDACTED]`. The signature covers the headers, the idempotency key
  among them, and the hash of a body that ToolMesh builds; a `file_url`
  streamed as the body goes to S3 as `UNSIGNED-PAYLOAD`. Header values with
  tabs, control or non-ASCII characters are refused. For `s3` an encoded `/` in the path is refused, so
  the value of a bucket parameter cannot name an object; object keys with
  `/` go in a greedy label (below). With `user_credentials`, access key and
  secret key must both come from the users or both from the instance.
  `options.sigv4_region` in `backends.yaml` sets the region for an entry
  whose `url` points elsewhere. `sigv4` is a ToolMesh extension that DADL
  spec v0.2 does not define. See
  [AWS Signature Version 4](docs/configuration.md#aws-signature-version-4).
- Greedy path labels. A placeholder `{name+}` in a tool path, as the AWS
  API references write object keys (`/{Bucket}/{Key+}`), takes a value
  whose `/` stay separators; each segment is encoded, and a `.` or `..`
  segment is refused, as are empty segments (a leading `/` or `//`); a
  trailing `/` is taken when the label ends the path. A path has at most
  one, as a whole segment. A file that uses it must list `greedy_path` in
  `requires.features`. See
  [Path parameters with slashes](docs/configuration.md#path-parameters-with-slashes).
- Resumable uploads. A REST tool with `upload: {protocol: google_resumable}`
  sends the file of its `file_url` parameter through Google's resumable
  upload protocol (YouTube Data API, Drive, Cloud Storage): the metadata
  and the file in one call, the file in chunks of 8 MiB, and after a broken
  connection or a server error the transfer continues where the API says
  it stopped. A call that runs out of time fails with `upload_incomplete`,
  and the same call again continues the upload; after it finished, the same
  call again returns the API's earlier answer instead of uploading a second
  time. Once the chunk with the file's last byte has gone out, a session is
  never given up without saying so, because the API may already have
  created the resource. The file is
  a `tm-blob://` handle. A DADL that uses the key must list
  `resumable_upload` in `requires.features`, so an older ToolMesh refuses
  the file instead of sending the file as an ordinary request. See
  [Resumable uploads](docs/configuration.md#resumable-uploads).

- `TOOLMESH_FILE_BROKER_MAX_FILE_BYTES` sets the largest file `upload_file`
  and `POST /files/upload` accept, 100 MiB by default as before. See
  [File Broker](docs/configuration.md#file-broker).

- Upload URLs for the file broker. The built-in tool `create_upload_url`
  returns a one-time URL to which an agent sends a file it holds itself, for
  example one rendered with a local shell, with a plain HTTP `PUT` and no
  credential; the returned `tm-blob://` handle then works like one from
  `upload_file`. Where a proxy caps a request below the file broker's limit
  (Cloudflare at 100 MB), the file goes in parts with `Content-Range`, and
  an interrupted upload continues where it stopped. The file counts against
  the quota of the caller who created the URL. The URL takes one file within
  an hour and does not let its holder read the file; ToolMesh writes its
  token as `[REDACTED]` in the request log and in `DEBUG` lines. Clients that keep an older tool list reach the tool
  from `execute_code` as `toolmesh.create_upload_url`. See
  [Upload URLs](docs/configuration.md#upload-urls).

- The tools of an MCP server backend are kept current while ToolMesh runs.
  A backend that says its tool list has changed
  (`notifications/tools/list_changed`) has it read again at once, a backend
  whose connection is lost is connected again in the background, and the
  list of every connected backend is read again every 60 seconds for the
  changes nobody announces (`TOOLMESH_MCP_REFRESH_INTERVAL`, `0` turns that
  off). A backend that is down when ToolMesh starts is tried again at
  growing intervals of up to 5 minutes, and within 5 seconds of a call that
  needs it. A changed list shows in
  `discover_tools`, in `execute_code` and, for `expose_tools`, in
  `tools/list`, without a restart of ToolMesh; until now `execute_code`
  kept the tools of the start, and a backend that was down at the start
  stayed away until the next one. Every reading goes through the checks of
  the first (`include_tools`, names routed to another backend), and one
  that finds another list is logged as `backend tool list changed` with the
  tools added, removed and changed. A backend that announces changes
  without end is read once every 5 seconds at most. A tool a backend adds
  is available to whoever has the rights for it; name a backend's tools in
  `include_tools` where it must not gain any on its own account. See
  [Tools that change while ToolMesh runs](docs/configuration.md#tools-that-change-while-toolmesh-runs).

- OAuth clients with a client ID metadata document. A client that has not
  registered uses the https URL of a JSON document with its metadata as its
  `client_id`, the way MCP revision 2026-07-28 expects of clients, and
  ToolMesh fetches the document when the client asks for authorization.
  Nothing is stored for such a client. The metadata of the authorization
  server announces it as `client_id_metadata_document_supported`.
  Registration at `/register` works as before and is the fallback for
  clients without a document. The fetch is one any visitor can cause, so it
  is bounded: https only, public addresses only (checked at the connection,
  so a name cannot resolve to a private one), no redirects, 5 seconds,
  16 KiB, 10 fetches a minute per client address and 16 at once. A document
  is used for the time its `Cache-Control` names, between 5 minutes and
  24 hours. The login page names the host a document was read from and
  warns when the redirect goes to a loopback address. A loopback redirect
  URI of such a client matches with any port (RFC 8252). Grants of kits are
  bound to the sign-in of such a client, since every installation of it has
  the same `client_id`. **Off by default:**
  `TOOLMESH_CIMD_ENABLED=true` switches it on, and `TOOLMESH_CIMD_HOSTS`
  names the hosts documents are accepted from (unset: any public host,
  which the security posture summary reports). Without the switch nothing
  is fetched and clients register as before. A client
  known by its document gets the login page, as a registered client does,
  and access still takes a user's login. See
  [Client ID metadata documents](docs/configuration.md#client-id-metadata-documents).
- The authorization response carries `iss` (RFC 9207), and the metadata
  announces it as `authorization_response_iss_parameter_supported`. A client
  that talks to several authorization servers can tell which one answered.
  The value is the `issuer` of the metadata.
- REST backends take `options.max_response_size` in `backends.yaml`: the
  largest non-binary response body, `10MB` unless set, at most `100MB`. See
  [REST backend options](docs/configuration.md#rest-backend-options).
- Commands on hosts over SSH. A backend with `transport: ssh` reads a command
  file: named commands with a fixed argument vector and typed parameters. Each
  command is a tool; a call fills in the parameters and ToolMesh builds the
  command line, with every argument in quotes for the shell of the host, so a
  value stays one argument whatever it contains. A string parameter needs a
  pattern or a list of values, and a value that starts with `-` is refused.
  ToolMesh connects per call, logs in with a key from the credential store or
  a file (the passphrase of the key from the credential store), runs the
  command without a terminal and returns exit code, stdout and stderr. A host
  is connected to only when its key is in the entry's `known_hosts` file;
  there is no setting that turns the check off. One backend serves one host or
  several, which a call selects with the parameter `host`. Authorization,
  kits, hints, policies and the audit log apply as to any tool. The health
  check of such a backend connects to every host and logs in. See
  [SSH backends](docs/configuration.md#ssh-backends),
  [config/ssh/linux-host.yaml.example](config/ssh/linux-host.yaml.example) and
  [ADR-0007](docs/adr/0007-commands-over-ssh-as-templates.md).
- MCP revision 2026-07-28. The MCP endpoint serves the revision without
  sessions and without the `initialize` handshake next to the older ones,
  and tells them apart per request: clients of both kinds use the same URL,
  and nothing is configured. For a request of the new revision, what the
  headers `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` say has to be
  what the body says; a request that differs is refused with `400` before
  anything of it runs. `server/discover` is answered, results carry
  `resultType`, and the tool list carries `ttlMs` and
  `cacheScope: "private"`. Requests of the older revisions are answered as
  before. See [Protocol revisions](docs/configuration.md#protocol-revisions)
  and [ADR-0006](docs/adr/0006-two-generations-of-mcp-on-one-endpoint.md).
- MCP server backends of revision 2026-07-28. ToolMesh asks a backend in the
  new way first and falls back to the `initialize` handshake, for stdio
  servers with a process of its own where the first attempt fails. The
  `connected to backend` log line names the revision. A warning, once per
  backend and feature, names the backends that use a part of MCP the
  revision deprecates: the HTTP+SSE transport, or a request for roots or
  sampling. See
  [MCP server backends](docs/configuration.md#mcp-server-backends).
- The metric `toolmesh_mcp_requests_total` counts the requests of the MCP
  endpoint by method and protocol revision, and the ones refused over their
  revision or headers. See [docs/metrics.md](docs/metrics.md).
- Built-in TLS. The main listener serves https itself once it has a
  certificate, so an instance needs no reverse proxy: with
  `TOOLMESH_TLS_ACME=true` ToolMesh obtains a certificate from Let's Encrypt,
  or from another ACME certificate authority
  (`TOOLMESH_TLS_ACME_DIRECTORY`), for the host name of `TOOLMESH_ISSUER`,
  keeps it in the data directory and renews it; with `TOOLMESH_TLS_CERT` and
  `TOOLMESH_TLS_KEY` it serves a certificate from two files and loads them
  again after a change. `TOOLMESH_HTTP_REDIRECT_BIND` adds a plain http
  listener that redirects to the https address and answers ACME HTTP-01
  challenges, which also lets an instance behind a CDN that ends TLS obtain
  its certificate. Without these settings ToolMesh serves plain http as
  before.
  See [TLS](docs/configuration.md#tls).
- A DADL tool can list in `not_ready_on` the 2xx statuses with which its API
  answers a read whose result it is still preparing; GitHub's repository
  statistics send `202` with an empty body, for example. ToolMesh sends such
  a request again under `errors.retry_strategy` instead of returning the
  empty body as the result, and fails the call with the error code
  `not_ready` when the result does not arrive within `max_retries`. For
  `GET` and `HEAD` tools. The key is a ToolMesh extension that DADL spec
  v0.2 does not define. See `docs/configuration.md`.
- `hint_required_for` in `backends.yaml` makes a backend's `hint` a
  precondition for the tools it lists, by access class or by name. A script
  that calls such a tool without proof is refused before it runs, with the
  hint and a `proofs` argument for `execute_code`; the proof is valid for the
  day. Every conversation gets the hint before its first such call, where
  the notice on a user's first call reached only the first conversation. The
  proof is no part of the script, so a script whose text is fixed needs no
  change. See [Backend hints](docs/configuration.md#backend-hints).
- Credentials of users. A REST backend can list credential names of its DADL
  under `user_credentials` in `backends.yaml`; every user then stores the
  credentials of their own accounts on the new page `/credentials`, signed in
  with their ToolMesh password, and a call is made with the calling user's
  credentials. A user can store several accounts per backend and picks one per
  call with the parameter `account`, which every tool of such a backend takes.
  A call whose user has stored none fails with a pointer to the page; there is
  no fallback to the instance's credential, and such a backend never sends a
  call without authentication. Tokens, sessions and cookies are kept per user
  and account, and the audit entry of a call names the account it used. The
  page offers a backend to the users who may call a tool of it. The values are
  encrypted with `TOOLMESH_USER_CREDENTIALS_KEY`; without that key the store
  and the page are off. The page can have a listener of its own
  (`TOOLMESH_CREDENTIALS_BIND`, `TOOLMESH_CREDENTIALS_URL`, optional certificate
  files), for instances whose main listener stands behind a proxy that someone
  else runs: that proxy would read the passwords typed into the page. The key
  can be changed without users storing anything again: with the new key in
  `TOOLMESH_USER_CREDENTIALS_KEY_NEXT`, a start seals every value again under
  it. See
  [Credentials of Users](docs/configuration.md#credentials-of-users)
  and [ADR-0004](docs/adr/0004-credentials-of-users.md).

- A limit per account, for APIs whose session login takes one. A user stores
  it on `/credentials` next to the credentials of an account: an entry of
  `user_credentials` with `format: acl`, a JSON object in the form the API
  defines, for example the mailboxes and calendars a session may reach.
  ToolMesh hands it to the API at login as that object, and the API enforces
  it. An agent selects the account and can neither read nor widen its limit.
  The limit is no secret: the page shows it, and the audit entry of a change
  names it. `optional: true` on the entry lets an account go without one; the
  new DADL key `auth.login.optional` names the login fields that are then left
  out. Without `optional` every account must hold a limit. A limit that is
  stored and cannot be read fails the call instead of being left out. A save
  on the page is one write to the store, and one the API refuses puts every
  entry back as it was, also an entry that can no longer be read.
  `auth.login.optional` is a ToolMesh extension that DADL spec v0.2 does not
  define. See `docs/configuration.md`, "Limiting what an account reaches".

### Changed

- **Scripts run in a process of their own.** An `execute_code` run, and
  each call of a composite or unit tool, runs its JavaScript in a process
  that ToolMesh starts from its own binary, without the server's
  environment. The process has a memory limit, set with the new
  `TOOLMESH_CODE_MEMORY_LIMIT` (MB, default `512`), and a small stack, and
  it is ended one second after the end of the run's time when the script
  does not stop by then. A script that passes one of these limits ends with
  an error of its run (`the script used more than 512 MB of memory, the
  limit of one run on this server, and was stopped`), the calls it made are
  listed, and the server goes on. `toolmesh.*` and `api.*` calls are
  answered by the server through the same pipeline as before. The time of a
  run now begins once its process runs; starting it takes about 30 ms on
  Linux. ToolMesh needs to be able to start its own binary
  (`/proc/self/exe` on Linux); it checks that once at startup and logs
  `script processes cannot be started` when it cannot. In a container with a memory limit the
  script processes count against it, and the kernel ends one of them before
  the server when it runs out. The arguments of all `toolmesh.*` calls of
  one run may take 64 MB together; the listing of a failed call cuts a text
  argument longer than 4 KB short. A composite keeps at most 1,000 lines or
  1 MB of console output and counts the rest.
- Two entries in `backends.yaml` with the same `name`, whatever their
  transports, stop ToolMesh at startup with an error that names the lines
  of both, such as `entries share a name: "wiki" in lines 12 and 48`. A
  reload with such a file keeps the previous backends and logs `hot-reload
  failed, keeping current backends`. Until now, of two REST entries or two
  MCP entries, the later one replaced the earlier one without a word in the
  log: a restriction written in the earlier entry, such as `include_tools`,
  `allowed_hosts` or `credentials`, read as in force while it was not, and
  the backend's health check could be polled twice. Of a REST and an MCP
  entry, calls reached only the REST backend. Names are compared as
  written, so `github` and `GitHub` are still two backends. A quoted name
  with white space around it, such as `"wiki "`, is refused as well, with
  its line: the credential namespaces ignore that white space, so `wiki`
  and `"wiki "` were two backends that both owned the credentials of
  `wiki`, each with only its own restrictions. The same holds for the
  `backends` list of a `unit.yaml`: a unit with two backends of one name,
  or with a name with white space around it, is not loaded, and the log
  line `failed to load unit` names the lines; so is a unit whose `unit`
  name has white space around it, which was registered beside a backend
  of that name without it. A backend of a unit may still have the name of
  a `backends.yaml` entry or of a backend of another unit: as before, it
  then shares that entry's credentials, each with the restrictions of its
  own entry, as the documentation now states. **Upgrading:** a
  `backends.yaml` with such entries no longer starts, and such a unit no
  longer loads. Remove or rename all but one of them before you upgrade;
  of two REST or two MCP entries, the one further down the file is the one
  that was in force. See
  [Backend Configuration](docs/configuration.md#backend-configuration).
- With `TOOLMESH_CORS_ORIGINS` set, a request to `/mcp` whose `Origin`
  header names a page outside the list is answered `403`. Until now such a
  request only got no CORS headers. Clients that are no browser send no
  `Origin` and are not affected; without a list no origin is refused.
- A request to `/mcp` whose `MCP-Protocol-Version` header names a revision
  ToolMesh does not know is answered `400` with the revisions it speaks.
  Until now the header was not read.
- ToolMesh no longer announces the roots capability to MCP server backends.
  It never had roots to list. A backend that answers a tool call by asking
  the client for input now fails that call with a message that says so.
- The MCP Go SDK is at v1.8.0.
- A DADL whose `defaults.response` declares `redact` is refused when a
  tool's own response block is `binary` or `type: file_url`. Such an answer
  is stored without the response pipeline, so the redact list could never
  apply to it; the same combination within one block was already refused.

### Fixed

- A path parameter value with `!`, `'`, `(`, `)`, `*` or `,` is sent as it
  is, as RFC 3986 allows in a path segment, instead of percent-encoded,
  where its placeholder fills a whole segment of the tool path
  (`/interface/ethernet/{id}`). An API that matches the path before it
  decodes it could not find such an ID: the RouterOS REST API answered
  `400` to `/interface/ethernet/%2A3D` for the ID `*3D`, so a record it
  knows only by such an ID could not be read, changed or deleted. Where
  the placeholder shares its segment with other text (`{id}.json`,
  `Orders(Id='{id}')`), these characters stay encoded, so a value cannot
  close a quote of the tool path and add a key of its own; a backend with
  `auth.type: sigv4` sends them encoded, as its signature covers them.
  `/`, `?`, `#`, `%`, `;`, white space, control characters and bytes
  outside ASCII are encoded as before, and an API that decodes the path
  sees the same value as before for every value that is not refused (see
  Security). No DADL in the registry relies on the old encoding. See
  [Requests to REST backends](docs/configuration.md#requests-to-rest-backends).
- A tool under `expose_tools` whose name is the name of one of ToolMesh's
  own tools, such as `execute_code` or `upload_file`, is listed under its
  full name, `<backend>_<tool>`, and the log warns once. Until now
  `tools/list` carried the name twice, and a call of the name reached the
  promoted tool instead of the built-in one. A promoted tool whose full
  name is itself the name of a built-in tool, such as the tool `code` of a
  backend or unit named `execute`, is no longer listed, and the log warns
  once: until now `tools/list` listed it as `code`, or as a second
  `execute_code`, while a call of it reached the built-in tool. See
  [Tool annotations](docs/configuration.md#tool-annotations).
- A Code Mode script can read keys of data that are named like a global of
  Node.js or a browser. The static analysis of `execute_code` and of DADL
  composites refused these names as a property of any object, so
  `pkg.require?.php` on a parsed `composer.json`, `device.os` or
  `links.self.href` ended in `forbidden property access`. Such a name is now
  refused as a variable (`require("fs")`) and as a member of `this`,
  `globalThis`, `window`, `self` or `global`, and allowed on other objects:
  the sandbox binds none of these globals. `constructor`, `__proto__`,
  `getOwnPropertyDescriptor`, `getOwnPropertyDescriptors` and `Reflect` stay
  refused on every object, now also as a template key (``obj[`constructor`]``).
  The static analysis now also reads the heads of `for` loops, default values
  of parameters and destructuring patterns, which it skipped until now:
  `const {constructor: c} = obj`, `const {require: r} = this` and
  `function f(a = fetch)` are refused like `obj.constructor`, `this.require`
  and `fetch`. See [Code Mode](docs/architecture.md#1-code-mode).
- `execute_code` refuses a script that closes the function it runs in and
  goes on outside it (`return 1; })(); ...`). Such a script ran the rest at
  script level outside strict mode, where a plain function call gets the
  global object as `this`. That object binds none of the blocked globals, so
  the script gained no access by it. A script the static analysis cannot
  parse is now refused by the analysis, with the line of the script, before
  anything runs; until now the runtime refused it with its own syntax error.
  `lint-dadl` refuses a DADL composite that closes its function the same
  way, and names the line of the composite in a parse error.
- A query parameter of type `array` goes out as one pair per element under
  its declared name, in the order given: `ids: [7, 9]` as `ids=7&ids=9`,
  `"tags[]": ["a", "b"]` as `tags[]=a&tags[]=b`. With `auth.type: sigv4`
  the elements go out sorted, as the signature's canonical query has them.
  A `null` element is skipped, and an optional empty array sends nothing.
  Answered with `invalid_input` before the gate, without a request: a
  `required` array without an element other than `null` (`[]`, `[null]`),
  an element that is an array or object, more than 1000 elements, a
  `NaN` or infinite element and a `Uint8Array` or `Uint8ClampedArray` of
  an `execute_code` script (JSON has no list form for them, so the gate
  and the audit log would not see what the API gets), and an array for a
  query parameter not declared `array`, `file_url` and `file` included.
  An empty string is an element: a required array given `[""]`
  sends the name with an empty value, as a required string takes `""`. A
  DADL is refused when it is loaded if the array default of a query
  parameter could not go out in this form: an element that is an array,
  an object, an unquoted date or `.nan`/`.inf`, more than 1000 elements,
  an array default for a parameter not declared `array`, or a `required`
  array whose default holds no element other than `null`. Until now the
  array went out as one value in Go notation, `tags[]=[a b]`, so a filter
  matched nothing or something else without an error. With
  `pagination.behavior: auto` the pages after the first keep
  the array, and no longer send `<nil>` for a parameter passed as `null`.
  A DADL can list `array_query` in `requires.features` so that an older
  ToolMesh refuses it instead of sending the old form. See
  [Array query parameters](docs/configuration.md#array-query-parameters).
- An MCP server backend over HTTP that stops answering on its session
  without ending it is connected again. Before each reading of its tool
  list ToolMesh asks the session with a `ping`. A session that answers
  neither the ping nor the reading that follows, 10 seconds each, nor a
  call running on it, is closed, after the calls running on it have
  returned, and the backend is connected anew. A call that ran on the
  session when it fell silent keeps it until the call has returned, at
  most until the call's deadline (`TOOLMESH_EXEC_TIMEOUT`), and the session
  is asked again then: a server that handles one request at a time says
  nothing while it works on a call. Calls that come later do not keep it.
  Only what the backend sends counts as an answer; a ping or a call that
  runs into `TOOLMESH_MCP_TIMEOUT` does not. A server that leaves pings
  unanswered and answers the reading keeps its session, and its readings
  get 60 seconds from then on. A reload of `backends.yaml` asks at once,
  after it has closed sessions: those it replaced, or, when it is refused,
  those it opened. Until now such a backend stayed silent until it was
  restarted: every call ran into `TOOLMESH_MCP_TIMEOUT` while the server
  ran the tool. This happened after a reload with servers that serve all
  of their sessions over one connection: they answer only the session
  opened last, and none once any session has been closed, and a reload
  opens the new session before it closes the old one. The log line
  `backend did not answer on its session` names the backend. See
  [Tools that change while ToolMesh runs](docs/configuration.md#tools-that-change-while-toolmesh-runs).
- The arguments of a `toolmesh.*` call in `execute_code` reach the gate,
  the backend and the audit trail as JSON values. `NaN`, `Infinity`, a
  `BigInt`, a `BigInt64Array` or `BigUint64Array`, an `ArrayBuffer`, a
  `Symbol`, a function, a `Promise`, a `Proxy` and an object, `Map` or
  `Set` that contains itself are refused before the gate: the call is not
  made, and the script gets an error that names the path to the value, such
  as `toolmesh.svc_store: argument "ids[1]" is NaN, which JSON cannot
  carry; the call was not made`. So are arguments of more than 1,000,000
  values or nested more than 1,000 levels deep, and a first argument that is
  not a plain object, such as an array or a `Proxy`. Until now `NaN` for a
  string parameter was sent as the text `NaN` and the call was missing from
  the SQLite audit store, a `NaN` in an array failed the call, a first
  argument that was not a plain object was dropped and the call made
  without arguments, and the conversion of a `Map` or `Set` that contained
  itself did not end. A typed array such as the `Uint8Array` that
  `TextEncoder.encode` returns is passed as the list of numbers it holds;
  until now the gate and the API got it as base64 text. A `Date` is passed
  as the text its `toJSON` gives. A script's return value without a JSON
  form ends the run with an error that names the path to the value, and the
  calls the script made are still listed; until now the whole response was
  the error `marshal results: json: unsupported value: NaN`. A getter of the
  return value that still runs when the run's time is up ends the run like
  any timeout, with the calls listed; until now the request ended with an
  internal error. See [Code Mode](docs/architecture.md#1-code-mode).
- In `execute_code`, a tool's result and what `toolmesh.discover()` and
  `toolmesh.describe()` return reach the script as its own objects and
  arrays, the members of an object in the order of their names. Until now
  they were Go maps and slices: a value the script stored into one was
  converted on the spot, which did not end for a `Map` or `Set` that
  contains itself, and the members came in no fixed order. `TextDecoder`
  no longer converts the argument of `decode` before it knows that it is an
  `ArrayBuffer` or a view onto one, for the same reason. An object with a
  `buffer` but without `byteOffset` and `byteLength`, or whose offset and
  length reach past its buffer, is refused with an error; until now the
  request ended with an internal error.
- The type coercion of a tool with a TypeScript definition refuses a text
  that reads as `NaN` or an infinite number, such as `"NaN"` or
  `"Infinity"`, for a number parameter, in `execute_code` and in a direct
  tool call. Until now it became that number and reached the gate and the
  backend.
- The SQLite audit store writes an entry whose parameters, child events or
  modifications have no JSON encoding as they stand: a `NaN` or infinite
  number is written as the text `"NaN"`, `"+Inf"` or `"-Inf"`. Until now
  such an entry was lost, and the log said only `failed to record audit
  entry`. The audit entry of a call holds its arguments as the gate and the
  backend see them, after the check against the tool's declaration (defaults
  filled in, a number for a string parameter as its text); until now it held
  them as the caller sent them. A policy's change to them is recorded in the
  entry's modifications, as before. In such a lossy copy, a part that the
  field holds in many places is copied in full the first time; copies of it
  beyond 10,000 values are written as the text `"[truncated]"`.
- In `execute_code`, a call refused for want of a hint proof ends the run
  also when the runtime made it rather than the script: as a promise
  reaction such as `p.then(toolmesh.svc_write)`, as a getter of the return
  value or of another call's arguments, as an iterator or as the `toString`
  of a value the script threw. No call is made after it, also not the call
  whose arguments hold the getter. Until now such a run reported success,
  or the error the runtime went on to, without the hint and its proof.
  Reading a `Map` of the return value no longer runs the promise reactions
  the script left pending.
- A getter of the return value of a composite tool or a unit that throws,
  or still runs when its time is up, is the error of the call. Until now
  the request ended with an internal error.
- A script of `execute_code`, a composite tool or a unit whose promise is
  rejected with a value that has no text, such as `Object.create(null)` or
  an object whose `toString` throws, ends with the error `promise rejected:
  a thrown value without a text form`; `execute_code` lists the calls the
  script made. Until now the request ended with an internal error, and over
  a stream (`Accept: text/event-stream`) it ended the ToolMesh process.
- A script of `execute_code` or a composite tool that throws a `Proxy`
  outside the function its code is wrapped in, such as a revoked one or one
  whose `getPrototypeOf` trap throws, ends with the error of the script;
  `execute_code` lists the calls the script made. Until now the runtime ran
  the trap after the script had ended, and the request ended with an
  internal error.
- A panic during a tool call that is answered as a stream (`Accept:
  text/event-stream`) is the error of the call, a JSON-RPC internal error
  as on the buffered path. Until now it ended the ToolMesh process.

- A policy's refusal in a preflight is no longer logged as the warning
  `policy rejected request`, only at debug level as `policy rejected
  preflight`. Until now one overview of `tell_me_my_rights` wrote a warning
  for every tool a policy refuses the caller, and a refused call wrote more
  warnings while ToolMesh looked for kits that would lift the refusal. A
  refused call now logs one warning of the gate. See
  [Gate Policies](docs/configuration.md#gate-policies).

- Two tools whose names become the same name in `execute_code`, such as
  `notes-app_read` and `notes_app_read` (both `toolmesh.notes_app_read`),
  no longer depend on the order in which they are listed: the tool of the
  backend with the longer name keeps the name, the log warns about the
  other, and `discover_tools`, `toolmesh.discover`, `toolmesh.describe` and
  `tell_me_my_rights` show only the tool the name reaches. Until now the
  tool listed last took the name, so with rights to both backends a script
  could send its arguments to another tool than the one `discover_tools`
  described, for example after an MCP server added a tool while ToolMesh
  ran. See [MCP server backends](docs/configuration.md#mcp-server-backends).
- A tool whose name is routed to another backend than the one that lists
  it is no longer listed or promoted, whatever the transports of the two
  backends: with a REST backend `git_hub`, a tool `hub_search` that the
  MCP backend `git` offers. Calls of `git_hub_search` always reached `git_hub`, but
  discovery showed the description and input schema of the MCP server's
  tool. The log names such a tool with the warning `tool is not reachable:
  its name is routed to another backend`, as it did for two MCP backends.

- `POST /files/upload` no longer breaks off a large file on a slow
  connection after 30 seconds, the read timeout of the server: an
  authenticated upload now has 10 minutes to send its body.

- An MCP server backend that is slow to connect, or to answer with its tool
  list, no longer holds up the calls to other MCP server backends. While
  one backend was being connected again, every call to a tool of an MCP
  server backend waited for it, for up to the 15 seconds a handshake may
  take.
- A `transport: stdio` backend that was connected again after its process
  had ended is no longer stopped when the call that found it gone returns.
  The new process was tied to that call, so the call after it found the
  backend gone once more and started it again.
- Closing the sessions of MCP server backends, at shutdown and after a
  reload of `backends.yaml`, also ends a connect that is still in progress,
  and no session is opened for a set of backends that a reload has
  replaced. A call that is still running at shutdown gets 5 seconds to
  return, and the child process of a `stdio` backend 5 seconds to end;
  until now a backend that did not answer could hold up the shutdown.
- `TOOLMESH_MCP_TIMEOUT` bounds the requests to an MCP server backend that
  are calls, and no longer the streams on which a server sends its
  notifications. It cut such a stream off every time it ran out, and after
  several times in a row the connection to a server that keeps sessions
  ended; a call running at that moment failed.
- A backend on the HTTP+SSE transport (a `url` that ends in `/sse`) keeps
  its event stream. The stream ended when the connect returned, so such a
  backend listed no tools and its calls failed.
- A connect to an MCP server backend that answers the handshake and then
  leaves the stream for its notifications unanswered is given up within
  about half a minute. It waited for `TOOLMESH_MCP_TIMEOUT` at least, and
  held up the start of ToolMesh that long.
- An MCP server backend whose connection could not be made again after it
  was lost is tried again in the background. It stayed disconnected until
  ToolMesh was restarted.

- A REST response body over 10 MB was cut off at 10 MB and returned as a
  successful result; a JSON body was then neither complete nor valid, and the
  DADL's `result_path` and `transform` were skipped without a sign. Such a
  call now fails with the error code `response_too_large`, which names the
  limit and the size of the body, also for a page of an `auto` pagination.
  See [Response size](docs/configuration.md#response-size).
- A DADL `response.transform` or `response.result_path` that cannot be parsed
  or compiled, such as a jq helper function named `label`, passed the raw
  response on as the result. It is now reported when the DADL is loaded, and
  a call of the tool fails with the error code `invalid_transform`. A
  response that a valid pipeline does not fit is still passed on as it is.
  See [Response pipeline errors](docs/configuration.md#response-pipeline-errors).
- The answer to `tools/list` named backends and their exposed tools in an
  order that changed from request to request. A client could not keep the
  list, and a model that read it lost its prompt cache. The list is now the
  same bytes on every request while backends and rights stay the same.
- The first retry of a REST call waits `errors.retry_strategy.initial_delay`
  like every later one, and `max_retries` is the number of retries. Until
  now the first retry went out at once, and one request more than declared
  was sent. A call that keeps failing now sends the API one request fewer;
  the waits add up to the same time as before.
- A REST call that ends on a terminal error after a retry reports the
  message of that response, not of the first one.
- A REST tool without an `errors` block passed a `3xx` that ToolMesh did
  not follow, such as `304 Not Modified` or a redirect without a `Location`
  header, on as its result, with the body of that response. Such a call now
  fails with the error code `unexpected_status`, as it already did on a tool
  with an `errors` block and as DADL spec v0.2 section 8 requires. A
  streamed binary response with such a status is no longer stored as the
  file, and the error of a streamed binary call that fails now carries its
  error code too. A later page of an `auto` pagination with such a status
  ends the pagination, as a `4xx` there does, instead of adding its body
  to the result. See [Requests to REST backends](docs/configuration.md#requests-to-rest-backends).
- Embedded authorization: closing the engine while a check was in flight,
  or right after one, could panic inside OpenFGA (`sync: WaitGroup is reused
  before previous Wait has returned`). ToolMesh closes the engine when it
  stops, so a stop during a tool call could run into this. The engine now
  ends its server context before it closes the server.
- Session auth: calls that arrive while a login runs wait for it instead of
  logging in themselves, and give up at their own deadline; calls that fail
  together on one expired session cause one re-login; a request no longer goes
  out with the unresolved `{{token}}` of an inject rule when another call's
  401 has just discarded the session; and a login whose answer lacks a token
  leaves no partial session behind.
- MCP backends of which one name starts another, such as `git` and
  `git_hub`: a call of `git_hub_search` went to one or the other from call
  to call, so it could run on a backend other than the one the caller's
  rights were checked for. The backend with the longest matching name now
  gets the call every time, the rule that already held between backends of
  different kinds, and a call that backend does not offer fails instead of
  running on the other one. A tool of the shorter backend whose name falls
  under the longer one (`hub_search` of `git`) cannot be called; it is no
  longer listed or promoted, and a warning in the log names it.
- A backend that a hot reload of `config/backends.yaml` adds, and a tool a
  reload newly exposes, can be called from `execute_code` right away. Until
  now `discover_tools` listed them, but a script calling them failed with
  `TypeError: Object has no member '<tool>'` until ToolMesh was restarted.
  Tools a reload removes are gone from the sandbox as well, and
  `toolmesh.discover()` and `toolmesh.describe()` show what the reload
  brought. A script that is running while a reload lands keeps the tools it
  started with.
- A hot reload of `config/backends.yaml` removed every unit until ToolMesh
  was restarted: `tools/list`, `discover_tools` and `execute_code` no longer
  knew their tools. Units now stay through every reload. A reload that
  would load a backend under the name of a running unit is refused and
  keeps the previous backends; the log line names the unit. See
  [Backend Configuration](docs/configuration.md#backend-configuration).
- Every hot reload of `config/backends.yaml` left the previous sessions to
  all MCP backends open, and the child process of every `transport: stdio`
  backend running, until ToolMesh was restarted: a reload connects the MCP
  backends anew but never closed what it replaced, and a shutdown closed
  only the sessions opened at startup. A reload now ends the replaced
  sessions and child processes once the calls running on them have
  returned, so no call is cut off, and a shutdown ends the sessions in use.
  A reload that fails keeps the running sessions. See
  [Backend Configuration](docs/configuration.md#backend-configuration).
- A reload of `config/backends.yaml` reads the file once. Until now it read
  the file again for the REST and SSH backends and for the division of the
  credential names, after connecting the MCP backends, which can take
  seconds. A change saved in that time went into the same reload: when it
  did not load, such as an entry copied and not yet renamed, the reload was
  logged as successful but left out every REST and SSH backend, and the
  credentials of a `backends.yaml` entry could go to a unit backend whose
  name is a prefix of the entry's name. The next reload refused the change
  and kept that state. A change saved during a reload is now loaded by the
  next one.
- An MCP backend that returns its tool list in pages lost every tool after
  the first page, without a line in the log. ToolMesh now follows the cursor
  to the end of the list, for at most 100 pages; a backend that returns a
  cursor even then is cut off there with a warning.

## [0.6.0] - 2026-11-10

**Behavior change:** this release refuses several things 0.5.0 accepted.
REST backends whose DADL reads credentials or reaches hosts outside their
`backends.yaml` entry are refused at load until the entry allows them (see
the first Security entry), and DADLs with credential names other than
letters, digits and `_` or with `credential:` parameter defaults are refused
at parse. Among the other changes: the OAuth login page requires a
confirmation, `X-Forwarded-For` counts only from `TOOLMESH_TRUSTED_PROXIES`,
failed API keys are throttled per client address, DADL arguments of the
wrong type and MCP arguments outside the tool's schema are refused with
`invalid_input`, statuses outside a DADL's `retry_on` are no longer
retried, and backends with an underscore in their name keep it in the
`backend` label of audit, telemetry and metrics.

### Security

- **Upgrade note:** REST backends are bound to their `backends.yaml` entry.
  A DADL reads only the credentials of its entry's namespace
  `CREDENTIAL_<ENTRY>_*` (a name belongs to the configured entry with the
  longest matching namespace, so `github` does not read the credentials of
  `github-enterprise`), plus the entry's `env:` and new `credentials:` list.
  It sends credentials, token requests and session logins only to its
  `base_url` host and port, the other hosts of that host's registrable
  domain on the default port, and the entry's new `allowed_hosts:` list
  (`host`, `*.domain`, optionally `:port`); with an https `base_url`, over
  https only. A backend whose DADL reaches further is refused at load, with
  the exact lines to add in the log; the other backends keep running. REST
  entries need a `name`. DADLs with credential names other than letters,
  digits and `_`, or with a parameter default `credential:<name>`, are
  refused at parse. After upgrading, check the log for `backend refused`.
- Session cookies of a backend follow its host binding: a redirect to
  another port or scheme of the base host no longer carries them. A
  warning at load names entries whose DADL sends credentials over plain
  http.
- `env:` keys of a backend are read in upper case by both the credential
  binding and the remapping; before, a key in another case widened what the
  backend could read without remapping the read.
- With `allow_private_url`, private addresses stay reachable only for the
  destinations the configuration names (`base_url`, `token_url`, absolute
  tool paths), not for redirect targets.
- A redirect chain that left the origin keeps credentials stripped also on
  a hop back; tool paths with a placeholder in the host are refused.
- The login confirmation is never shown pre-ticked; revocation also ends the
  pair of an expired access token; a password change ends the user's OAuth
  sessions; redirect URIs with a fragment, without authority or with a
  non-ASCII host are refused.
- DADL arguments reach the gate as the API receives them: defaults filled
  in, numeric strings as numbers, only plain decimal strings accepted.

- Composite `api.*` child calls keep their authorization and pre-execution
  gate after a reload of `backends.yaml`; a REST adapter without that guard
  refuses child calls.
- Backend redirects to another origin drop injected credentials, custom
  headers and the `Referer`, refuse to re-send a request body and are never
  followed from `https` to `http`.
- OAuth2 token and session login requests follow no redirects and use the
  backend's SSRF-safe transport; the session login URL must stay on the
  `base_url` host.
- Transport errors name only scheme and host, so a query-injected API key no
  longer reaches the audit log or tool results.
- Path parameter values `.` and `..` are refused and joined URLs must keep
  the scheme, host and path prefix of `base_url`; a colon in the first path
  segment is no longer read as a URL scheme.
- The OAuth login page names the redirect host and the self-declared client
  name and requires a confirmation; `TOOLMESH_OAUTH_REDIRECT_HOSTS`
  optionally restricts redirect hosts.
- Token refresh and access tokens are resolved against the current
  `users.yaml` or single-password owner as loaded at startup; after a
  restart, removed or disabled users, and sessions of a changed password, lose
  access. `POST /revoke` (RFC 7009) revokes tokens. **Upgrade note:** tokens
  issued before this release carry no credential fingerprint; they are
  accepted and bound at their next refresh, so they survive a password
  change made after the upgrade. Revoke suspicious tokens, or clear the
  stored tokens while ToolMesh is stopped (see the configuration reference,
  "Tokens from before the upgrade", for the file store and Redis).
- `X-Forwarded-For` is honored only from the proxy addresses in
  `TOOLMESH_TRUSTED_PROXIES` (default loopback only); a header from any other
  address is ignored with a warning at most once an hour.
- SSRF checks treat carrier-grade NAT, benchmarking, documentation,
  multicast, reserved, NAT64 and 6to4 addresses as private.
- DADL parameters are checked against their declared types before the
  pre-execution gate.
- Only the owner can delete a blob.
- `/register` is rate-limited without Redis, and failed API keys on `/mcp`
  are throttled per client address (`TOOLMESH_APIKEY_MAX_FAILURES_PER_IP`,
  default 50); a slot is reserved before the key is checked.
- `TOOLMESH_CODE_MAX_CONCURRENT` (default 16) bounds parallel `execute_code`
  runs; one user may hold at most half of them.
- The `TOOLMESH_ISSUER` placeholder is `https://toolmesh.invalid/`.
- Behind a trusted proxy, `X-Forwarded-For` entries with a port
  (`203.0.113.7:51234`, `[2001:db8::7]:51234`) or in brackets are read as
  the client address instead of being skipped; an entry that is no address
  (`unknown`, empty) ends the walk at the last trusted proxy, so a client
  cannot choose the address its limits count it under.
- A number or boolean given for a DADL parameter declared `string` reaches
  the pre-execution gate as the exact text the API receives, also in a JSON
  body (`"42"`, not `42`); arrays, objects and other values without a text
  form are refused for such parameters with `invalid_input`.
- `file_url_allowed_hosts` applies to every redirect of a `file_url` fetch,
  not only to the URL the caller passes. If an allowed source redirects to
  a CDN or storage host, add that host to the list.
- A refresh token is refused once its seven days are over; the Redis key
  and the restart warm-up no longer extend its lifetime.
- SSRF checks refuse IPv6 addresses with a zone (`[::ffff:127.0.0.1%25x]`),
  which slipped past the private-address check and reached loopback, private
  or metadata addresses, and fail closed on DNS answers that do not parse.
- A backend `base_url` on the unspecified address (`http://0.0.0.0/`,
  `http://[::]/`) is now refused with `allow_private_url: false`, like
  loopback: a connection to it reaches a service on the ToolMesh host.
- The bearer token of MCP backends over HTTP (`api_key_env`) is sent only to
  the origin of the configured `url`, no longer to the target of a redirect.
  MCP-over-HTTP requests stay on that origin: a redirect to another origin
  (or from https to http) is refused, and so is a message endpoint on
  another origin announced by a legacy SSE server.

### Added

- Credential store `command` (`CREDENTIAL_STORE=command`). ToolMesh runs
  `TOOLMESH_CREDENTIAL_COMMAND`, for example `sops -d --output-type dotenv`
  on an encrypted file, and keeps the values it prints in memory only: never
  in the process environment, which Docker writes into the container
  configuration on disk, and never in the log. The output is dotenv, or JSON
  with `TOOLMESH_CREDENTIAL_FORMAT=json`: `TOOLMESH_CREDENTIAL_JSON_PATH`
  selects the object that holds the values (`data.data` for
  `vault kv get -format=json` or `bao kv get -format=json`), and nested
  objects below it are flattened. The command runs without a shell; a failed
  first run stops the start. `TOOLMESH_CREDENTIAL_RELOAD_IN` refreshes the
  values on an interval, and a `RELOAD_IN` key in the output sets the next
  run itself, which suits short-lived tokens. A failed
  refresh keeps the previous values and retries with backoff. With this store
  `TOOLMESH_AUTH_PASSWORD`, `TOOLMESH_API_KEY`, `REDIS_URL` and `env:`
  remappings come from the output too, and stdio backends receive only the
  variables their new `credential_env` entry in `backends.yaml` names. Two
  metrics follow the runs: `toolmesh_credential_store_runs_total{result}` and
  `toolmesh_credential_store_last_success_timestamp_seconds`. The embedded
  store behaves as before. See `docs/configuration.md`.

- DADL health checks (spec §4.6) are implemented. A DADL can declare under
  `backend.health` the cheapest call that proves the API is reachable and the
  credential works, by referencing a tool or naming an endpoint. ToolMesh runs
  the check at startup, after a reload and every 15 minutes, so a revoked or
  expired credential is reported before an agent needs the backend. It
  reports failing backends and credentials close to expiry on `/health` as
  `degraded` or `warning`, still with HTTP 200, and offers the check as
  `<backend>_health` with a standardized result (`{ok, http_status?,
  error_code?, latency_ms, checked_at, auth_expires_at?, error?}`, never the
  API response). `health_check` in `backends.yaml` sets the polling interval
  (`interval`, `0` turns polling off), a failure threshold
  (`degrade_after`), the expiry warning window (`warn_before`) and a
  credential expiry the API does not report (`auth_expires_at`). Three gauges
  follow the same state: `toolmesh_backend_health_up`,
  `toolmesh_backend_health_degraded` and
  `toolmesh_backend_auth_expiry_timestamp_seconds`. The feature identifier
  `health` is accepted in `requires.features`. See `docs/configuration.md`.

- Two Prometheus counters show how often `execute_code` scripts finish
  although a tool call in them failed. Such a call does not throw inside the
  script; the script gets the failure as a value and may carry on without
  the data. `toolmesh_codemode_swallowed_errors_total{backend, reason}`
  counts these scripts once per backend and reason
  (`dispatch|coercion|tool_error`), and
  `toolmesh_codemode_scripts_total{outcome}` counts all scripts by how they
  ended (`ok|error|timeout`). Scripts behave as before. See
  `docs/metrics.md`.

- The file broker can be switched off and bounded.
  `TOOLMESH_FILE_BROKER_ENABLED=false` removes `upload_file`, `/files/upload`
  and `/blobs/` (both answer `404`); tools with a binary response then return
  an error instead of a download URL. `TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES`
  and `TOOLMESH_FILE_BROKER_MAX_BYTES_PER_USER` bound the bytes it holds, in
  total and per user; uploads and binary responses count against the user who
  made the call, and a file that does not fit is refused with a clear error
  (`507` on `/files/upload`). Without these variables nothing changes: the
  broker is on and unbounded, which the startup security-posture summary now
  lists as a relaxed control. Blob files left by a previous run are removed at
  startup; they could no longer be served. See `docs/configuration.md`.

- The `execute_code` sandbox provides `atob`, `btoa`, `TextEncoder` and
  `TextDecoder` (UTF-8). A base64 payload, such as the content of a GitHub
  file read, decodes with the usual idiom instead of a hand-written alphabet
  table. Composites and unit backends get the same four globals.

- A failed call's entry in the `execute_code` result listing carries the
  arguments the script sent as `params`, with the values of secret-looking
  names (`password`, `token`, `api_key`, …) redacted, so a script with
  several calls shows which one failed with what. Successful entries are
  unchanged.

### Changed

- A call to an MCP backend is checked against the tool's `inputSchema`
  before it leaves ToolMesh. An undeclared argument or a missing required
  one is rejected with the same `invalid_input` error a REST tool raises:
  it names the argument, the closest declared name where there is one
  (`topK` for `top_k`) and the declared parameter set. The backend's own
  error used to come back raw and usually without the accepted names.
  **Behavior change:** an argument an MCP backend used to drop silently is
  now an error. A schema that opens its property set on purpose
  (`additionalProperties` true or a schema, `patternProperties`) keeps
  accepting undeclared names, and a schema that declares no properties is
  not checked.

- OAuth clients registered at `/register` expire. A client that never obtains
  a token is forgotten after a day (`TOOLMESH_DCR_CLIENT_TTL`, default
  `86400`), and every token issued to a client keeps it for 90 days from then
  on (`TOOLMESH_DCR_CLIENT_IDLE_TTL`, default `7776000`); `0` keeps clients
  forever as before. Clients registered with earlier versions get an expiry
  with their next token. When the registration rate limit cannot be checked
  because Redis is unreachable, the registration still goes through and is
  now logged at `WARN` as a fail-open; a start without Redis reports that
  registrations are not rate-limited. See `docs/configuration.md`.

- The approval page `/approve/<id>` leads with what an approver decides on:
  whom the grant is for, the risk of what the kit allows, how many actions
  would be new to the caller, the duration and the fingerprint; the
  technical detail is one click away. It comes in English, German, French,
  Spanish and Japanese (`?lang=<code>`, or the browser's language); the
  statement that is signed stays English. The texts are in
  `internal/grants/web/i18n/`.
- An approval may grant a kit for longer than requested, up to the kit's
  `ttl_max` (24 hours without one), on the approval page and on the approver
  API (`POST /grants/<id>/approve` with `{"ttl": ...}`). Until now it could
  only shorten the duration. The page offers durations from 5 minutes to 24
  hours up to that maximum and one typed in whole minutes or hours; the
  request view (`GET /approve/<id>/request`) carries `ttl_max`, and
  `ttl_choices` runs from the shortest to the longest.
- A REST call answered with a status that the DADL lists in neither
  `errors.retry_on` nor `errors.terminal` is no longer retried, as the DADL
  spec (§8) requires. Until now every such `5xx`, and a `3xx` that came
  through, was retried anyway, so leaving a `5xx` out of `retry_on` had no
  effect. A DADL that wants a `5xx` such as `500` retried lists it in
  `retry_on`; a tool with its own `errors` block lists its own `retry_on`,
  because that block replaces the backend defaults.

### Fixed

- The MCP registry entry (`server.json`) declares the `Authorization` header
  of the remote endpoint, optional and secret, so that registry listings no
  longer present ToolMesh as needing no authentication. ToolMesh rejects every
  request without an API key or an OAuth access token.
- A `REDIS_URL` that does not parse no longer puts the URL, and with it a
  password, into the log; the warning names only what is wrong with it.
- A new installation sends its first telemetry report one to five minutes
  after it starts instead of after 24 hours, so installations that restart
  more often than once a day, for example after updates or on laptops,
  report at all. A start sends a report only when none has succeeded yet or
  the last one, kept in `toolmesh.json`, is older than 24 hours; restarts
  add no reports.
- Tool calls to a backend whose name contains an underscore, such as
  `web_search`, are attributed to that backend in the audit trail, in
  telemetry and in the metrics `toolmesh_tool_calls_total` and
  `toolmesh_tool_call_duration_seconds`. The backend was taken from the
  tool name up to the first underscore, so `web_search_query` was recorded
  as backend `web`, tool `search_query`, and telemetry counted the call for
  a backend `web` or not at all. Dashboards and alerts that select such a
  backend by the shortened `backend` label need its full name now. Tools no
  backend claims are counted under backend `unknown` with their full name.
- The preflight of `tell_me_my_rights` (`tools: [...]`) reports the built-in
  tools ToolMesh lists, such as `execute_code`, `discover_tools` and
  `upload_file`, as `allowed`. It used to call them `denied` because no
  backend has them, so an agent that checked its rights first, as the tool
  recommends, gave up on tools it could call. A name that is not a tool the
  caller can see or get a kit for now has the reason `unknown tool: ...`
  instead of the wording of a denial; a tool the caller may not see still
  reads the same as a name no tool has.
- The warnings `response transformation error`, `pagination error, returning
  partial results` and `file broker upload failed, falling back to disk`
  name the backend and the tool they concern. Before, a failing `transform`
  of a DADL could only be traced back to its tool through the surrounding
  log lines.

## [0.5.0] - 2026-10-23

**Behavior change:** authorization is on by default. ToolMesh runs OpenFGA
inside its own process (`TOOLMESH_AUTHZ_MODE=embedded`, the new default),
keeps its data in `authz.db` in the data directory and checks every tool call;
no OpenFGA service is needed. On a fresh installation the owner
(`TOOLMESH_AUTH_USER`) and the role `admin` may call every tool (preset
`single-user`); when `users.yaml` or `apikeys.yaml` exists, plan `pro` may
call every tool and plan `free` every tool classified `read` as well (preset
`team`). Any other caller gets nothing until a grant names it, and tool
listings show each caller only what it may call. With the defaults of the
single password or API key (user `owner`, plan `pro`, role `admin`) nothing
changes. An installation that ran without authorization is recognized on the
first start of this version while `TOOLMESH_AUTHZ_MODE` is not set, by
`OPENFGA_MODE=bypass` or by files an earlier run left in the data directory,
and keeps every tool open to every authenticated caller (preset `open`),
reported at every start until a preset or grants are chosen. To begin with
the defaults above instead, set `TOOLMESH_AUTHZ_MODE=embedded` or
`TOOLMESH_AUTHZ_PRESET` before that first start. `OPENFGA_MODE=restrict`
keeps working as `TOOLMESH_AUTHZ_MODE=external`. The data directory must be
writable; it is in the shipped `docker-compose.yml`, which no longer sets
`OPENFGA_MODE`.

**Behavior change:** a server without any credential configured (no
`TOOLMESH_AUTH_PASSWORD`, `TOOLMESH_API_KEY`, `users.yaml` or `apikeys.yaml`)
rejects every request to `/mcp`, `/files/upload` and `DELETE /blobs/…` with
`401`, as the documentation said. Up to 0.4.1 it served them
anonymously, `tools/list` and `execute_code` included. An installation that
relied on the open endpoint has to set `TOOLMESH_API_KEY` or
`TOOLMESH_AUTH_PASSWORD`.

**Behavior change:** the password login at `/authorize` answers differently in
four cases. A wrong password re-renders the login form with `401` instead of
`200`. A login refused by the new failed-login limits gets `429` with
`Retry-After`. A request naming an unregistered client or redirect URI is
rejected with `400` before the password is looked at; it used to get the login
form back when the password was wrong. And where no password is configured
(neither `TOOLMESH_AUTH_PASSWORD` nor `users.yaml`), `/authorize` answers `403`
(`access_denied`) instead of showing a login form. A reverse proxy in front of
ToolMesh should pass `401`, `403` and `429` bodies on `/authorize` through
unchanged. In
`toolmesh_logins_total`, the `failure` series for `oauth_bearer` and `api_key`
never moved before and now count rejected bearer credentials — expect a small
baseline from clients presenting an access token that has just expired — and
there is a new `method="password"`.

**Behavior change:** `/mcp` answers a request without a valid credential with
`401` and a `WWW-Authenticate: Bearer` challenge instead of `200`; the
JSON-RPC error in the body is unchanged. MCP clients (Claude Code, Claude
Desktop and claude.ai connectors, `mcp-remote`, the MCP TypeScript SDK) act
on that status to start the OAuth flow or to refresh an expired token; none
of them relies on the `200`. A reverse proxy in front of ToolMesh must pass
the `401` and the `WWW-Authenticate` header on `/mcp` through unchanged, and
monitoring that treats every `4xx` on `/mcp` as an error will now see the
requests that used to hide behind a `200`. A request whose credential could
not be checked at that moment is answered `503` with `Retry-After` on `/mcp`,
`/authorize`, `/files/upload` and `DELETE /blobs/…`. `toolmesh_logins_total`
has a new `method="anonymous"`; a failure ratio computed over all methods
now includes requests that carry no credential at all (see `docs/metrics.md`
for a query that leaves them out).

**Behavior change:** telemetry reports carry a site ID, a persistent
identifier of the installation. It is a random UUIDv7, which includes the time
it was created; ToolMesh creates it on the first start with telemetry enabled
and keeps it as `site_id` in `toolmesh.json` in the data directory. Nothing in
it is derived from the host, the configuration or the operator, but it links
the reports of one installation over time: the statistics now count
installations rather than source IP addresses, and they are no longer
anonymous in the strict sense. With `DO_NOT_SEND_ANONYMOUS_STATISTICS=yes` no
site ID is created and nothing is sent; an ID created earlier stays in the
file until it is removed. To discard it, stop ToolMesh and remove `site_id`
from `toolmesh.json`; the next start with telemetry enabled creates a new one.
Without a persistent data directory every start reports a new site ID. See
the [configuration reference](https://www.toolmesh.io/en/configuration/).

### Added

- Embedded authorization: OpenFGA as a library on a SQLite datastore, with
  store and model created on first start and the model written again when a
  new version changes it. Grants come from a preset (`TOOLMESH_AUTHZ_PRESET`:
  `single-user`, `team`, `open`) or from `config/authz.yaml`
  (`TOOLMESH_AUTHZ_CONFIG`, example in `config/authz.yaml.example`), which is
  applied again within seconds of every change. A grant names a user, role,
  plan, company or everyone and allows all tools, the tools of a backend, the
  tools of a DADL access class, or single tools. Denies in the same file
  block any of these for a subject and win over every grant. Roles, plans
  and companies stay where they are configured today (`users.yaml`,
  `apikeys.yaml`, `TOOLMESH_AUTH_*`). See `docs/configuration.md`,
  "Authorization".
- `TOOLMESH_AUTHZ_MODE=disabled` as the only way to switch authorization off.
  It is reported in the security-posture summary and recorded in the audit
  trail (status `authz_disabled`).
- Kits in `config/authz.yaml` (`kits:`): named bundles of tools a caller is
  granted as a whole and for a limited time, with a description, an optional
  warning, scopes such as `graylog:read`, single tools and a default and
  maximum duration. Discovery lists the tools a kit covers, marked
  `grant_required`, and a denied call names the kits that would allow it
  and with which it also passes the pre-execution gate (audit metadata
  `remedy_kits`). See `docs/configuration.md`, "Kits".
- Granting kits: a caller asks with the meta-tool `request_grant` (kit,
  reason, optional duration) and gets a short request id. Approvers listed in
  `config/authz.yaml` (`approvers:`, name and SHA-256 of a key of their own)
  approve, shorten, deny or revoke on the approver API `/grants`; MCP
  credentials do not work there. A grant holds for the requesting user as the
  caller it connected as, until it expires; every check passes the granted
  kits to the authorization engine. Requests and grants live in Redis when it
  is connected, otherwise in process memory. Every step is audited, and
  `tell_me_my_rights` lists the caller's grants and pending requests. An
  approver whose key is also an MCP credential (`TOOLMESH_API_KEY`,
  `TOOLMESH_AUTH_PASSWORD`, a `key_sha256` in `apikeys.yaml`) is refused, and
  a kit without `ttl_max` may not have a `ttl_default` above 24 hours. See
  `docs/configuration.md`, "Granting kits".
- A kit a caller holds replaces the pre-execution gate for the tools it
  covers (a kit granted in part only through its granted entries): ToolMesh
  skips every pre-execution policy except those that declare
  `// toolmesh: enforce-with-kit` in their header comment, so the approver's
  decision stands. Denies in `config/authz.yaml` still win over a kit, and
  the post-execution gate runs in full. The start log shows
  `pre_gate_with_kit=enforced` or `skipped` for each loaded policy; a call in
  which a kit replaced the gate is logged (`kit replaces the pre-execution
  gate`) and its audit entry carries `kit_applied` and `gate_skipped`. A
  call the gate refuses is answered, as an authorization denial is, with the
  kits that would lift the refusal (`remedy_kits`); where kits exist and none
  lifts it, the answer says so. Policies see `ctx.kits` and
  `ctx.kitCovered`. Mark parameter filters and other conditions that must
  hold for kit holders with the directive. See `docs/configuration.md`,
  "Gate Policies".
- Approvers can be limited to kits: `kits: [...]` on an approver in
  `config/authz.yaml` names the kits it may approve (every kit without it;
  the names must be kits the file defines). An approval of another kit is
  refused, with `403` on the approver API, and audited; the approval page
  offers only approvers who may approve the request's kit. Denying and
  revoking stay open to every approver.
- Approval page `/approve/<id>`: an approver with a signing address
  (`approvers:` → `address`, a P2WPKH `bc1q…` address) approves a request by
  signing a statement ToolMesh writes for it (BIP-322), in the page with the
  private key, which never leaves the browser, or in a wallet. The page shows
  the kit's entries grouped by what they allow, with how many tools each
  covers and how many are new to the caller (a tool a policy refuses counts
  as new for the kit that lifts the refusal), and the approver can untick
  entries and shorten the duration; the grant then covers exactly the signed
  entries. `request_grant` answers with the link (when `TOOLMESH_ISSUER` is
  set) and a fingerprint of the request; messengers get a link preview without
  the requester's text. The page is part of the binary, with a strict Content
  Security Policy, and offers making a signing key at `/approve/`. Approvals
  record the address, signature and statement in the audit trail; refused
  signatures are limited per request and source address (`429` with
  `Retry-After`), in counters apart from the login limits. The
  approver API grants part of a kit too (`grants`, `tools` in the approve
  body). See `docs/configuration.md`, "Approval page".
- `execute_code` scripts can call `toolmesh.request_grant({...})` and
  `toolmesh.tell_me_my_rights({...})`. A client that keeps the tool list it
  got before kits were defined reaches `request_grant` there.
- Meta-tool `tell_me_my_rights`: what the caller may do, per backend, for one
  backend, or as a preflight over the tools a task needs, with the smallest
  set of kits that covers what is missing. The verdicts take the
  pre-execution gate policies into account: a tool a policy refuses the
  caller is `escalatable` through the kits that would lift the refusal, or
  `denied`, with a reason that names the policy. Policies see
  `ctx.preflight` in such a run, which has no parameters and is not recorded
  for rate limiting; discovery does not ask the policies. Information only;
  every call is audited. See `docs/configuration.md`, "Asking what a caller
  may do".
- Example policy `config/policies/examples/prod-access-by-caller-class.js`:
  a pre-execution gate that lets a call through only when the caller's class
  (`caller-classes.yaml`) may use the tool's DADL `access` class, and denies
  unknown classes and unclassified tools with a reason naming tool and class.

### Changed

- The `log` audit store (`AUDIT_STORE=log`, the default) writes an entry's
  metadata as a `metadata` object in the audit line, as the `sqlite` store
  already stored it. For kit grants it holds the approver, the grant id and
  the kit, and for a request the reason and the duration asked for; calls
  record the kits they held (`held_kits`), denials the kits that would have
  allowed them (`remedy_kits`). A log pipeline that maps the audit fields
  sees this one new field.
- `discover_tools` and `toolmesh.describe()` show the DADL `access` field for
  tools of named backends. The composite backend dropped it on the listing
  path, so only the gate and the audit trail saw it.
- Shipped example policies: `default.js`, `github-branch-protection.js` and
  `shelly_write_protection.js` declare `// toolmesh: enforce-with-kit`, and
  `caller_block.js` runs in the pre-execution phase only, so that a kit
  holder's call is not refused after the backend ran.
- Building ToolMesh requires Go 1.26 (was 1.25, which no longer receives
  security fixes); the Docker image is built with `golang:1.26-alpine`. The
  embedded OpenFGA is v1.22.0.

### Deprecated

- `OPENFGA_MODE`. Read only while `TOOLMESH_AUTHZ_MODE` is not set: `restrict`
  selects `external`, `bypass` selects `embedded`. A warning is logged while
  it is set.

### Fixed

- Telemetry reports of installations with more than 50 distinct DADL files
  are accepted now. The collector takes at most 50 entries per request and
  rejected such a report as a whole, so these installations sent no
  telemetry. ToolMesh now splits the report into requests of at most 50
  entries. A rejected report kept its counters, so the calls counted in the
  meantime go out with the next report.

### Security

- Failed password logins are now limited: per account from one client address
  (default 5), per account across all addresses (20), and per client address
  across all accounts (50), each within 15 minutes
  (`TOOLMESH_LOGIN_MAX_FAILURES_PER_USER_IP`, `…_PER_USER`, `…_PER_IP`,
  `TOOLMESH_LOGIN_FAILURE_WINDOW`). Until now the login could be tried without
  bound. Counters are kept in Redis when it is connected and in process memory
  otherwise; a Redis error falls back to process memory with a warning instead
  of lifting the limits. A limit set to `0` is reported in the startup
  security-posture summary. See `docs/configuration.md`, "Login Throttling".
- The OAuth client and its redirect URI are validated before the password, so
  the password check is no longer reachable without a registered client.
- An unknown username now costs the same bcrypt comparison as a wrong password
  and is locked out the same way, so neither response time nor lockout shows
  which usernames exist.
- Every failed login is logged at `WARN` (`login failed`, with the submitted
  username, the client address and a reason; never the password) and counted
  in `toolmesh_logins_total{method="password",result="failure"}`. A rejected
  bearer credential is logged and counted once, as an `oauth_bearer` or an
  `api_key` failure.
- Password login is refused when no password is configured (neither
  `TOOLMESH_AUTH_PASSWORD` nor `users.yaml`); until now such a deployment
  accepted an empty password. On such a deployment
  authorization codes are not exchanged and access and refresh tokens are not
  honored either, including ones still in the token store from an earlier
  configuration. The single-password comparison no longer depends on the
  length of the configured password.
- A bearer credential is no longer compared with bcrypt against every entry
  of `apikeys.yaml` before anything else is tried. Until now any request with
  an `Authorization: Bearer` header, valid or not, cost one bcrypt comparison
  per configured key, so a few dozen requests per second from anyone were
  enough to keep every core busy, and every request with an access token paid
  the same. API keys are now found through an index over SHA-256 digests, and
  access tokens are looked up before any bcrypt comparison. An entry can name
  its key as `key_sha256`, which is indexed when the file is loaded. Existing
  files with only a bcrypt `key_hash` keep working unchanged: such an entry
  joins the index the first time its key is used after startup, and until
  then it is the only kind a comparison is still spent on. Requests that
  need such a comparison are admitted one at a time, so they use at most one
  core and cannot keep password logins waiting. ToolMesh logs a warning at
  startup while a file has such entries. See `docs/configuration.md`,
  "API Keys".
- The number of bcrypt comparisons running at the same time is bounded for
  the whole process (`TOOLMESH_BCRYPT_MAX_CONCURRENT`, default: half of the
  available CPUs, at least one). The bound covers password logins, including
  the comparison an unknown username costs, and the remaining comparisons
  for API keys. A request that cannot get a comparison in time is answered
  `503` with `Retry-After`; it is not a failed login and does not count
  against the failed-login limits.
- `/mcp` answers `401` with `WWW-Authenticate: Bearer` and the
  `resource_metadata` of the endpoint, as the MCP authorization specification
  requires, and serves that metadata at
  `/.well-known/oauth-protected-resource/mcp`. A rejected bearer credential
  gets `error="invalid_token"`. Origins in `TOOLMESH_CORS_ORIGINS` are
  allowed to read the header. The challenge is built from `TOOLMESH_ISSUER`;
  ToolMesh warns at startup while that is still the placeholder from
  `.env.example`.
- The single `TOOLMESH_API_KEY` is compared in constant time independent of
  its length; the comparison used to return early when the lengths differed.
- Requests to `/mcp` that are turned away are logged at `INFO` (`mcp request
  rejected: unauthorized`, with the client address and whether a credential
  was presented) instead of `DEBUG`, and requests without any credential are
  counted in `toolmesh_logins_total{method="anonymous"}`.
- A failure of the token store is answered `503` instead of being reported
  to the client as an invalid credential, and an API key is accepted without
  the token store being asked.
- A server without any credential configured (no `TOOLMESH_AUTH_PASSWORD`,
  `TOOLMESH_API_KEY`, `users.yaml` or `apikeys.yaml`) rejects every request
  to `/mcp`, `/files/upload` and `DELETE /blobs/…` with `401`, as documented.
  Until now it served them anonymously, `tools/list` and `execute_code`
  included.

## [0.4.1] - 2026-09-24

**Behavior change:** two checks that 0.4.0 did not perform now reject calls it
let through. A tool call whose arguments disagree with the tool's DADL
declaration — an argument the tool does not declare, or a missing required
parameter — is refused with `[invalid_input] HTTP 400` before any request is
built; 0.4.0 dropped the undeclared argument and sent the call anyway. A
request body larger than the tool's declared `max_body_size` is refused; 0.4.0
ignored the key and applied only the global 100 MiB ceiling. A DADL whose
`max_body_size` cannot be parsed now fails the backend at load instead of being
ignored. No configuration change is needed: a call that was doing what its
caller asked is unaffected, and the shipped DADL corpus was checked before
either change landed. Operators running their own DADLs or composites should
expect a call that used to succeed with a silently dropped argument to fail
now; the error names the argument and the declared parameter set.

### Added

- `max_body_size` (DADL spec §6) is now enforced. The key has been in the spec
  and in the canonical JSON Schema since v0.2 and 42 tools across the shipped
  DADL corpus declare one, but the runtime never read it: every load warned
  `unknown key "max_body_size" … ignored` and every upload ran against the
  global ceiling instead. A tool declaring `5MB` was not capped at 5MB, and one
  declaring `100MB` was not granted 100MB either.
  The declared size now bounds the request body on every path that carries
  one — a fetched `file_url`, a `tm-blob://` handle, a local `file` parameter,
  a multipart body (each part as it is read *and* the assembled whole, since
  parts individually under the limit can exceed it together), and plain JSON or
  form-encoded bodies. A source that declares an oversized `Content-Length` is
  refused before the fetch runs; one that under-reports it is cut off mid-stream
  rather than truncated silently.
  Sizes are written as `50MB`, `128 KiB`, `1.5GB`, or a bare byte count, with
  `KB`/`MB`/`GB` read as 1024-based so a declared `100MB` lands exactly on the
  runtime's 100 MiB ceiling instead of 4.8% under it. A value that cannot be
  parsed fails the backend at load rather than being ignored — every available
  fallback is a *wider* cap than the author wrote, so a typo would quietly lift
  the limit it was meant to impose. A value above the runtime ceiling is
  clamped to it and the clamp is logged: a DADL, which may come from a public
  registry, narrows what this process will buffer but never widens it.
  This also closes a gap in the legacy `file` parameter, which buffered a local
  file into the multipart writer with no size check of its own.
- `lint-dadl` is now a gate rather than a composite scanner. It read every
  file's §15.3 findings and threw them away, and it skipped any file without
  composite code entirely — so an invented or misspelled key reached production
  as a startup log line and nothing ever failed over it. Five such keys were
  sitting in a live DADL directory when this landed
  (`next_link_header`, `total`, `current_page`, `total_pages`).
  It now reports parse failures, unimplemented keys, and composite violations
  for every file, and splits the §15.3 class in two using the canonical JSON
  Schema: a key the spec does **not** define is an error — invented, and
  nothing will ever honor it — while a key the spec **does** define is a
  warning, because the file is right and this build is behind. The two look
  identical in a runtime warning and call for opposite fixes; `max_body_size`
  spent months in the second bucket. `-warn` downgrades the whole class for a
  file targeting a newer spec version, and `-schema` overrides the schema path
  (without one, every unimplemented key stays an error — the fail-closed
  reading). Paths may now be directories, so it can be pointed at the DADL
  directory a deployment actually loads:
  `make lint-dadl DADL_DIR=/path/to/deployed/dadl`.
  CI runs it over this repository's own DADL files, which nothing checked
  before — registry CI covers only what is published to the registry, so a
  file living anywhere else had no gate at all.
- A browser that opens the MCP endpoint now gets a page explaining what the
  endpoint is, with the URL to copy into a connector and links to the setup
  docs, instead of the bare `Method not allowed` that reads like a broken
  service. The branch is taken only for `Accept: text/html`: an MCP client
  attempting a server-initiated SSE stream sends `text/event-stream` and still
  receives the 405 it always did, as do `curl` and anything else that sends
  `*/*` or no `Accept` header at all. The site root serves the same page rather
  than `404 page not found`; every other unmatched path still 404s. The page is
  unauthenticated by design — it carries no credentials, only the endpoint URL
  and whether authentication is required.
- `TOOLMESH_ROOT_REDIRECT` points `GET /` at an absolute http(s) URL instead of
  the built-in page, so a deployment whose documentation lives elsewhere — the
  public demo, an internal wiki — can send visitors straight there without that
  URL being compiled into the binary. The redirect is a 302 so it can be
  retargeted or cleared later without waiting out a browser cache, and it is
  bound to `/` alone: `/mcp` keeps serving the page, since a visitor who landed
  there needs the URL in front of them to copy. An invalid value fails startup
  rather than being ignored, which on a site root would look exactly like the
  page working as intended.

### Fixed

- A tool call is now checked against the tool's declared parameters (DADL spec
  §6.1) before the request is built, and rejected when they disagree. Both
  faults it catches used to pass unannounced: request building only ever reads
  the *declared* parameters, so an argument the tool does not declare was
  dropped on the floor, and a missing required one was simply absent from the
  request. The call still went out — meaning something other than what the
  caller wrote — and the reply looked like a genuine answer. A caller that
  guessed `range` for a parameter actually named `time_range` could not
  distinguish the result from an API that held no data for the window, which is
  exactly how one such call cost an afternoon of misdirected incident analysis.
  The rejection names the offending argument, the declared parameter it most
  resembles, and the full declared set with types and locations, so a caller
  that guessed recovers in one round trip instead of guessing again. It carries
  the §8.2 metadata of a 400 (`invalid_input`), the same as a 400 the API
  itself returned, and no backend request is made. Composites are checked on
  the same terms — both the call into the composite and every `api.*` child
  call it makes, the path where the missing-required gap was first noticed.
  A declared `default:` still satisfies `required` on its own, and an explicit
  `null` on an `in: body` parameter remains a value ("clear this field") rather
  than an omission. Tools sourced from upstream MCP servers are unaffected —
  their arguments are forwarded verbatim and validated at the far end.

  *Corrected after release (2026-10-02):* this entry originally said that
  composite JavaScript and Code Mode both branch on `e.code` / `e.http_status`.
  Only composites do. The two sandboxes report a failed call differently, for
  this rejection and for an error the API returned alike. Neither behavior
  changed in 0.4.1.

  In a composite, a failed `api.*` call throws, and the error carries `code`,
  `http_status`, `api_message`, and `provider_code` when the API supplied one:

  ```javascript
  // composite code
  try {
    return await api.search_messages({ range: "1h" }); // declared: time_range
  } catch (e) {
    if (e.code === "invalid_input") return { rejected: e.http_status }; // 400
    throw e;
  }
  ```

  In `execute_code`, a failed `toolmesh.*` call does not throw. The failure is
  the value the call resolves to, so a `catch` never sees it and a script that
  does not inspect that value carries on with it. A failed DADL tool resolves
  to the string `"Error: …"`, a call that could not be dispatched to
  `{ error, tool }`, and one the TypeScript-definition coercer rejected to
  `undefined`. None of them carries the §8.2 fields; those travel in the
  `execute_code` response, where the failed call's entry keeps its full
  `result` with `isError: true` and `metadata.error_code` /
  `metadata.statusCode`:

  ```javascript
  // execute_code
  const r = await toolmesh.logs_search_messages({ range: "1h" });
  if (typeof r === "string" && r.startsWith("Error: ")) {
    return { failed: r }; // 'Error: tool "search_messages": unknown parameter "range" …'
  }
  if (r && r.error) return { failed: r.error }; // dispatch failure
  return r.messages.length;
  ```

  The `Error: ` prefix is what the REST adapter writes, not a contract: an
  authorization denial or a gate rejection resolves to plain text without it.
  What covers every case is the failed call's entry in the response —
  `result.isError`, or `error` for a call that produced no result.
- The input schema advertised for a DADL tool or composite now carries
  `additionalProperties: false`. Advertising an open object while the runtime
  rejects undeclared arguments is the discrepancy that let a caller believe an
  extra argument had been accepted; a client that checks the schema now catches
  the mistake before the call is sent, and one that ignores it behaves as
  before.
- The TypeScript-definition coercer no longer strips an undeclared argument
  with only a server-side log line. It rebuilds the parameter map from the
  declared set, so a stripped argument could never have reached the tool; the
  call now fails with the declared parameter list instead of succeeding
  without the thing that was asked for.
- `docker-compose.yml` now sets `restart: unless-stopped` on `keydb`. It was
  the only service in the stack still on Docker's default policy (`no`), and
  `toolmesh` depends on a healthy KeyDB via `depends_on`, so after a KeyDB
  crash or a Docker daemon restart the whole stack stayed down.

## [0.4.0] - 2026-08-05

DADL v0.2 Core Runtime: the seven runtime features of the finalized
DADL spec v0.2, plus the transport, discovery, and file-handling work
accumulated since 0.3.0.

### Fixed

- A backend's `hint:` (backends.yaml) is now honored for `transport: rest`.
  It was only ever read for MCP backends, so a hint configured on a REST
  backend was silently dropped — it reached neither the catalog blurb nor
  anything else. As a consequence the first-use notice was delivering the
  DADL's `backend.description` instead of the operator's hint, announcing what
  an API is to a caller who had just chosen a tool from it. `BackendInfo` now
  keeps the two apart: `Description` (what the backend is, from the API
  definition) drives the `execute_code` catalog line as before, while `Hint`
  (what the operator wants known here) drives the first-use notice and nothing
  else. Backends without a configured hint now stay silent.
- `discover_tools` now matches its `pattern` against the tool name it actually
  prints, not just the canonical one. Results render names in JavaScript form
  (`tabula-wiki_read_page` prints as `tabula_wiki_read_page`), so copying a name
  from a result into the next pattern returned nothing — for every backend whose
  name contains a character that is not a JavaScript identifier. Both spellings
  now match.
- Long-running tool calls no longer abort with "The connector's server isn't
  responding." A `tools/call` is now delivered over an MCP Streamable HTTP SSE
  stream when the client accepts one, with a keepalive comment emitted every
  10s while the backend works, so the client's idle timer cannot fire mid-call
  (slow reasoning models, committees, batch evals inside `execute_code`). The
  per-request write deadline is also lifted for tool calls, so the executor and
  `execute_code` timeouts — not the HTTP server's 60s `WriteTimeout` — are the
  real bound. Because the result is streamed the moment the call returns,
  partial `execute_code` results that the buffered path lost when the client
  gave up early are now delivered. Tool-call timeouts surface a specific
  message ("Tool call timed out before the backend responded") instead of a
  generic "Internal error".

### Added

- DADL v0.2 `requires` gate: a file's `requires` block (`toolmesh` semver
  range, `features` list) is enforced fail-closed at load time; unknown keys
  are collected into per-file warnings (warn-and-ignore, deduplicated) instead
  of vanishing silently. Implemented feature identifiers: `refresh_token`,
  `composites`, `file_url`, `redact`, `semantic_errors`, `idempotency`,
  `jwt_bearer`, `authorization_code`, `returns`, `deprecation`.
- `response.redact` (spec §9.3): declared JSONPaths are masked with
  `[REDACTED]` after the transform pipeline and before any caller-visible
  output, merging additively across defaults and tool level. The JSONPath
  engine now implements the full §9.4 dialect including the wildcard selector;
  descendant segments (`$..`) are rejected instead of silently misread.
- Semantic error codes (spec §8.2): failed calls carry a stable code from
  `errors.map` or the well-known default table, the raw HTTP status, the
  extracted message, and the provider's own code via the previously inert
  `errors.code_path`. Composite `api.*` failures throw errors composite code
  can branch on (`e.code`, `e.http_status`, `e.provider_code`).
- Idempotency keys (spec §6.6): tools declaring `idempotency` get a `uuid_v4`
  key generated before the first attempt and replayed on every retry of the
  same logical call; distinct calls and pagination pages get distinct keys.
- OAuth2 `jwt_bearer` (RFC 7523 service accounts, RS256-signed with the
  standard library) and `authorization_code` (runtime renewal identical to
  `refresh_token`; consent configuration declared for the setup tooling).
- `returns`, `deprecated`, and `replaced_by` (spec §6.5/§6.7): typed results
  and deprecation markers flow into generated TypeScript and into the live
  tool descriptors — descriptions lead with `DEPRECATED … use X instead` and
  trail with `Returns: <type>`.
- `auth.type: api_key` is accepted as an alias for `apikey` (spec §15.4).
- A backend's `hint:` (backends.yaml) is now delivered with the first tool call
  each caller makes into that backend, in addition to the `execute_code` tool
  description. That description carries every backend's hint at once, so on a
  large mesh it grows long enough for clients to truncate it and the hints past
  the cut are never seen. Attaching the hint to the call delivers it in full, at
  the moment it is relevant, to whoever is actually using the backend. On a
  direct call the note arrives as its own content block ahead of the payload;
  inside `execute_code` it rides beside the result as `notice` (never merged
  into it — the script consumes the result as data). Delivery is per caller and
  best-effort: a missed or repeated note costs a few tokens and nothing else.
- `execute_code`'s wall-clock budget is configurable via `TOOLMESH_CODE_TIMEOUT`
  (seconds, default 120), so an orchestration of several slow backend calls is
  not capped below the backends' own timeouts.
- `include_tools` backends.yaml option restricts a backend's exposed surface to
  exactly the named tools/composites — everything else disappears from
  `discover_tools`, `execute_code`, and direct calls. Lets a broad shared DADL
  (e.g. `openai.dadl`) be pointed at a chat-only endpoint (Ollama, vLLM) while
  advertising only chat/embeddings, keeping the catalog small and preventing the
  LLM from picking an unimplemented endpoint. Honored for every transport: MCP
  backends (`http`, `stdio`) apply the allow-list to the upstream `tools/list`
  result and enforce it again on execution, so an MCP server's housekeeping
  tools can be kept off the agent's surface. Entries that match no upstream
  tool, and `expose_tools` entries the allow-list excludes, are reported in the
  log on connect.
- Progressive discovery for large tool catalogs. `discover_tools` now
  auto-scales its output with the number of matches (≤25 full TypeScript
  signatures, ≤250 one-line summaries, ≤2000 names only, above that a
  per-backend overview), supports BM25-ranked free-text search via the new
  `query` parameter (top 25 by default), accepts explicit `detail` and
  `limit` overrides, always appends a matched/shown footer with refine
  hints, and hard-caps every response at 50 KB. Previously a broad pattern
  like `netbox` returned ~320 KB of full declarations on a large instance.
- In-sandbox discovery for Code Mode: `toolmesh.discover("<free text>",
  limit?)` returns ranked `{name, description, backend}` matches and
  `toolmesh.describe("<tool_name>")` returns the full parameter schema —
  both run locally against the descriptor index, do not count toward the
  per-execution tool-call budget, and respect per-user authorization.
- New dependency-free `internal/toolindex` package: in-memory BM25 index
  over tool names, descriptions, and parameter names.
- DADL spec §6.2 file handling in the REST transport. Parameters declared
  `type: file_url, in: body` are fetched from the caller-provided URL
  (`http`/`https`, or `file` inside the allowed upload directory) and sent to
  the backend as the raw streamed request body — or as a multipart/form-data
  file part when the tool declares `content_type: multipart/form-data`
  (e.g. DeepL document upload). Tools declaring `response: {type: file_url,
  ttl: ...}` store binary responses in the file broker / blob store and
  return a download URL honoring the per-tool TTL, instead of inlining raw
  bytes as text. File fetches use a dedicated HTTP client that never carries
  the backend's cookies, credentials, or relaxed TLS settings, and are
  capped at 100 MB.
- File broker ingest and `tm-blob://` handles (spec §6.2.3/§6.2.4), so binary
  content never has to travel through the model context. `POST /files/upload`
  now serves the broker endpoint the built-in `FileBrokerClient` always
  expected, guarded by MCP authentication, and the new `upload_file` built-in
  fetches a public URL server-side (SSRF-safe) and returns a handle. A handle
  resolves straight from the store in `file_url` parameters — no HTTP hop —
  and any other string parameter whose whole value is a handle carrying an
  explicit `#base64`, `#dataurl`, or `#url` fragment is materialized
  server-side before egress, at any nesting depth; malformed or unknown
  handles fail the call. Inline forms are capped at 10 MB, `#url` streams.
  Substitution sits in the REST adapter, so direct calls and `execute_code`
  behave identically. `GET`/`HEAD` on `/blobs/{id}` stay capability-based —
  the unguessable ID plus the TTL — so a download URL can be handed to a
  backend without sharing credentials, while `DELETE` is destructive and
  requires MCP authentication. The blob metadata index is still in memory: a
  restart drops the handles.

### Changed (BREAKING)

- Retry safety (spec §8, normative): automatic retries now require an
  idempotent method (`GET`/`HEAD`/`PUT`/`DELETE`), a declared `idempotency`
  block, or `retry_unsafe: true`. A `POST`/`PATCH` with none of these fails on
  the first retryable error instead of being retried — re-execution could
  duplicate the write. The error text names both remedies. Write tools
  inheriting a default `retry_on` list stop auto-retrying until their DADL
  opts in deliberately.
- Behavior-determining enum values are now rejected fail-closed at load time
  (spec §15.3): unknown values of `auth.flow`, `pagination.strategy`,
  `pagination.behavior` (only `auto`/`expose`), `response.stream_handling`
  (only `collect`/`skip`), and `idempotency.generate` refuse the file instead
  of being silently ignored. DADLs carrying informal values (e.g.
  `behavior: manual`) must be corrected before upgrading.
- A DADL whose `requires` block names a capability this build does not
  implement (e.g. `refresh_token_rotation`) is refused at load time with a
  message naming the missing capability — by design, fail-closed.
- `backends.yaml` is now parsed strictly: a key that no backend field claims
  aborts startup with the offending line instead of being silently dropped.
  Lenient parsing let a misspelled or invented option (e.g. `tools_filter`)
  vanish without a trace, leaving an operator convinced a restriction was in
  force while the backend exposed its full tool surface. Operators must remove
  or correct unknown keys before upgrading; a hot-reload that hits one keeps
  the previous backends running and logs the error rather than taking the
  server down. Empty or fully commented-out files still mean "no backends".
- The `list_tools` MCP meta-tool was renamed to `discover_tools`. There is no
  backwards-compatible alias — clients that hard-code the old name must be
  updated. The rename is harness-stable: clients that sort tool listings
  alphabetically now show `discover_tools` before `execute_code`, matching the
  intended discover-then-execute workflow. Affected: tool name, the `tool`
  label on `toolmesh_tool_calls_total` / `toolmesh_tool_call_duration_seconds`,
  and the structured-log message key when discovery is invoked.
- The `discover_tools` description shrank from a few thousand tokens (it
  duplicated the per-backend hint block) to under 100 tokens. The hint block
  remains on `execute_code`, which is the tool LLMs reach for when they want
  the discovery surface in front of them.
- Backend instances that share a DADL spec are now collapsed into a single
  hint line in the `execute_code` description (e.g.
  `dokuwiki-prod, dokuwiki-staging: DokuWiki JSON-RPC API` instead of two
  identical lines). Native backends without a DADL spec continue to render
  individually.
- `execute_code` no longer echoes every tool call's full result beside the
  script's return value. When the script returns a value, successful call
  entries are compacted to `{tool, status, resultBytes}`: the return value is
  the script's own projection of the data it fetched, so the full echo
  transported the same payload twice and defeated Code Mode's token economy —
  a script returning a two-field summary of a transaction list still produced
  a 144 KB response. Entries carrying an error keep their full content (both
  dispatch failures and tool-level `isError` results), because re-running a
  side-effectful call to recover the diagnostic is exactly what this avoids,
  and scripts without a return value are unchanged, since there the trace is
  the result. A caller that parses the per-call `result` must read the return
  value instead, or set the new `include_results: true` to restore the full
  echo.

### Security

- Sandbox lockdown: the goja `LockdownRuntime` now clears the `constructor`
  reference on the intrinsic prototypes before the `eval`/`Function` stubs are
  installed. The previous order left `Function.prototype` shadowed, so the
  prototype-chain route to the Function constructor
  (`(function(){}).constructor('code')()`) stayed reachable in the composite,
  code-mode, unit, and gate runtimes.
- Static scanner: `ScanCode` now flags blocklisted property names in member
  access — both dot (`obj.constructor`) and string-literal bracket
  (`obj["constructor"]`) forms — not only bare identifiers.
- Composite child calls (`api.*`) are now authorized and pre-gated with the
  same OpenFGA check and pre-execution gate as a direct call to the same tool,
  fail-closed. Previously a composite could invoke a sibling tool the caller
  was not authorized for or that a gate policy would have blocked.
- `LOG_LEVEL` now defaults to `info` instead of `debug`. Debug-level logging
  intentionally includes full request URLs (which contain query-string API
  keys for `auth.inject_into: query` backends), so it is no longer the default.
- Caller-supplied `file_url` fetches are now governed by a dedicated
  `allow_private_file_url` option (default `false`) instead of inheriting the
  admin `allow_private_url` flag, plus an optional `file_url_allowed_hosts`
  allowlist. This closes an SSRF path to internal/metadata endpoints from the
  default configuration. `IsPrivateIP` also now rejects the unspecified address
  (`0.0.0.0`/`::`), and failed fetches no longer echo the upstream response
  body.
- goja runtimes get a soft heap limit via `TOOLMESH_MEM_LIMIT_BYTES` /
  `GOMEMLIMIT` plus a per-runtime call-stack cap, and `docker-compose.yml` sets
  `mem_limit` + `restart`, so a runaway sandbox allocation is contained to a
  restartable container instead of OOM-killing the host.
- `.mcpregistry_*` publisher credential files are now git-ignored and a
  `gitleaks` job runs in CI.

## [0.1.3] - 2026-04-06

### Added

- Anonymous, opt-out telemetry: aggregated DADL usage statistics
  (content hash, call/error counts, MCP server count, version) sent
  to `tmc.dunkel.cloud` every 24 hours. Opt out via
  `DO_NOT_SEND_ANONYMOUS_STATISTICS=yes`. No individual data collected.
- SHA-256 `ContentHash` computed on DADL parse for telemetry
  identification.
- Telemetry state persisted to `toolmesh.json` across restarts;
  overdue sends triggered immediately on startup.

## [0.1.2] - 2026-04-05

### Security

- SSRF hardening: REST `base_url` and redirects validated against
  private/loopback/link-local/metadata ranges at both config load and
  connection time; DNS resolution fails closed.
- Sandbox scanner now walks class bodies, static blocks, and tagged
  template literals.
- OAuth 2.1: `client_id` verified in authorization_code and
  refresh_token grants.
- New `SecurityHeaders` and `PanicRecovery` HTTP middleware; `/mcp`
  enforces JSON content-type and a 10 MB body cap; `clientIP` uses
  rightmost-non-private X-Forwarded-For.
- CORS wildcard matching requires a proper subdomain boundary; blob
  store files written with 0600 and path traversal blocked.
- DADL jq transforms capped at 100k results / 10 MB output; error
  messages truncated at 1 KB.
- Sensitive parameters redacted in debug logs, not only audit records.

### Tests

- `go test -cover ./...` restored from 51.2% to 80.0% with 48 new
  unit-test files. See the v0.1.2 release notes for per-package
  numbers.

## [0.1.1] - 2026-04-04

### Security

- Composite/code-mode sandbox: `Function.prototype.constructor` frozen
  to block prototype-chain bypasses; scanner blocklist extended
  (`constructor`, `__proto__`, `Reflect`, …); `execute_code` runs
  through the same static analysis.
- OAuth 2.1: PKCE (S256) mandatory on all `/authorize` requests;
  `redirect_uri` validated on GET flow; DCR rejects non-HTTPS redirect
  URIs.
- Gate policy VM runs with a 5s timeout under `LockdownRuntime`;
  `RateLimiter.Check` separated from `Record` so policies cannot
  inflate counters.
- `list_tools` results filtered through the OpenFGA authorizer.
- Sensitive params redacted before audit persistence; credential env
  var names no longer leaked in error messages.
- Initial SSRF validation for DADL `base_url`.

### Changed

- REST HTTP client split into default (30s) and streaming (10min)
  variants; per-backend `timeout` / `streaming_timeout` options in
  `backends.yaml`.
- Missing `CREDENTIAL_*` env vars now silently skip the auth header
  instead of aborting, enabling optional-auth APIs (e.g. Semantic
  Scholar).

### Fixed

- PR container images tagged `pr-<N>` are correctly deleted on PR
  close.

## [0.1.0] - 2026-04-02

Initial release.

### Added

#### MCP Server

- Streamable HTTP transports
- Multi-backend aggregation with automatic tool prefixing (`backend_toolname`)
- Fail-closed execution pipeline: AuthZ → Credentials → Gate (pre) → Backend → Gate (post) → Audit
- Configurable timeouts for MCP communication and tool execution
- CORS origin control

#### Code Mode

- `list_tools` and `execute_code` meta-tools for LLM-driven orchestration
- LLMs write JavaScript instead of constructing JSON tool calls
- AST-parsed tool call extraction from code blocks

#### Backend Adapters

- **MCP adapter** — connect to any MCP server via HTTP or STDIO
- **REST adapter (DADL)** — declarative API definitions in YAML
- **Echo adapter** — built-in test backend
- **Composite tool engine** — server-side multi-endpoint orchestration with TypeScript, max 50 API calls per execution

#### DADL (Dunkel API Definition Language)

- YAML-based API descriptions with per-tool definitions
- Authentication strategies: Bearer, OAuth2, Session, API key
- Automatic pagination: cursor, offset, page, and link_header strategies
- Response transformation with JSONPath extraction and jq filters
- Error handling with configurable retry (exponential backoff)
- Per-tool access classification (`read`, `write`, `admin`, `dangerous`, custom)
- File handling with built-in file broker (upload/download)
- Form-encoded body serialization
- `lint-dadl` CLI for security linting of DADL files

#### Pre-built DADL Integrations

- GitHub API
- GitLab API
- Vikunja (task management)
- Shelly Cloud (IoT device control)
- DokuWiki

#### Authentication

- OAuth 2.1 with PKCE S256
- Dynamic Client Registration (DCR) with rate limiting (5/hour per IP)
- API key authentication with bcrypt hashing
- Single-user mode with password/API key fallback
- Redis-persisted OAuth state (survives container restarts)
- Multi-user support via `users.yaml` and `apikeys.yaml`

#### Authorization

- OpenFGA integration with User → Plan → Tool relationship model
- Bypass and restrict modes for development vs. production
- `tm-bootstrap` CLI for OpenFGA store setup and password hashing
- Caller-origin integration (CallerClass-aware policies)

#### Credential Store

- Runtime injection via `CREDENTIAL_*` environment variables
- Secrets never exposed in prompts or tool definitions
- Registry-based extension model (inspired by Go `database/sql` drivers)

#### Output Gate

- Pre- and post-execution JavaScript policies via goja engine
- Seven example policies included: default passthrough, PII protection, role-based field filtering, caller blocking, caller-class enforcement, GitHub branch protection, Shelly write protection

#### Audit

- Pluggable audit stores: slog (write-only) and SQLite (queryable)
- Configurable retention (default: 90 days for SQLite)
- Every tool call logged structurally with trace ID

#### Security

- CallerID spoofing prevention via DCR `client_name`
- Caller-origin tracking (CallerID, CallerName, CallerClass) with `caller-classes.yaml`
- PII filtering with role-based field filtering
- Input validation and sanitization for all tool parameters
- Credential isolation — secrets never exposed in tool responses or logs
- Binary response handling

#### Extension Model

- Registry pattern for Credential Stores, Tool Backends, and Gate Evaluators
- Enterprise extensions via Go build tags (`-tags enterprise`)
- Enterprise credential stores: Infisical, HashiCorp Vault / OpenBao
- Enterprise gate evaluator: Compliance-LLM (LLM-based content classification)

#### Deployment

- Alpine-based multi-stage Docker build with scratch final image
- Multi-platform builds (amd64 + arm64) via buildx
- Docker Compose orchestration with optional services (OpenFGA/MySQL, KeyDB, Caddy)
- Health checks for all services
- Example configuration files (`.env`, `backends.yaml`, `users.yaml`, `apikeys.yaml`, `caller-classes.yaml`, `docker-compose.override.yml`)

#### Logging & Debugging

- Structured logging via slog (JSON and text formats)
- Per-backend debug file logging (`DEBUG_BACKENDS`, `DEBUG_FILE`)
- Configurable log levels
- HTTP request tracing with trace ID propagation

#### Documentation

- Architecture overview with six-pillar model
- Configuration reference for all environment variables
- DADL specification v0.1
- Contributing guidelines, security policy, and code of conduct
