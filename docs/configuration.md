# ToolMesh Configuration

All configuration is done via environment variables. Copy `.env.example` to `.env` and adjust values as needed.

## MCP Server

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_PORT` | `8123` | Host-side port for Docker port mapping. The Go binary always listens on 8080 inside the container; this variable controls the `host:container` mapping in `docker-compose.yml`. With [built-in TLS](#tls) set it to `443`. |
| `TOOLMESH_TRANSPORT` | `http` | Transport mode: `http` or `stdio` |
| `TOOLMESH_CORS_ORIGINS` | *(empty)* | Comma-separated list of allowed CORS origins (e.g. `https://claude.ai,https://app.example.com`). If unset, any origin is reflected — fine for localhost, not for production. With a list set, `/mcp` refuses a request that names another origin; see [Protocol revisions](#protocol-revisions). |
| `TOOLMESH_AUTH_PASSWORD` | *(empty)* | Password for OAuth 2.1 single-user authentication |
| `TOOLMESH_API_KEY` | *(empty)* | Static API key (bypasses OAuth when set). Used only when there is no `apikeys.yaml`; see [API Keys](#api-keys). |
| `TOOLMESH_AUTH_USER` | `owner` | User identity in simple auth mode (password/single API key) |
| `TOOLMESH_AUTH_PLAN` | `pro` | Plan in simple auth mode |
| `TOOLMESH_AUTH_ROLES` | `admin` | Comma-separated roles in simple auth mode |
| `TOOLMESH_ISSUER` | `https://toolmesh.invalid/` | OAuth issuer URL (must end with `/`). The default is a placeholder on a top-level domain that never resolves: set it to the public URL clients use, or the OAuth metadata and the [`401` challenge of `/mcp`](#unauthenticated-requests) name the wrong host. ToolMesh logs a warning at startup while it is unchanged, and also for `https://toolmesh.io/`, the placeholder earlier versions shipped. |
| `TOOLMESH_ROOT_REDIRECT` | *(empty)* | Absolute `http(s)` URL that `GET /` redirects to (302). Unset, the site root serves the built-in page explaining that this host is an MCP endpoint. Only `/` is redirected — `/mcp` always serves the page, since a visitor there needs the URL to copy. An invalid value fails startup. |
| `TOOLMESH_TRUSTED_PROXIES` | *(empty: loopback only)* | Addresses of the reverse proxies whose `X-Forwarded-For` header is honored, as comma-separated addresses or CIDRs, or `none`. List proxies, not client networks. A request from any other address is identified by its connection address. See [Client address](#client-address). An invalid entry fails startup. |
| `TOOLMESH_ACCESS_ANNOTATIONS` | *(empty)* | Other MCP hints for the tools of an access class under `expose_tools`, as comma-separated `<class>=<hints>` entries, for example `write=dangerous`. See [Tool annotations](#tool-annotations). An invalid entry fails startup. |
| `TOOLMESH_DEV` | `false` | Local-development posture. Reports the startup security-posture summary at `INFO` instead of `WARN`. Relaxes no setting on its own — it only changes the log level of that summary. |

### Protocol revisions

The MCP endpoint speaks two generations of the protocol and decides per request which one a request belongs to. A client needs no setting for it, and neither does ToolMesh.

- **2026-07-28**, the revision without sessions and without an `initialize` handshake. Every request names the revision and the client's capabilities in the `_meta` of its params, and repeats the revision, the method and, on a tool call, the tool name in the headers `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`. On `resources/read`, which reads a file of a [skill](#skills), `Mcp-Name` has the address of the file. A client may ask `server/discover` first; it does not have to.
- **2025-11-25** and the revisions before it, which open with `initialize`. A request that names no revision in its body, and none or one of these in its `MCP-Protocol-Version` header, is answered as before.

ToolMesh keeps nothing between two requests in either generation, so several instances behind a load balancer need no session affinity.

What a request of revision 2026-07-28 says in its headers has to be what it says in its body. A proxy may route, limit or admit a request by the headers alone, so a request whose body says something else is refused before anything of it runs:

| Request | Status | JSON-RPC error |
|---------|--------|----------------|
| A header is missing, occurs twice, or names another revision, method, tool or address than the body | `400` | `-32020` (`HeaderMismatch`) |
| `_meta` lacks the revision or the client capabilities | `400` | `-32602` |
| The revision is one ToolMesh does not speak | `400` | `-32022`, with the revisions it does speak in `data.supported` |
| The method does not exist in this revision, `initialize` and `ping` among them | `404` | `-32601` |

The credential is checked first: a request without a valid one gets the `401` described under [Unauthenticated Requests](#unauthenticated-requests), whatever its headers say.

A request of the older revisions has no `Mcp-Method` and no `Mcp-Name`, and none is asked of it. One that carries them anyway is held to them in the same way and answered `400` when they differ from its body, so that leaving the revision out is no way around the check.

What the headers do not tell: a call of `execute_code` names `execute_code` in `Mcp-Name`, and the tools its script calls appear in no header. A proxy that decides by tool name sees that a script runs, not what it reaches. Which tools a caller may use is decided inside ToolMesh, per call of the script, by [authorization](#authorization) and [gate policies](#gate-policies).

Results of this revision carry `resultType`. The tool list and the result of `server/discover` carry `ttlMs` (60 seconds) and `cacheScope: "private"`: the tool list holds only what the caller may use, so it is never offered to a cache that callers share. While backends and rights stay the same the tool list is the same bytes on every request, in both generations, so a client can keep it and a model that reads it keeps its prompt cache. ToolMesh sends no change notifications; `subscriptions/listen` is acknowledged with an empty set and ended.

- **In the log.** A request turned away over its revision or its headers is logged at `INFO` as `mcp request rejected: protocol`, with the JSON-RPC `code` and the `reason`. The `mcp request` line of every other request names the revision in `protocol`.
- **In the metrics.** `toolmesh_mcp_requests_total` counts requests by method and revision, and the refused ones as `protocol="refused"`; see [metrics.md](metrics.md). It shows which revisions the clients of an instance speak.
- **Origins.** With `TOOLMESH_CORS_ORIGINS` set, a request to `/mcp` whose `Origin` header names a page outside the list is answered `403` before its credential is looked at. Clients that are no browser send no `Origin` and are not affected. Without a list no origin is refused.

### Tool annotations

`tools/list` gives the tools the behavior hints of MCP (`annotations`): whether a tool only reads (`readOnlyHint`), whether it may delete or overwrite (`destructiveHint`), and whether it reaches beyond a closed domain such as ToolMesh itself (`openWorldHint`). A client may decide by them whether to ask its user before a call; ChatGPT, for example, asks before every tool that is not marked read-only. A hint that is not listed has the protocol's default: not read-only, destructive, open world. The hints are what a client is told; who may call a tool is decided by [authorization](#authorization) and [gate policies](#gate-policies), whatever the hints say.

| Tool | `readOnlyHint` | `destructiveHint` | `openWorldHint` |
|------|----------------|-------------------|-----------------|
| `discover_tools` | `true` | | |
| `tell_me_my_rights` | `true` | | `false` |
| `execute_code` | `false` | `true` | `true` |
| `request_grant` | `false` | `false` | `false` |
| `upload_file` | `false` | `false` | `true` |
| `create_upload_url` | `false` | `false` | `false` |
| `debug_echo`, `debug_generate` | `true` | | `false` |

`execute_code` is not read-only even for a script that only reads: a script can call every tool its caller may call. `discover_tools` calls no backend, but its answer carries the names and descriptions the backends give their tools, text that an MCP server writes itself; it therefore states no `openWorldHint`.

A tool under `expose_tools`, or under `expose.tools` of a unit, gets the hints of its `access` class, as its DADL or the unit declares it:

| `access` | `readOnlyHint` | `destructiveHint` |
|----------|----------------|-------------------|
| `read` | `true` | |
| `write` | `false` | |
| `admin`, `dangerous` | `false` | `true` |

A `write` tool states no `destructiveHint`, so the protocol's default, destructive, applies: DADLs classify updates and many deletions as `write`, and `destructiveHint: false` would tell a client that the tool only adds. A class of a DADL's or a unit's own, such as `billing`, says nothing about these hints, and its tools get none; neither does a tool without a class. A client may run a tool classified `read` without asking its user, so a DADL classifies a tool `read` only if it changes nothing. A tool of an MCP server backend has no class: it gets the hints its server declares where the entry sets `trust_annotations: true` (see [MCP server backends](#mcp-server-backends)), and none otherwise.

`TOOLMESH_ACCESS_ANNOTATIONS` gives the tools of an access class other hints than the ones above, for the whole instance: comma-separated entries `<class>=<hints>`, for example `write=dangerous,billing=write`. The class is matched as the DADL or unit writes it, a class of its own included. The hints are one of these:

| Hints | `readOnlyHint` | `destructiveHint` |
|-------|----------------|-------------------|
| `read` | `true` | |
| `additive` | `false` | `false` |
| `write` | `false` | |
| `admin`, `dangerous` | `false` | `true` |
| `none` | | |

`additive` tells a client that a tool only adds and never deletes or overwrites; give it to a class only where that holds for every tool of the class. `none` states no hints, so a client applies the protocol's defaults, as for a tool without a class. An entry covers its class in every DADL and unit, also in one added later: a class a DADL defines itself, such as `billing`, may stand for listing in one DADL and for charging in another. At startup the log names the tools under `expose_tools` that an entry marks `read` or `additive`, and the startup summary of the security posture lists every class other than `read` that gets `read`, and every class that gets `additive`, since a client may then call their tools without asking its user, or confirm them more lightly.

What stops the start: an entry that is malformed, names unknown hints or names a class twice; a class with a character other than printable ASCII, such as a space, a letter outside ASCII or an invisible character; a class that differs from `read`, `write`, `admin` or `dangerous` only in case, since DADLs write these classes in lower case and such an entry would leave the class's own hints in force. A class with such a character, a comma or `=` cannot be named at all. A class that no tool under `expose_tools` carries at startup, a misspelled one for example, is named in the warning `TOOLMESH_ACCESS_ANNOTATIONS names an access class that no tool under expose_tools carries`. The setting changes only the hints of tools with a class: those of the built-in tools and of tools of an MCP server stay as described here. It is read at startup.

Read-only does not mean harmless. A tool marked read-only, by its `read` class or by a server whose hints you trust, that passes free-form input to a service outside your control, such as a web search or a URL fetcher, can carry data from the conversation out, and under `expose_tools` a client may run it without asking its user. Where the user should be asked before such a call, leave the tool out of `expose_tools`: it stays reachable through `execute_code`, which is not read-only.

A tool cannot be promoted under the name of one of ToolMesh's own tools (`discover_tools`, `execute_code`, `tell_me_my_rights`, `request_grant`, `upload_file`, `create_upload_url`, `debug_echo`, `debug_generate`), whether the instance offers that tool or not. Such a tool is listed under its full name, `<backend>_<tool>`, and the log says so once with the warning `expose_tools alias is the name of a ToolMesh built-in tool`. A tool whose full name is itself the name of a built-in tool is not promoted at all, under no name: a call of a promoted tool is passed on under its full name, which calls the built-in tool. This holds for the tool `code` of a backend or unit named `execute`, whose full name is `execute_code`, and for the tool `file` of a backend named `upload`, also where no other backend promotes `file`. The log says so once with the warning `promoted tool's canonical name is the name of a ToolMesh built-in tool`; renaming the backend or unit lets the tool be promoted. Either way the name keeps calling the built-in tool, and `tools/list` carries it once, with the built-in tool's hints.

## TLS

By default ToolMesh serves plain http and expects a reverse proxy in front of it that ends TLS. It can also serve https itself, so that an instance needs no proxy. The certificate then comes from two files, or from an ACME certificate authority such as [Let's Encrypt](https://letsencrypt.org), which issues it for the host name of `TOOLMESH_ISSUER` and renews it. All of this is optional: an instance behind a proxy sets none of these variables and runs as before.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_TLS_CERT` | *(empty)* | PEM file with the certificate, followed by its intermediate certificates. With it and the key the main listener serves https |
| `TOOLMESH_TLS_KEY` | *(empty)* | PEM file with the key of that certificate |
| `TOOLMESH_TLS_ACME` | `false` | `true` obtains the certificate from an ACME certificate authority, for the host name of `TOOLMESH_ISSUER`, and renews it. Setting it accepts the authority's terms of service |
| `TOOLMESH_TLS_ACME_EMAIL` | *(empty)* | Contact address of the ACME account. Optional |
| `TOOLMESH_TLS_ACME_DIRECTORY` | Let's Encrypt | Directory URL of another ACME certificate authority, for example Let's Encrypt's staging environment `https://acme-staging-v02.api.letsencrypt.org/directory`, or an authority of your own |
| `TOOLMESH_HTTP_REDIRECT_BIND` | *(empty)* | Address of a plain http listener next to the https one, such as `:8081`. It redirects to the https address and, with ACME, answers the authority's HTTP-01 challenges. Empty: no such listener |

### Quick start with TLS

You need a host name that resolves to the machine, here `toolmesh.example.com`, and port 443 of that address free for ToolMesh.

1. Set three lines in `.env`:

   ```bash
   TOOLMESH_ISSUER=https://toolmesh.example.com/
   TOOLMESH_TLS_ACME=true
   TOOLMESH_PORT=443
   ```

   `TOOLMESH_PORT` is the host port Compose publishes. Inside the container ToolMesh listens on 8080 as before.

2. Start ToolMesh and wait for the certificate, which takes a few seconds:

   ```bash
   docker compose up -d
   docker compose logs -f toolmesh | grep "TLS certificate"
   ```

   The line `TLS certificate ready` names the host and the day the certificate ends.

3. Check that it answers, and connect clients to `https://toolmesh.example.com/mcp`:

   ```bash
   curl https://toolmesh.example.com/health
   ```

With a certificate of your own, set `TOOLMESH_TLS_CERT` and `TOOLMESH_TLS_KEY` instead of `TOOLMESH_TLS_ACME` and mount the two files into the container; `docker-compose.override.yml.example` has the lines.

### What changes with TLS on

- The main listener speaks https only, TLS 1.2 or later, with HTTP/2 and HTTP/1.1. A plain http request to it is answered `400`. Health checks and scripts that call `/health` or `/mcp` need the https address.
- `TOOLMESH_ISSUER` has to be an https address. It is the address clients are given, in the OAuth metadata and in links.
- When nothing stands in front of ToolMesh any more, no proxy is trusted for the client address: leave `TOOLMESH_TRUSTED_PROXIES` unset. Behind a CDN, list its addresses. See [Client address](#client-address).
- The metrics listener is a listener of its own and stays plain http. So does [the credentials page's own listener](#where-the-page-is-served), unless it has certificate files of its own.
- Failed TLS handshakes are logged at `DEBUG`. A listener on the internet sees them all day, from scanners and from clients that ask for another host name.

### Certificate files

ToolMesh looks at the two files once a minute and loads them again after a change, so a renewed certificate needs no restart. Files that do not load in the middle of a renewal leave the certificate in use and are tried again a minute later.

### Certificates from an ACME certificate authority

- **Terms of service.** `TOOLMESH_TLS_ACME=true` accepts the terms of the certificate authority on your behalf, for Let's Encrypt its subscriber agreement. Read them before you turn it on.
- **Host name.** The certificate is for the host name of `TOOLMESH_ISSUER` and for no other. A connection that asks for another name, or for none, as a client does that connects to the IP address, gets no certificate and fails. ACME needs a full host name; for an IP address or a name of one label use certificate files.
- **How the authority validates.** It connects to the host name on port 443 and asks the main listener for proof (TLS-ALPN-01). So port 443 of the host name has to reach the main listener: `TOOLMESH_PORT=443` with the shipped Compose file. If the instance is reached on another port, say `https://toolmesh.example.com:8443/`, set `TOOLMESH_HTTP_REDIRECT_BIND` and publish that listener on port 80; the authority then validates over port 80 (HTTP-01).
- **Behind a CDN that ends TLS.** ToolMesh can also serve https behind a proxy that ends TLS itself and connects to ToolMesh over https, such as a CDN in front of an origin. TLS-ALPN-01 does not pass such a proxy, because the authority reaches the proxy and not ToolMesh. Set `TOOLMESH_HTTP_REDIRECT_BIND` and publish it on port 80, so that the authority validates over HTTP-01. For that, the proxy has to pass requests for `/.well-known/acme-challenge/` over plain http on to port 80 of the origin. A proxy that redirects every http request to https at its edge breaks this: turn that redirect off, or exempt the path, and leave the redirect to ToolMesh. ToolMesh tries TLS-ALPN-01 first, so each issue and each renewal begins with one failed validation.
- **Where the certificate is kept.** The account key, the certificate and its key are files below `acme/` in `TOOLMESH_DATA_DIR`, which the shipped Compose file keeps in `./data`. Each certificate authority has a directory of its own there. A restart reads them and asks the authority for nothing. ToolMesh does not start when it cannot write there: without the files every start would request a new certificate, and authorities issue only a few per week for one name. Back the directory up like a key.
- **At the start.** ToolMesh obtains the certificate when it starts, not when the first client connects, and logs `TLS certificate ready`. When the authority issues none, it logs an error and tries again after 2, 5 and 15 minutes, then every hour. Until then https connections fail; a client that connects makes ToolMesh ask the authority as well, at most once a minute. The usual cause is that the authority does not reach the instance under the host name: check the DNS entry and the published ports.
- **Renewal.** The certificate is renewed 30 days before it ends, or in the last third of a shorter lifetime, without a restart. The log says `TLS certificate renewed`. A certificate that is halfway through that time without a renewal is logged as a warning twice a day.
- **Trying it out.** Let's Encrypt limits how many certificates it issues and how many validations may fail. Its staging environment has higher limits; its certificates are not trusted by clients. After a change of `TOOLMESH_TLS_ACME_DIRECTORY` ToolMesh requests a certificate from the new authority; the one of the old authority stays in its directory.
- **An authority of your own.** `TOOLMESH_TLS_ACME_DIRECTORY` takes the directory URL of another ACME certificate authority, for example one you run yourself, or [Pebble](https://github.com/letsencrypt/pebble) for tests. ToolMesh has to trust the certificate of that address. The image trusts the public authorities; for a private one, mount its root certificate into a directory and name the directory in `SSL_CERT_DIR`. Authorities that require an external account binding are not supported.

### The http redirect listener

`TOOLMESH_HTTP_REDIRECT_BIND` starts a plain http listener that serves nothing of ToolMesh. It answers `GET` and `HEAD` with a redirect (`308`) to the same path at the https address of `TOOLMESH_ISSUER`, so that a browser that was given the bare host name arrives. Other requests are answered `400`: a client that posts to the plain http address has sent its request in the clear and should be told. With ACME the listener also answers HTTP-01 challenges. Publish it on port 80, for example `"80:8081"` with `TOOLMESH_HTTP_REDIRECT_BIND=:8081`.

### Settings that stop the start

The settings go together, and one that would be ignored is an error: whoever sets it expects https. ToolMesh does not start with one of the two certificate files alone, with files that hold no certificate, with files and `TOOLMESH_TLS_ACME` together, with `TOOLMESH_TLS_ACME_EMAIL` or `TOOLMESH_TLS_ACME_DIRECTORY` but without `TOOLMESH_TLS_ACME=true`, with a redirect listener but no https, with an `http://` issuer while TLS is on, or with ACME while `TOOLMESH_ISSUER` is the placeholder, an IP address or a name of one label.

## Login Throttling

The password login at `/authorize` and on the page [`/credentials`](#the-page) limits failed attempts. Each limit counts failures within `TOOLMESH_LOGIN_FAILURE_WINDOW`. Once a limit is reached, further attempts it covers are answered with `429` and a `Retry-After` header, without the password being checked, until the window that began with the first counted failure has passed. Later attempts do not extend it.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_LOGIN_MAX_FAILURES_PER_USER_IP` | `5` | Failed logins for one account from one client address. This is the limit that stops a single source from guessing at an account; it locks that source out, not the account. |
| `TOOLMESH_LOGIN_MAX_FAILURES_PER_USER` | `20` | Failed logins for one account from all addresses together. Bounds guessing that is spread over many addresses. When it is reached, the account cannot log in from anywhere until the window ends. |
| `TOOLMESH_LOGIN_MAX_FAILURES_PER_IP` | `50` | Failed logins from one client address across all accounts. Bounds one source trying many usernames. |
| `TOOLMESH_LOGIN_FAILURE_WINDOW` | `900` | Length of the counting window in seconds (1 to 2592000, i.e. 30 days). |

Set a limit to `0` to switch it off; the startup security-posture summary reports every limit that is off. Unlike most numeric settings, these four are parsed strictly: a value that is not an integer or is out of range stops the server at startup instead of falling back to the default.

- **What counts.** A wrong password, for a known and an unknown username alike. An unknown name is counted and locked out exactly like a real one, and costs the same password-hash comparison, so neither the lockout nor the response time shows which accounts exist. (The timing guarantee assumes all hashes in `users.yaml` use the same bcrypt cost; ToolMesh logs a warning at startup if they do not.) Requests that are turned away before the password is looked at — unknown client, unregistered `redirect_uri` — are logged but do not count.
- **Success.** A successful login clears the account-wide counter and the counter for that account from that address, and gives the address back the one slot the attempt had taken. It does not erase failures the same address ran up before, and a lockout of the same account from a different address runs until its window ends.
- **Single-password mode.** With `TOOLMESH_AUTH_PASSWORD` there is one account, and the username typed into the form is not part of the credential. Every attempt counts against that account, whatever name was entered.
- **Scope of a lockout.** Only new password logins are refused. Access and refresh tokens that were already issued keep working, and so do API keys, which have [a limit of their own](#failed-api-keys).
- **A login that could not be checked.** If the password comparison cannot be started because the server is at its [limit for password hash comparisons](#password-hash-comparisons), the login is answered `503` with `Retry-After` and the form is shown again. No password was looked at, so this is not a failed login: it is not counted and does not use up any of the limits.
- **Shared passwords.** If one password is deliberately given to many people — a public demo login, say — the per-account ceiling lets anyone lock all of them out: 20 failed attempts spread over a few addresses refuse every new login for that account until the window ends. For such a deployment set `TOOLMESH_LOGIN_MAX_FAILURES_PER_USER=0` and keep the two per-address limits. The startup security-posture summary then lists that limit as switched off, which is expected here.
- **Where the counters live.** In Redis when it is connected, so the limits hold across replicas and survive a restart. Otherwise in process memory: per process, and reset by a restart. The startup log line `login throttling configured` shows which applies. If Redis fails while ToolMesh is running, a login that cannot reach it logs the warning `login throttle: Redis unavailable, falling back to process-local counters` and is counted in process memory rather than let through unlimited. A counter that was charged there stays there until its window ends, also after Redis is back, so what was counted during the outage keeps counting. The process-local table holds at most 50,000 counters. When it is full it drops expired counters first, then counters that have not reached their limit, and only if that is not enough, others; it logs `login throttle: process-local counter table is full, dropped live counters` at most once a minute.
- **Lifting a lockout early.** Delete the counters, e.g. `redis-cli --scan --pattern 'auth:{login}:failures:*' | xargs redis-cli del` (with the shipped Compose file, run `keydb-cli` inside the `keydb` service). Restart ToolMesh instead if it counts in process memory, or if the failures were counted there during a Redis outage.
- **Client address.** The per-address limits depend on the client address ToolMesh sees; see [Client address](#client-address). IPv6 addresses are counted per `/64`. Where the client address is not available — every request appears to come from the same address — all clients share the per-address counters. Raise or switch off the two per-address limits there and rely on the per-account ceiling. This does not combine with a shared password (above), which needs the per-address limits instead.
- **Confirmation of the destination.** The login page names the host of the client's `redirect_uri`, the party that receives the authorization, and the client's self-declared name, marked as not verified. The name is shown on a line of its own, set apart in a box, so that nothing in it reads as a statement of the page. It is reduced to what a name is made of: letters and digits of any script with up to three combining marks each, single spaces and the punctuation `-_.,()+&/:@#!`. Quotation marks and what is drawn like one, other symbols, control characters, direction overrides and zero-width characters are dropped, and it is cut to 80 characters. The user has to tick a confirmation for that host. A login without it is refused before the password is looked at and does not count.

### Client address

The client address is used for the login and API key limits, the registration limit and the `remote` field of the log. ToolMesh takes it from the connection, and from `X-Forwarded-For` only when the connection comes from a trusted proxy (`TOOLMESH_TRUSTED_PROXIES`, by default loopback only). The header is then read from the right: the first entry that is not a trusted proxy itself is the client. When every entry is a trusted proxy, the leftmost one is used. An entry with a port, as some load balancers append it (`203.0.113.7:51234`, `[2001:db8::7]:51234`), counts as its address; an entry that is no address (`unknown`, empty) ends the walk, and the last trusted proxy read so far, at first the connection's peer, is used. All `X-Forwarded-For` header lines count, not just the first.

`TOOLMESH_TRUSTED_PROXIES` lists the addresses your reverse proxies connect from, not the networks your clients are in: a client whose own address is listed can choose the address it is counted under.

- **Reverse proxy on the same host** (Caddy, nginx, Traefik as a host service): nothing to set.
- **Reverse proxy in a container** in the same Compose network: list the proxy container's own address, fixed in the Compose file, for example `TOOLMESH_TRUSTED_PROXIES=172.18.0.10`. Do not list the Compose network; see [Proxy in a container](#proxy-in-a-container).
- **Proxy or CDN on other machines** (a load balancer, Cloudflare): list its addresses or published ranges.
- **No proxy, ports published directly** with rootful Docker on Linux: nothing to set; Docker keeps the client's source address. With Docker Desktop, rootless Docker or a userland proxy every connection comes from a gateway address instead, so all clients share one address's limits. That fails safe, but a lockout then hits everyone; put a reverse proxy in front, or raise the per-address limits.
- **Not configured but behind a proxy:** every client is counted under the proxy's address. ToolMesh logs `X-Forwarded-For from an address that is not a trusted proxy is ignored` at `WARN` (at most once an hour, with `remote`) when such a header arrives from an address that is not listed. All clients then share one address's limits, so a few wrong API keys or passwords from anyone lock out every client behind the proxy. When a per-address limit refuses a request that carries such a header, a second `WARN` line says so (`a per-address limit is refusing requests from an address that sends X-Forwarded-For but is not a trusted proxy`, at most once a minute, with `remote` and `limit`). The `remote` field of the request log shows which address ToolMesh uses.
- The proxy closest to ToolMesh must append the real client address to `X-Forwarded-For`, which common reverse proxies do. `none` honors no `X-Forwarded-For` at all.
- The startup log names the trusted addresses: `X-Forwarded-For honored from ...`. An entry in IPv4-mapped IPv6 form (`::ffff:172.18.0.10`) counts as the IPv4 address it stands for and is shown that way.

#### Proxy in a container

A reverse proxy that runs as a container next to ToolMesh is listed with its own address, not with the Compose network. The network contains its gateway (for example `172.18.0.1`), and with Docker Desktop, rootless Docker or a userland proxy, direct connections to ToolMesh's published port arrive from that gateway. With the network listed, such a connection counts as coming from a trusted proxy, and whoever opens it chooses the address the limits count it under.

Give the proxy a fixed address and list that address alone. The proxy reaches ToolMesh over the Compose network, so ToolMesh's port is published on `127.0.0.1` only, or not at all:

```yaml
# docker-compose.yml, the parts that change
services:
  proxy:
    image: caddy:2-alpine
    ports:
      - "443:443"
    networks:
      default:
        ipv4_address: 172.18.0.10
  toolmesh:
    ports:
      - "127.0.0.1:${TOOLMESH_PORT:-8123}:8080"

networks:
  default:
    ipam:
      config:
        - subnet: 172.18.0.0/24       # a subnet no other Docker network uses
          ip_range: 172.18.0.128/25   # automatic addresses for the other containers
```

```bash
# .env
TOOLMESH_TRUSTED_PROXIES=172.18.0.10
```

The `ip_range` keeps Docker from giving the proxy's address to another container. The proxy forwards to `http://toolmesh:8080`.

On an existing installation, changing the network's `ipam` makes `docker compose up -d` create the network anew, but it re-creates only the services whose configuration changed. The others are attached to the new network without their service name: ToolMesh then no longer finds Redis as `keydb`, logs `Redis not reachable` and runs with its file token store only. After such a change, run `docker compose up -d --force-recreate` and check that the start log shows `Redis connected`.

### Failed API keys

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_APIKEY_MAX_FAILURES_PER_IP` | `50` | Failed bearer credentials from one client address within `TOOLMESH_LOGIN_FAILURE_WINDOW`. `0` switches the limit off, which the startup security-posture summary reports. Parsed strictly like the login limits. |

A bearer credential on `/mcp`, `/files/upload` or `DELETE /blobs/…` reserves a slot against its client address before it is checked, so concurrent guesses cannot all pass before the first failure is counted. A rejected credential keeps the slot, an accepted one hands it back, and one that could not be checked (`503`) is not counted. Once the limit is reached, every bearer credential from that address, the right one included, is answered `429` with `Retry-After` until the window ends, and logged at `INFO` as `bearer authentication throttled`. The counters live in Redis when it is connected, so each API key request then costs two short Redis operations; access tokens cost none.

Values that have the form of an access token issued by this server (64 lowercase hex characters) reserve no slot up front: they cannot be guessed, and expired ones arrive routinely, often from the shared addresses of hosted clients. Such a value takes a slot only when it would be compared with bcrypt against `key_hash`-only entries. When its address is throttled, the comparison is skipped and the value is answered `401` like any unknown credential, so a client with an expired token can still refresh it. An API key of that form (`openssl rand -hex 32` without the recommended `tm_` prefix) is therefore checked against the lookup table without throttling, which is safe only because such a key is random.

### Failed logins in the log

Every failed password login is logged at `WARN` with the message `login failed` and three fields: `username` (as submitted, truncated to 128 bytes), `remote` (the client address) and `reason`. The password is never logged. The username is logged as typed, so a password entered into the username field by mistake will appear there.

| `reason` | Meaning |
|----------|---------|
| `invalid_credentials` | Wrong password or unknown username. |
| `throttled_user_ip`, `throttled_user`, `throttled_ip` | Refused by the limit named above; the password was not checked. |
| `unknown_client`, `invalid_redirect_uri` | The OAuth client or its redirect URI is not registered; the password was not checked. |
| `redirect_host_not_allowed` | The host of the redirect URI is not in `TOOLMESH_OAUTH_REDIRECT_HOSTS`; the password was not checked. |
| `consent_not_confirmed` | The user did not confirm the destination of the authorization; the password was not checked. |
| `password_login_disabled` | Neither `TOOLMESH_AUTH_PASSWORD` nor `users.yaml` is configured, so there is no password to log in with. Token requests at `/token` are refused for the same reason and logged as `token grant refused`; access tokens issued earlier are not honored. |

A bearer credential that is rejected on an authenticated endpoint (`/mcp`, `/files/upload`, `DELETE /blobs/…`) is logged as `bearer authentication failed` with `method`, `remote` and `reason`; the credential itself is never logged. `unknown_credential` is logged at `WARN`. `expired_token` and `unknown_token` — a value that has the form of an access token issued by this server, which is what an expired token looks like once it has been removed from the store — are the routine case and logged at `INFO`.

Failed logins are also counted in `toolmesh_logins_total{result="failure"}`; see [metrics.md](metrics.md).

## API Keys

`config/apikeys.yaml` (path: `TOOLMESH_APIKEYS_CONFIG`) gives every API key an identity of its own. An entry names its key in one of two ways:

| Field | Value | How a presented key is found |
|-------|-------|------------------------------|
| `key_sha256` | SHA-256 of the key, 64 hex characters | Table lookup. No bcrypt comparison, from the first request on. |
| `key_hash` | bcrypt hash of the key | By bcrypt comparison the first time the key is presented after the file was loaded, table lookup from then on. |

```yaml
keys:
  - key_sha256: "<SHA-256 of the key, 64 hex characters>"
    user_id: my-agent
    company_id: my-company
    plan: pro
    roles: [tool-executor]
    caller_id: my-agent
```

This command makes a key, prints it once and adds its entry (see [Commands that change the configuration](#commands-that-change-the-configuration)):

```bash
docker compose run --rm toolmesh-admin apikey add my-agent --plan pro --caller-id my-agent
```

By hand, generate a key and the value for `key_sha256`:

```bash
KEY="tm_$(openssl rand -hex 32)"
printf '%s' "$KEY" | sha256sum | cut -d' ' -f1
```

The prefix is not required. It keeps a key from looking like an access token, which is 64 hex characters: a wrong key that has that form is logged and counted as an unknown token instead of as a rejected API key (see [metrics.md](metrics.md)).

- **Existing files keep working unchanged.** A file that has only `key_hash` entries needs no migration, and the keys themselves stay the same in either form.
- **Use `key_sha256` for randomly generated keys only.** SHA-256 is fast, which is what makes the lookup cheap. For a random key of 128 bits or more that costs nothing: it cannot be guessed, however fast the hash. A key that a person chose, or a short one, could be guessed from a leaked `apikeys.yaml` far faster than through bcrypt. Keep such a key as `key_hash`, or better, replace it with a random one.
- **What a `key_hash`-only entry still costs.** A bcrypt hash cannot be put into the lookup table when the file is loaded, because it does not reveal the key. Until the key of such an entry has been used once since the file was loaded, the entry is *unseen*: a bearer credential that nothing else recognizes is compared against every unseen entry, in file order, one bcrypt comparison each. That applies to the first use of the key itself and to any value that is no credential at all. Entries whose key has been used, and entries with a `key_sha256`, are never compared again. An entry stays unseen for as long as its key is not presented: a key nobody uses, or a second entry for a key that an earlier entry already matches.
- **How that cost is bounded.** Requests that need these comparisons are admitted one at a time and wait in a queue of their own, so they occupy at most one of the [comparison slots](#password-hash-comparisons) and cannot keep password logins from theirs. A request waits up to 5 seconds for its turn and, once admitted, up to 5 seconds in total for the slots of its comparisons. When more than 64 such requests are waiting, or the wait runs out, the request is answered `503` with `Retry-After`. Under a flood of made-up bearer credentials this is what the first use of a `key_hash`-only key can run into; keys that were used before, keys with a `key_sha256`, access tokens and password logins are not affected.
- **Removing it.** Add `key_sha256` to the entry. `key_hash` may stay next to it; it is then not used, and the file still works with a version that does not know `key_sha256`. At startup ToolMesh logs how many entries are in which form, with a warning if any have only a `key_hash`.
- **Validation at startup.** A `key_sha256` that is not 64 hex characters, or that two entries share, stops the server. An entry with neither a `key_sha256` nor a `key_hash` that bcrypt can work on matches no key; it is reported in a warning with its `user_id`.
- **Keys of 72 bytes or more with `key_hash`.** bcrypt reads only the first 72 bytes of a key, so different values that agree in those bytes match the same hash. Such an entry accepts the first of them that is presented after the file was loaded and only that one from then on. Keys shorter than 72 bytes are not affected. `key_sha256` covers the whole key.

Without an `apikeys.yaml`, the single key in `TOOLMESH_API_KEY` applies. It is compared in constant time, independent of its length.

A bearer credential is checked in this order: the lookup table of the API keys (or the single `TOOLMESH_API_KEY`), then the access tokens in the token store, and only then, by bcrypt comparison, the `key_hash`-only entries that have not been seen yet. A valid access token therefore never costs a bcrypt comparison, and an API key does not depend on the token store being reachable.

## Changing Users and API Keys

`toolmesh user` and `toolmesh apikey` change the two files, see [Commands that change the configuration](#commands-that-change-the-configuration). An editor does as well. The `password_hash` of a user is a bcrypt hash of the password; by hand it comes from a tool such as `htpasswd -nBC 10 ""`, which asks for the password (leave out the colon in front of its output).

ToolMesh reads `users.yaml` and `apikeys.yaml` every 5 seconds and puts a change in force once two reads in a row find the same content, without a restart. A change therefore takes effect 5 to 10 seconds after the file is saved, and a file in the middle of being written is not taken.

- **What takes effect.** A user removed from `users.yaml`, or whose `password_hash` is no longer usable (for example `"!"`), loses access with the next request, and no refresh succeeds for it. Changed roles, plan and company apply to existing tokens with their next request. A changed `password_hash` ends the sessions issued for the old password (see [Tokens](#tokens)). A key removed from `apikeys.yaml` stops working with the next request. A file saved again with the same content changes nothing.
- **A file that cannot be used is refused.** A file that does not parse, has no `users:` or `keys:` list (an empty file, or a misspelled key), lists a user without a username or a username twice, has an invalid `key_sha256`, or cannot be read, is not put in force: what was loaded before stays. ToolMesh logs `auth config reload refused, keeping what is in force` at `ERROR` with the `reason`, once per version of the file, and records an audit entry. Save a corrected file and it is put in force. At startup the same doubtful contents are logged as a warning and the file loads as before.
- **Removing a file takes a restart.** A removed `users.yaml` or `apikeys.yaml` is refused the same way: the users or keys loaded last stay in force until ToolMesh restarts. ToolMesh does not fall back to `TOOLMESH_AUTH_PASSWORD` or `TOOLMESH_API_KEY` while it runs, since a file moved aside for a moment would otherwise turn those into the credentials in force. To lock everyone out without a restart, save `users: []` or `keys: []`.
- **A file that appears is put in force.** When ToolMesh runs without `users.yaml` and the file is created, its users sign in from then on and `TOOLMESH_AUTH_PASSWORD` no longer does, which ends the sessions issued for it. The same goes for `apikeys.yaml` and `TOOLMESH_API_KEY`. The grants are applied again, so the [default preset](#embedded-mode) becomes `team`.
- **Keys of approvers.** The MCP endpoint refuses a bearer credential that is the key of an [approver](#approver-api), logged as `bearer refused: it is the key of an approver`, whatever `apikeys.yaml` says: also for an entry known only by its `key_hash`, which cannot be compared with the approver's `key_sha256` when the file is loaded. A changed `apikeys.yaml` with a `key_sha256` entry like that is put in force all the same, so that a key revoked in the same edit stops working, and the entry is named in an `ERROR`; later edits of the authz config are not held up by it either. At startup such a file stops the server, as before.
- **Environment variables.** `TOOLMESH_AUTH_PASSWORD`, `TOOLMESH_API_KEY`, `TOOLMESH_AUTH_USER`, `TOOLMESH_AUTH_PLAN` and `TOOLMESH_AUTH_ROLES` are read at startup; a change takes a restart (with Compose, `docker compose up -d`).
- **In the log and the audit trail.** A change in force is logged at `INFO` as `users config reloaded, in force now` or `apikeys config reloaded, in force now`, with the usernames or key `user_id`s added, removed and changed, never a hash. The audit entry has the tool `toolmesh_auth_config`, the status `config_reloaded` or `config_reload_refused`, and the file in its metadata.
- **Mount the directory.** The shipped `docker-compose.yml` mounts `./config` as a directory. A file mounted on its own is replaced inside the container only as long as the editor writes into the same file; most editors save by replacing it, and the container keeps the old one. Mount the directory.
- **Several instances.** Each instance reads its own files, and two instances can put the same change in force up to 5 seconds apart. With a shared Redis, a token presented in that time to the instance that is behind, or ahead, can be refused and removed: one of a user the instance does not know, or one issued for a password it does not have. Change the files of all instances together; a client that loses its session that way signs in again.

## Unauthenticated Requests

A request to `/mcp` without a valid credential is answered `401 Unauthorized` with a challenge that points to the OAuth protected resource metadata of the endpoint ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728), as the [MCP authorization specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization) asks of a server):

```
WWW-Authenticate: Bearer realm="toolmesh", resource_metadata="https://toolmesh.example.com/.well-known/oauth-protected-resource/mcp"
```

If the request carried a bearer credential that was rejected, for example an expired access token, the challenge also contains `error="invalid_token"`. The body is the JSON-RPC error `-32001` (`Unauthorized`). MCP clients act on the status: they start the OAuth flow, or refresh an expired token and retry.

- **Metadata.** `/.well-known/oauth-protected-resource/mcp` describes the MCP endpoint; its `resource` is `TOOLMESH_ISSUER` followed by `mcp`. Clients compare that value with the URL they connect to, so `TOOLMESH_ISSUER` has to be the public URL clients use. `/.well-known/oauth-protected-resource` is served as before.
- **Reverse proxies** must pass the `401` status and the `WWW-Authenticate` header through unchanged.
- **Browsers.** For origins in `TOOLMESH_CORS_ORIGINS` the `WWW-Authenticate` header is exposed (`Access-Control-Expose-Headers`), so that an MCP client running in a browser can read the challenge.
- **`503` is not `401`.** A request whose credential could not be checked right now, because the token store failed or because no [password hash comparison](#password-hash-comparisons) could be started, is answered `503 Service Unavailable` with `Retry-After`. That says nothing about the credential; answering `401` would make a client discard a token that is still good.
- **In the log.** Every request that `/mcp` turns away is logged at `INFO` as `mcp request rejected: unauthorized`, with `remote` (the client address) and `credential`: `none` for a request without a bearer credential, `rejected` for one whose credential was not accepted. The latter also has its `bearer authentication failed` line (see [above](#failed-logins-in-the-log)).
- **In the metrics.** A request without a bearer credential is counted in `toolmesh_logins_total{method="anonymous"}`; see [metrics.md](metrics.md).

`/files/upload` and `DELETE /blobs/…` answer `401` with `WWW-Authenticate: Bearer realm="toolmesh"` as before, and `503` in the same cases.

## Password Hash Comparisons

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_BCRYPT_MAX_CONCURRENT` | half of the CPUs available to the process, at least `1` | How many bcrypt comparisons may run at the same time, across the whole process. Must be a positive integer; anything else stops the server at startup. |

bcrypt is slow on purpose: one comparison keeps one CPU core busy for tens of milliseconds, and twice as long with each step of the cost. A hash with a cost above 18, which takes some ten seconds, counts as a typing mistake: it is not used, and reported at startup like any other broken hash. Two kinds of request ask for one:

- a password login with `users.yaml`, for an unknown username as well, which is compared against a dummy hash so that it takes as long as a wrong password;
- a bearer credential that has to be compared against `key_hash`-only API key entries (see [API Keys](#api-keys)).

Access tokens, API keys with a `key_sha256`, `TOOLMESH_API_KEY` and `TOOLMESH_AUTH_PASSWORD` never need one. The limit keeps the first group from taking the CPU away from the second: however many logins or unknown credentials arrive at once, no more than this many cores are busy hashing.

The two kinds do not compete on equal terms. A bearer credential costs nothing to send, so the requests that need a comparison for one are admitted one at a time and wait in a queue of their own (see [API Keys](#api-keys)): together they use at most one slot, and they cannot fill the queue a password login waits in. With a limit of `1`, a login waits for at most the one comparison that is running.

A comparison that finds every slot taken waits up to 5 seconds for a free one. If none becomes free in that time, or 64 comparisons per slot are already waiting, the request is answered `503` with `Retry-After: 1` — on the login form with a note that the server is busy, on `/mcp` as a JSON-RPC error — and logged at `WARN` as `authentication deferred: no password hash comparison could be started`, with `method` and `remote`. The credential was not checked, so the request is not a failed login: it is not counted in `toolmesh_logins_total` and does not use up the [failed-login limits](#login-throttling).

The default is half of the CPUs the process may use (in a container with a CPU limit, half of that limit), and at least one. Raise it on a deployment where many people log in with passwords at the same moment; lower it to reserve more of the machine for tool calls. There is no value that switches the limit off. The startup log line `bcrypt comparisons bounded` shows the value in effect.

## Client Registration

Before a user can log in, ToolMesh has to know the client that asks: what it calls itself and where it may be sent back to. An MCP client makes itself known in one of two ways. Registration works without a setting; metadata documents are off until you switch them on:

- **A client ID metadata document.** The client publishes its metadata as a JSON document at an https URL and uses that URL as its `client_id`. ToolMesh fetches the document when the client asks for authorization. Nothing is registered and nothing is stored. This is the way of MCP revision 2026-07-28. It is off by default: with `TOOLMESH_CIMD_ENABLED=true`, the metadata of the authorization server announces it as `client_id_metadata_document_supported`. See [Client ID metadata documents](#client-id-metadata-documents).
- **Dynamic Client Registration** at `/register`. The MCP specification keeps it for backward compatibility only, and ToolMesh keeps it as the fallback for clients that publish no document. See [Dynamic Client Registration](#dynamic-client-registration).

A client that knows both ways uses its document where the metadata announces that; otherwise, and always for an older client, it registers.

**Being known is not access.** Neither way signs anyone in. A client that registered, or whose document was accepted, gets the login page and nothing else. A token is issued only after a user has logged in on that page with a ToolMesh credential and confirmed where the authorization goes, and it carries that user's rights. A request without a token is answered `401` as before.

**The issuer in the answer.** The redirect that takes the authorization code back to the client carries the issuer of this server as `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), for clients of both kinds, and the metadata announces it as `authorization_response_iss_parameter_supported`. A client that talks to several authorization servers compares `iss` with the issuer it sent the user to, so that the answer of one server cannot be passed off as the answer of another. The value is the `issuer` of the metadata, character for character: `TOOLMESH_ISSUER` with one trailing slash. ToolMesh answers a failed authorization itself and never redirects with an error.

### Client ID metadata documents

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_CIMD_ENABLED` | `false` | `true` accepts a `client_id` that is the https URL of a client ID metadata document, and the metadata announces it. With `false`, such a `client_id` is an unknown client, nothing is fetched, and clients register. Must be `true` or `false`; anything else stops the server at startup. |
| `TOOLMESH_CIMD_HOSTS` | *(empty: any public https host)* | Comma-separated hosts a metadata document is fetched from: host names (`claude.ai`) or `*.example.com` for any subdomain, which does not include `example.com` itself. `*` alone says what the empty value means. An entry with a scheme, a port or a path stops the server at startup. Without `TOOLMESH_CIMD_ENABLED=true` the list has no effect. |

Switched on, a request to `/authorize` whose `client_id` starts with `https://` names such a client, and ToolMesh fetches that URL before anyone has logged in. Any visitor can cause the fetch, to a URL the visitor chose unless `TOOLMESH_CIMD_HOSTS` names the hosts, so every part of it is bounded:

- **Which URLs.** Only https, with a path other than `/`, without user information, query, fragment or `.` and `..` segments, written in ASCII (a host with other characters in its punycode form), at most 2048 bytes long, and with `TOOLMESH_CIMD_HOSTS` set only on a listed host. A URL on the host of this server (`TOOLMESH_ISSUER`) is refused. The specification of these documents advises against a query; ToolMesh refuses one.
- **Where the connection goes.** Only to public addresses, also for a listed host. ToolMesh resolves the host name itself and connects to the address it checked. A name that resolves to a loopback, private, link-local, carrier-grade NAT or otherwise reserved address, or to a cloud metadata address, is not reached. No redirect is followed, no proxy is used, and no cookie or credential is sent.
- **How much.** A fetch takes at most 5 seconds as a whole. The answer must have status `200`, be served as JSON (`application/json` or a type ending in `+json`) and be at most 16 KiB long.
- **How often.** One client address (an IPv6 address counts as its /64) causes at most 10 fetches a minute; a further request that would need one gets `429` with `Retry-After`. The count lives in Redis when it is connected, and in process memory otherwise and while Redis cannot be reached. An instance runs at most 16 fetches at once; a request beyond them gets `503` with `Retry-After: 1`. A request for a document that is still kept, and a request that is turned away before a fetch, do not count. Without a host list, a host that does not answer holds its fetch for the 5 seconds, so someone with a few dozen addresses can keep all 16 busy, and for as long as that lasts a client whose document is not kept at that moment cannot sign in. Registered clients and existing sessions are not affected. `TOOLMESH_CIMD_HOSTS` closes this: with it, nothing is fetched from a host a stranger chose.
- **When.** Only when a login could follow: after the `redirect_uri` of the request passed its own checks, `TOOLMESH_OAUTH_REDIRECT_HOSTS` among them, and only on a server that has a password login.

**The document.** It must be a JSON object in which

- `client_id` is the URL it was fetched from, character for character,
- `client_name` is given (at most 256 bytes) and `redirect_uris` lists at least one URI,
- there is no `client_secret`, and `token_endpoint_auth_method` is `none` or absent: ToolMesh serves public clients only, and a document that declares only another method, such as `private_key_jwt`, is refused instead of being served without it,
- `grant_types` includes `authorization_code` and `response_types` includes `code`, where they are given.

Other fields are ignored. A `logo_uri` is neither fetched nor shown.

**Redirect URIs.** The `redirect_uri` of the request must be one the document lists, compared as strings. There is one exception, the one OAuth makes for native clients ([RFC 8252, section 7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)): a loopback redirect URI (`http://localhost`, `127.0.0.1`, `[::1]`) matches with any port, because such a client learns its port when it starts and its document cannot name it. Only https and loopback http redirect URIs are redirected to, whatever a document lists, and `TOOLMESH_OAUTH_REDIRECT_HOSTS` applies as it does to registered clients.

**How long a document is used.** A fetched document is kept in the memory of the instance for as long as the `Cache-Control: max-age` of the response says (less its `Age`), but for at least 5 minutes and at most 24 hours. The 5 minutes also hold for a response that says `no-store` or nothing: the login page and its submission are two requests that need the same document. A redirect URI that a client removes from its document can therefore still be used for that long. An instance keeps at most 512 documents, and never a failed fetch or a refused document. Each instance fetches for itself, so an authorization that begins on one instance and continues on another needs no shared state.

**What the requester is told.** A request whose document cannot be used is answered `400` with `invalid_client` and is never redirected. When no document of the client was obtained (the fetch failed, the answer was not JSON, or it does not name the URL as its `client_id`), the description says only that: which of these it was would tell a visitor about hosts that only ToolMesh can reach. The reason is in the log, at `WARN` as `client metadata document not usable`, with `clientId`, `reason` and `remote`. For a document that is the client's own and cannot be used, the description names what is wrong with it. No answer repeats anything read from a response. A fetch that succeeded is logged at `INFO` as `client metadata document fetched`.

**On the login page.** Besides the redirect host, which the user confirms, the page names the host the document was read from, with the note that whoever can publish a document on that host can describe an application this way. Where the redirect goes to a loopback address, the page says that ToolMesh cannot tell which program on the device receives the access: any program there can present the same document.

**Who the caller is.** The caller id of such a client is its `client_id`, the URL: in the audit log and for caller classes. It is the same for every installation of the client and for every user. Grants of kits are therefore bound to the sign-in and not to the URL (see [Granting kits](#granting-kits)). A client that moves from registration to its document gets a new caller id with it: an entry in `caller-classes.yaml` for its registered identifier no longer matches, and the client falls into the default class. Do not put a client with loopback redirect URIs into a trusted caller class by its URL: any program on a user's device can present that URL.

**Turning it on.** Set `TOOLMESH_CIMD_ENABLED=true`. To find out what your clients present, leave `TOOLMESH_CIMD_HOSTS` unset at first: every fetch is logged at `INFO` as `client metadata document fetched` with the `clientId`, the URL of the document. Then name the hosts you saw in `TOOLMESH_CIMD_HOSTS` (Claude publishes its documents on `claude.ai`) and, where you use caller classes, enter the URLs there. While no host is named, the security posture summary at startup lists the open fetch as a relaxed control. Switch documents on only when the instance can open https connections to those hosts: a client that reads `client_id_metadata_document_supported: true` in the metadata uses its document, and may not fall back to registration when ToolMesh cannot fetch it. Both variables are read at startup. From the restart that switches documents off or narrows the hosts, the tokens of clients that are no longer accepted are refused with their next request and are not renewed.

**What it does not do.** Clients are not authenticated at the token endpoint, with or without a document. A document is not fetched again when a token is renewed: tokens keep working when the document changes or goes away, until they expire or are revoked.

### Dynamic Client Registration

The fallback for clients that publish no metadata document: such a client registers itself at `/register` (OAuth 2.0 Dynamic Client Registration, [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)) before the user logs in, and gets an identifier of its own. Registration takes no credential, so registered clients do not stay forever:

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_DCR_CLIENT_TTL` | `86400` (1 day) | Seconds a registered client is kept as long as it has not obtained a token. `0` keeps such clients forever; otherwise at least `600`, the time registration, login and code exchange need. |
| `TOOLMESH_DCR_CLIENT_IDLE_TTL` | `7776000` (90 days) | Seconds a client is kept after the last token issued to it. `0` keeps clients that obtained a token forever; otherwise at least `604800`, the lifetime of a refresh token. |
| `TOOLMESH_OAUTH_REDIRECT_HOSTS` | *(empty: any https host)* | Comma-separated hosts a client may use in `redirect_uri`: host names (`claude.ai`) or `*.example.com` for any subdomain. Applies at `/register` and again at `/authorize`, so it also covers clients registered before it was set. Loopback redirect URIs of native clients (`http://localhost`, `127.0.0.1`, `[::1]`) are always accepted. |

Both must be plain integers; anything else stops the server at startup.

- **Every token extends the client.** The code exchange after a login and every refresh set the client's expiry to `TOOLMESH_DCR_CLIENT_IDLE_TTL` from then on. A client in use refreshes its access token every hour and does not expire. A client that is idle for longer has to register again; until it does, the login answers `400` with `unknown client`.
- **Clients registered with an earlier version** carry no expiry. They get one with the next token issued to them; one that never obtains a token again stays.
- **Where it is kept.** In Redis the client's key expires with it; the file store (`oauth-state.json` in the data directory) drops it within 5 minutes of its expiry and does not restore an expired client after a restart.

- **Who gets the authorization.** Anyone can register a client with any https `redirect_uri`. The login page therefore names the `redirect_uri` host and requires the user to confirm it (see [Login Throttling](#login-throttling)). On a server that only serves known clients, such as Claude, set `TOOLMESH_OAUTH_REDIRECT_HOSTS` (for Claude: `claude.ai,claude.com`, plus loopback for Claude Code, which is always accepted).

### Tokens

An access token lives one hour, a refresh token seven days; every refresh issues a new pair.

- **Current identity.** Tokens are resolved against the configuration in force on every request and every refresh: `users.yaml` when it is loaded, the single-password owner otherwise. A change to `users.yaml` is in force 5 to 10 seconds after the file is saved (see [Changing Users and API Keys](#changing-users-and-api-keys)); the `TOOLMESH_AUTH_*` variables are read at startup. From then on, a user that was removed from `users.yaml`, or whose `password_hash` is no longer usable (for example `"!"`), loses access with the next request, and no refresh succeeds for it; changed roles, plan and company apply to existing tokens. In single-password mode the same holds when `TOOLMESH_AUTH_USER` changes.
- **Changed passwords.** Tokens are bound to a fingerprint of the credential the user logged in with: a short hash of the `password_hash` for `users.yaml`, a value derived with scrypt from `TOOLMESH_AUTH_PASSWORD` in single-password mode, so the token store never holds a fast hash of a plain password. A changed `password_hash` in `users.yaml` ends the sessions issued for the old password as soon as the change is in force: the access token is refused with its next request, the refresh token at its next refresh, and an authorization code from a login before the change is not exchanged. A changed `TOOLMESH_AUTH_PASSWORD` does the same after the restart that puts it in force.
- **Ending one user's sessions.** Give the user a new `password_hash`. Disabling the user with `password_hash: "!"`, or removing the entry, blocks their sessions while it lasts, but a token that is not presented in that time is only removed when it is: putting back the same `password_hash` later makes such tokens valid again until they expire. To end the sessions for good, set a new password when you enable the user again.
- **Tokens from before the upgrade.** Tokens issued by a version before v0.6.0 carry no fingerprint. They are refused, and their users sign in once more. The log lines `access token refused` and `refresh refused` then have the `reason` `token from before the password binding, sign in again`. Versions from v0.6.0 on bound such a token to the password in force at its next refresh, so a token kept alive since then has a fingerprint and is not affected.
- **Ending every session.** Clear the stored tokens while ToolMesh is stopped:
  - **Without Redis:** delete `oauth-state.json` in the data directory (`TOOLMESH_DATA_DIR`). It also holds the registered OAuth clients, so clients register again and every user signs in again.
  - **With Redis:** delete both the Redis keys `oauth:token:*` and `oauth:refresh:*` (for example `redis-cli --scan --pattern 'oauth:token:*' | xargs -r redis-cli del`, and the same for `oauth:refresh:*`; with the shipped Compose file, run `keydb-cli` inside the `keydb` service) and `oauth-state.json` in the data directory. Clearing only one of them is not enough: at startup ToolMesh copies the tokens from `oauth-state.json` back into Redis, and while running it reads Redis first. With several instances, stop all of them and delete the file at each: deleting the keys also deletes the marks of what was revoked, and an instance that keeps its file honors those tokens again. The registered clients stay in Redis and are written back to the file.
- **Revocation.** `POST /revoke` ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)) takes `token=<access or refresh token>` and revokes both tokens of the pair. It answers `200` also for an unknown token. Holding a token is enough to revoke it; the metadata advertises the endpoint as `revocation_endpoint`. Because the endpoint takes no credential, it answers one client address (an IPv6 address counts as its /64) at most 60 times a minute; further requests get `429` with `Retry-After`, unless the token is one the instance holds, which is revoked whatever the count. The count lives in Redis when it is connected, and in process memory otherwise and while Redis cannot be reached. A revocation holds through an outage of Redis: when a token is revoked, or a refresh token or authorization code is used, while Redis cannot be reached, ToolMesh notes it in `oauth-state.json`, does not honor the copy Redis kept once Redis answers again, and removes that copy within half a minute, or at the next start. Logins, token refreshes and client registrations keep working during the outage: what is written then is kept in `oauth-state.json` and copied to Redis within half a minute of Redis answering again. A start during the outage works the same way: ToolMesh runs on its file store, tries Redis every 5 seconds, logs `primary store reached` and uses it from then on. A Redis that accepts connections but does not answer is left alone for five seconds after a call to it timed out, so a request waits for it once and not for every call it makes. All this covers the tokens an instance holds in its own `oauth-state.json`. With **several instances** on one Redis, a token revoked or used at one instance is refused at every other: Redis keeps a mark in its place (a value that starts with `removed:`) for as long as the token would have lived, and an instance that finds it drops its own copy. That takes a Redis that answers and keeps its data: while an instance cannot reach Redis, and after Redis has lost its data, it does not learn what was revoked at another instance and honors its own copy until the token expires. A Redis that is at its `maxmemory` and evicts nothing takes no mark either; the token is removed there without one. All instances have to run a version that knows the marks (see the changelog). An instance that is asked about a token it does not hold while it cannot reach Redis answers `503` with `Retry-After` and `temporarily_unavailable`, at `/revoke` and at `/token`: the client tries again and keeps its token. An access token that has expired names its pair only at the instance that issued it, so a client that signs out later than an hour after its last refresh should send the refresh token.

Registrations are limited to 5 per hour from one client address (an IPv6 address counts as its /64). The counters live in Redis, so the limit holds across replicas. Without Redis they live in process memory and the limit applies per process, which the startup log reports as `dynamic client registration (/register) is rate-limited per process`. When Redis cannot be reached for a check, the count in process memory decides, which includes the registrations this process has seen in the current hour: an outage of Redis neither stops new connections nor lifts the limit. Each such registration is logged at `WARN` as `dcr rate limit: redis unavailable, registrations counted in process memory` with `error` and `remote`.

A registration is refused with `400` when its `client_name` is longer than 256 bytes (`invalid_client_metadata`), when it lists more than 16 `redirect_uris` or one longer than 2048 bytes (`invalid_redirect_uri`), or when its body is larger than 64 KiB.

## Audit

| Variable | Default | Description |
|----------|---------|-------------|
| `AUDIT_STORE` | `log` | Audit store: `log` (structured slog output, write-only), `sqlite` (append-only SQLite database in `data/audit.db`, queryable), or both, comma-separated: `log,sqlite` |
| `AUDIT_RETENTION_DAYS` | `90` | Retention period in days for the sqlite store — entries older than this are automatically deleted |
| `AUDIT_POLICY_SNAPSHOTS` | `false` | Record a response that a policy changed before and after the change, in full |

With `log,sqlite` every entry goes to both: the log line keeps reaching a
log pipeline such as Graylog, and the database answers queries, such as
those of [anchoring signed approvals](#anchoring-signed-approvals). A store
that fails to write an entry does not keep it from the other; ToolMesh logs
the failure. Queries go to the first store in the list that answers them.
An unknown name, an empty entry or a name given twice stops the start.

Both stores keep an entry's metadata; the `log` store writes it as a
`metadata` object in the `audit` line. It carries what the fixed fields
cannot: for kit grants the approver, the grant id and the kit, and for a
request the reason and the duration asked for (`ttl_requested`); for a call
the kits the caller held (`held_kits`), and for a denial the kits that would
have allowed it (`remedy_kits`).

**What an entry holds.** Only the `sqlite` store keeps the parameters of a
call; the `log` store writes them only where a policy changed them. The value
of a parameter whose name says that it is a secret (`password`,
`client_secret`, `x-api-key`, `access_token` and the like) is `[REDACTED]`,
also inside objects and lists, and so is the value of a pair such as
`{"name": "DB_PASSWORD", "value": "..."}`. A text over 4 KiB is cut to its
start, its size and its SHA-256 digest, and an entry keeps at most 64 KiB of
the texts in the parameters; of a call that authorization denied and of
`tell_me_my_rights`, 512 bytes of a text and 4 KiB in all. The calls that a
composite makes have no entries of their own; when a policy changes their
parameters, only the log says so.

**When it is written.** The entry of a call is written when the call has ended,
also when the caller has closed the connection by then or the `execute_code`
run it belongs to is over. At a shutdown, calls in flight have 10 seconds to
end; what runs then is canceled and recorded as failed. Give the container more
than that before it is killed (`stop_grace_period: 20s`, as in
`docker-compose.yml`). The lines of the `log` store have the level `INFO` and
are written at every `LOG_LEVEL`. When a store cannot write an entry, the call
is answered all the same: ToolMesh logs the failure and counts it in
`toolmesh_audit_write_failures_total` (see [metrics.md](metrics.md)).

**Changes by policies.** When a [policy](#gate-policies) changes the parameters
or the response, the entry names the policy, the phase and what it changed
(`params` or `response.content`). The `log` store writes this as a line
`audit.policy_modification`. Changed parameters are recorded before and after
the change, redacted and cut as above. Of a changed response the entry has the
size before and after the change and the SHA-256 digest of what the policy
left, both of the list of content blocks as JSON. What stood there before is
not recorded, since it is what a masking policy keeps from being passed on. To
check a new policy, set `AUDIT_POLICY_SNAPSHOTS=true`: entries then hold both
texts of a changed response in full (`before` and `after`). The security
posture summary at startup lists the setting while it is on.

## Authorization

Every tool call is checked before it runs: a direct call, each `api.*` call
inside a composite, and every tool listing (`tools/list`, `discover_tools`,
`toolmesh.discover` in Code Mode), which shows only the tools the caller may
execute, and in discovery also those a [kit](#kits) covers. A denied call
returns an error result and is audited with status `denied`. Callers can ask
what they may do with the meta-tool
[`tell_me_my_rights`](#asking-what-a-caller-may-do-tell_me_my_rights), and ask
for a kit with [`request_grant`](#granting-kits).

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_AUTHZ_MODE` | `embedded` | `embedded`: ToolMesh runs the checks itself, on a database in the data directory. `external`: checks go to an OpenFGA server you operate. `disabled`: no checks (see [below](#disabling-authorization)). |
| `TOOLMESH_AUTHZ_PRESET` | *(chosen at startup)* | Embedded mode: preset grants, `single-user`, `team` or `open` (see [Presets](#presets)). Ignored while the grants file exists. |
| `TOOLMESH_AUTHZ_CONFIG` | `/app/config/authz.yaml` | Embedded mode: the grants file. When it exists, its grants replace the preset. |
| `OPENFGA_API_URL` | `http://localhost:8080` | External mode: OpenFGA API endpoint. In Docker Compose use `http://openfga:8080`. |
| `OPENFGA_STORE_ID` | *(empty)* | External mode: store ID, required. |
| `OPENFGA_MODE` | *(empty)* | Deprecated. Read only while `TOOLMESH_AUTHZ_MODE` is not set: `restrict` selects `external`, `bypass` selects `embedded` and counts as an [upgrade](#upgrading-an-installation-that-ran-without-authorization). ToolMesh logs a warning while it is set. |

### Embedded mode

Nothing needs to be installed or set up. ToolMesh runs
[OpenFGA](https://openfga.dev) inside its own process and keeps its data in
`authz.db` in the data directory (`TOOLMESH_DATA_DIR`, default `/app/data`), next to a small
marker file, `.authz-bootstrap`. On the first start it creates the store and
the authorization model; a later version that changes the model writes the new
one on its first start. The data directory must be writable and should be
persistent, as it is in the shipped `docker-compose.yml`.

Who may call which tool is decided by **grants**. A grant names a subject and
what it may call. Subjects are the users, roles, plans and companies that
ToolMesh already knows from authentication: `username`, `roles`, `plan` and
`company` in `users.yaml`, `user_id`, `roles`, `plan` and `company_id` in
`apikeys.yaml`, and `TOOLMESH_AUTH_USER`, `TOOLMESH_AUTH_ROLES` and
`TOOLMESH_AUTH_PLAN` for the single password or API key. There is nothing to
keep in sync: a user who is moved to another plan in `users.yaml` is checked
against the grants of that plan with the next call.

The grants come from the first of these that applies:

1. the grants file (`TOOLMESH_AUTHZ_CONFIG`), when it exists;
2. the preset named in `TOOLMESH_AUTHZ_PRESET`;
3. the preset `open`, for an [upgraded installation](#upgrading-an-installation-that-ran-without-authorization);
4. the preset `team` when `users.yaml` or `apikeys.yaml` is loaded, otherwise
   `single-user`. When one of them comes into force while ToolMesh runs, the
   grants are applied again (see
   [Changing Users and API Keys](#changing-users-and-api-keys)).

The log line `authorization policy applied` shows the preset, where the grants
came from (`file`, `env`, `upgrade`, `default`) and how many there are.

#### Presets

| Preset | Who may call what |
|--------|-------------------|
| `single-user` | The owner (`TOOLMESH_AUTH_USER`, default `owner`) and every caller with the role `admin`: every tool. Nobody else: nothing. |
| `team` | As `single-user`, and plan `pro`: every tool; plan `free`: every tool whose DADL access classification is `read`. |
| `open` | Every authenticated caller: every tool. Reported as a relaxed control in the security-posture summary. |

With the defaults of the single password or API key (user `owner`, plan `pro`,
role `admin`), every preset lets that caller use every tool, as before.

#### Grants file

Copy `config/authz.yaml.example` to `config/authz.yaml`:

```yaml
preset: single-user        # optional: start from a preset

grants:
  - plan: pro
    backends: [github, deepl]
  - plan: free
    access: [read]
  - role: support
    tools: [zammad_list_tickets, zammad_get_ticket]
  - company: acme
    backends: [netbox]
  - user: alice
    all_tools: true

denies:                    # optional: blocks that win over every grant
  - user: alice
    tools: [stripe_create_refund]
  - role: contractor
    backends: [stripe]
```

Each grant names exactly one subject (`user`, `role`, `plan`, `company`, or
`everyone: true` for every authenticated caller) and at least one target:

- `all_tools: true`: every tool, including tools of backends added later.
- `backends`: every tool of these backends, by their name in `backends.yaml`
  (`echo` for the built-in tools). A grant covers the backend a call is
  actually routed to: with the backends `web` and `web_search`, a grant on
  `web` does not cover `web_search_query`.
- `tools`: single tools by their full name, `<backend>_<tool>`.
  `upload_file` and `create_upload_url` have no backend and are named as they
  are.
- `access`: every tool whose DADL access classification is one of these
  (`read`, `write`, `admin`, `dangerous`, or a custom value). Tools without a
  classification, which includes most tools of MCP backends, are not covered.

A **deny** has the same form as a grant and blocks what it names for its
subject, whatever any grant or the preset allows: a deny always wins. Use it to
take single tools or backends away from a subject that otherwise has all of
them, for example `alice` above, who keeps every tool except
`stripe_create_refund`. A denied tool is refused with an error, audited as
`denied`, and no longer listed for that caller. Only the grants file has
denies; presets have none.

ToolMesh reads the file at startup and again within a few seconds of every
change, including when it is created or removed. A file that does not parse,
or a grant or deny that names no subject or no target, stops the server at
startup; on a later change it is reported in the log and the rules stay as
they were. Calls that start after a change has been applied are checked
against the new rules. While a change is applied, no call is allowed that
neither the old nor the new rules allow.

#### Kits

A **kit** is a named bundle of tools that a caller is granted as a whole and
for a limited time, instead of tool by tool: for example everything a network
diagnosis needs to read. Kits are defined in the grants file:

```yaml
kits:
  net-diag-read:
    description: "Network diagnosis (read-only)"
    warning: "Production systems."
    grants: [graylog:read, unifi:read, netbox:read, checkmk:read]
    tools: [netbox_get_device]
    ttl_default: 4h
    ttl_max: 24h
```

- `description` (required): what the kit is for, in plain language. It is
  what callers see, and what a person granting the kit reads.
- `warning`: shown with the description.
- `grants`: what the kit covers, as scopes. `"*"`: every tool. `<backend>`:
  every tool of a backend. `<backend>:<access>`: the tools of a backend with
  this DADL access classification. `"*:<access>"`: the tools with this
  classification on any backend. Quote scopes that start with `*`.
- `tools`: single tools by their full name, `<backend>_<tool>`.
- `ttl_default`, `ttl_max`: how long a grant of the kit lasts by default and
  at most (`10m`, `4h`). Shown to callers. A kit without `ttl_max` is granted
  for at most 24 hours, so its `ttl_default` must not exceed that.

Kit names are slugs: letters, digits, `.`, `_` and `-`, at most 64
characters. In the authorization model a kit is a role. Its holders may
execute what it covers, and holding it is passed with each check, so a kit
ends without anything to clean up. A deny wins over a kit as over every grant.
`<backend>:<access>` covers exactly the tools of that backend with that
classification: holding a kit for `graylog:read` and one for `unifi:write`
does not add up to `graylog:write`.

**A kit replaces the pre-execution gate.** A call that a held kit covers
passes the [gate](#gate-policies) on the approver's word: every
pre-execution policy without the directive `// toolmesh: enforce-with-kit`
is skipped for it, and only policies with the directive, meant for parameter
filters, still run. A kit granted in part covers only its granted entries.
The audit entry of such a call carries `kit_applied` (the kit) and
`gate_skipped` (the policies), and the log shows `kit replaces the
pre-execution gate`. Denies decide before the kit is looked at, and the
post-execution gate (masking, field filters) runs for every call. A call
the gate refuses is answered, as an authorization denial is, with the kits
that would lift the refusal, and its audit entry carries `remedy_kits`;
where kits exist and none lifts it, the answer says so.

A kit allows nothing by itself: a caller holds it once an approver has
approved its request, until the grant ends (see [Granting kits](#granting-kits)).
The definitions also shape what callers are told:

- Discovery (`discover_tools`, `toolmesh.discover`, `toolmesh.describe`) lists
  the tools a kit covers along with those the caller may call, marked
  `grant_required: kit <name>`. Kits therefore also decide which tools a
  caller sees without being allowed to call them; a tool that no kit covers
  stays hidden from a caller who may not call it.
- A denied call names the kits that would allow it, and the audit entry of the
  denial records them (`remedy_kits`).
- [`tell_me_my_rights`](#asking-what-a-caller-may-do-tell_me_my_rights) gives
  the kits per tool and the smallest set that covers a task.

Kits apply in embedded mode only. An invalid kit is reported like an invalid
grant.

#### Granting kits

A caller asks for a kit with the meta-tool `request_grant`, a person approves
the request, and the caller holds the kit until the grant ends. The
authorization engine stays the only place that decides: at every check, the
kits the caller holds are passed with the check, like its roles. A grant
therefore ends by itself, and revoking it takes effect with the next call.

**Approvers** are listed in the grants file. Each has a name and a key of its
own: the SHA-256 of a bearer key for the [approver API](#approver-api), a
signing address for the [approval page](#approval-page), or both:

```yaml
approvers:
  - name: alice@example.com
    key_sha256: "<SHA-256 of the key, 64 hex characters>"
  - name: bob@example.com
    address: bc1q0xcqpzrky6eff2g52qdye53xkk9jxkvrh6yhyw
    kits: [net-diag-read]
```

```bash
key=$(openssl rand -hex 32)   # the approver's key; hand it over securely
printf %s "$key" | sha256sum  # the key_sha256 for the grants file
```

The `address` is a native segwit P2WPKH address (`bc1q…`; `tb1q…` and
`bcrt1q…` work as well). The approver signs with its private key; ToolMesh
stores only the address and never sees the key. No coins and no blockchain are
involved: the key only signs statements (BIP-322). Make one on the approval
page under "Set up a signing key" (`https://<toolmesh>/approve/`), or use the
address of a native segwit account of a wallet that signs BIP-322 messages.
Taproot (`bc1p…`) and script addresses are refused.

`kits` limits an approver to the named kits, which must be kits the file
defines; without it an approver may approve every kit. An approval of
another kit is refused (`403` on the approver API, an error on the approval
page) and recorded in the audit trail as a failed `grant_approve`, and the
approval page offers only approvers who may approve the request's kit.
Denying and revoking are open to every approver, as they only take rights
away.

An approver key works only on the approver API below, and the credentials MCP
callers connect with do not work there, so an agent cannot approve its own
request. Do not give an agent an approver key or signing key. The MCP
endpoint refuses an approver's key as a bearer credential, logged as
`bearer refused: it is the key of an approver`, whatever `apikeys.yaml`
holds, also an entry known only by its `key_hash`. An approver whose key is
`TOOLMESH_API_KEY` or `TOOLMESH_AUTH_PASSWORD` is refused. One whose key is
an entry of `apikeys.yaml` with a `key_sha256` stops the server at startup;
later, after a change of either file, it is applied and logged at `ERROR`,
so that such a clash cannot block other edits of the file, such as the
removal of a leaked approver key. Never reuse a key either way, and never use
an approver key as a password in `users.yaml`, where only its bcrypt hash is
known and no check can find it. Names are slugs or e-mail addresses; neither
names, keys nor addresses may repeat.
Without approvers, `request_grant` tells callers that no kit can be granted,
and ToolMesh logs a warning when the file defines kits.

Changes to `approvers:` apply within seconds, like the rest of the file. An
edit that cannot be applied, because the file does not parse, an approver is
refused or writing the rules fails, stops the server at startup; later, it is
logged and the previous approvers stay in force, as grants and denies do.
ToolMesh tries again only when the file changes again. After removing an
approver key that may have leaked, check that the log shows the line
`authorization policy applied` for that edit, with the new number of
`approvers`; until then the old key still approves.

**Asking.** `request_grant({kit, reason, ttl})`. ToolMesh lists it as an MCP
tool only while kits are defined, and many clients keep the tool list they got
when they connected. Inside `execute_code` the same calls are always there:
`toolmesh.request_grant({...})` and `toolmesh.tell_me_my_rights({...})`.

- `kit`: the kit's name, as `tell_me_my_rights` names it.
- `reason` (required, at most 500 characters): the task and, if there is one,
  the ticket. Approvers see it marked as the requester's own statement. Line
  breaks become spaces; control and format characters (such as bidirectional
  overrides and zero-width characters) are removed.
- `ttl` (optional, such as `30m` or `4h`): how long the caller needs the kit.
  Without it the kit's `ttl_default` applies, or one hour; no more than its
  `ttl_max` is granted, or 24 hours when it sets none. The maximum counts as
  it is when the request is approved.

The answer is a request id of ten characters and a fingerprint such as
`0873-D5E5-9D1B-2DB7`, which the caller hands to the person it works for.
When an approver has a signing address and `TOOLMESH_ISSUER` is set to the
address ToolMesh is reached at, the answer also carries `approval_url`, the
link to the [approval page](#approval-page). The answer's `note` repeats the
link and the fingerprint word for word, so that an agent which passes the note
on passes the link on. A request waits 30 minutes for a
decision, then lapses. Asking again for a kit that is still pending returns
the pending request; a caller may have at most five requests pending at a
time. With the request, ToolMesh records for each entry of the kit how many
tools it covers and how many of them the caller cannot call yet; approvers
see these counts. The totals of the approval page count a tool once, also when
several entries cover it.

**Who holds a grant.** The requesting user, as the caller it connected as:
the `caller_id` of an API key, or the OAuth client. An API key without
`caller_id` binds the grant to that key itself (shown as `grant_key`), so two
such keys of one user do not share grants. An OAuth client that names itself
by a [client ID metadata document](#client-id-metadata-documents) has the
same `client_id` in every installation, so its grant is bound to the sign-in
it was requested in (a `grant_key` that starts with `login-`): another
sign-in through the same client does not hold it. The grant survives a token
refresh; other connections of the same user do not hold it. A grant of the
whole kit with an approver key gives the kit as it is defined at the time of
each call: a kit removed from the file allows nothing any more, and a changed
kit applies with its new content. A grant of **part of a kit** (some of its
`grants` scopes and `tools`) and every grant approved on the approval page
cover the entries the approval named and no others: entries removed from the
kit later allow nothing, entries added later are not part of it. A deny wins
over a part as over a kit.

**Where grants live.** In Redis when ToolMesh is connected to one
([`REDIS_URL`](#redis)): requests and grants survive a restart and are shared
between instances. Without one (`REDIS_URL=none`, or no `REDIS_URL` and no
Redis on the same host that answers at the start) in process memory: a restart
ends all requests and grants, and every caller is back to its steady-state
rights. Set `REDIS_URL` when you use a Redis on the same host as well: without
it, a start that does not reach that Redis falls back to process memory, and
grants made before are in force again after the next start. A store that
fails is logged and contributes no kits.

When `REDIS_URL` names a Redis that does not answer at the start, kits are not
available until it does: a request, an approval, a denial and a revocation
fail, on the approver API with `503`, and nobody holds a kit. Redis may hold
grants from before, and a revocation that found nothing to revoke would let
them come back. ToolMesh tries every 5 seconds and logs `Redis reached, kits
can be requested and granted`.

**Audit.** Every request, approval, denial and revocation is recorded, with
backend `toolmesh` and the tool `request_grant`, `grant_approve`, `grant_deny`
or `grant_revoke`. The entry carries the user and caller the grant is for, and
in its metadata the grant id, kit, duration, expiry and, for the approver
actions, the approver. An approval records how it was given (`approved_with`:
`key` or `signature`) and, for part of a kit, the entries granted
(`part_grants`, `part_tools`). An approval on the approval page also records
the address, the signature, the statement and its SHA-256 (`statement_sha256`),
so that it can be verified later; a refused signature is recorded as an error,
with the address it came from (`remote`) and the name of the approver it
claimed to be from (`approver_claimed`). A call made while the caller holds
kits records them in its metadata (`held_kits`, a kit held in part marked
`(part)`); when one of them covers the tool, `kit_applied` names it and
`gate_skipped` the pre-execution policies it replaced (see [Gate
policies](#gate-policies)).

#### Approver API

On the ToolMesh port, with the approver key as bearer credential:

| Request | Effect |
|---------|--------|
| `GET /grants` | Pending requests and active grants |
| `GET /grants/<id>` | One request or grant |
| `POST /grants/<id>/approve` | Grant the kit. Optional body: `{"ttl": "1h"}` to grant it for another duration than requested, up to the kit's `ttl_max` (24 hours without one); `{"grants": ["graylog:read"], "tools": [...]}` to grant only these entries of the kit, exactly as the kit lists them |
| `POST /grants/<id>/deny` | Reject a pending request |
| `POST /grants/<id>/revoke` | End an active grant now |

```bash
curl -s -H "Authorization: Bearer $APPROVER_KEY" https://toolmesh.example.com/grants/k3m9x2p7qa
curl -s -X POST -H "Authorization: Bearer $APPROVER_KEY" https://toolmesh.example.com/grants/k3m9x2p7qa/approve
```

Each request and grant shows the kit's description, warning and scope from
the grants file next to who asked, why, and for how long, and a pending
request its fingerprint, tool counts and approval link. Like the reason,
`caller_name` is the requester's own statement: an OAuth client chooses its
name itself. It is cleaned like the reason and cut to 128 characters. Approving a kit the
caller already holds replaces that grant. A grant keeps its request id, so
the same id revokes it, whether it was approved here or on the approval page.

#### Approval page

`https://<toolmesh>/approve/<id>` shows a pending request to whoever has the
link and lets an approver with a signing address approve it. The page needs
no login: approving takes a signature by the key of an approver's address.

- **What it shows** comes from ToolMesh, the plain answers first: whom the
  grant is for (user and connection), the risk of what the kit allows (high,
  elevated, medium or low, after the most far-reaching access class among the
  entries kept), how many actions would be new to the caller, the duration
  and the fingerprint. Compare the fingerprint with the one the agent
  reported, over the channel you work with it in, to know that the link
  shows its request. Then come the kit's description and warning, and the
  reason and the client name, marked as the requester's own statements.
  Under "Technical details" are the request's id and times and the kit's
  entries, grouped by what they allow (every access class first, then
  dangerous, admin, other, write, read), with the tools each covers and how
  many of them are new to the caller.
- **Narrowing.** Keep the kit as requested, take it without its dangerous
  entries, or untick the backends the task does not need. Single entries can
  be switched off under "Technical details". The grant then covers only the
  entries that stay on. What an approver took out stays out when they choose
  to go without the dangerous entries as well. The page offers the backends when the kit names
  several and has no entry for every backend, such as `"*:admin"`: that entry
  would still cover a backend that is unticked. So list the backends in a kit
  one by one where approvers should be able to choose. A single tool goes
  with the backend its calls are routed to; one that no backend claims is
  listed under "Single tools".
- **Duration.** The page offers the duration requested and steps from 5
  minutes to 24 hours up to the kit's `ttl_max` (24 hours without one);
  "Other" takes whole minutes or hours up to that maximum. A grant may be
  shorter or longer than requested, never longer than the maximum.
- **The statement.** For these choices ToolMesh writes a statement, plain text
  that names this ToolMesh, the request and its nonce, the approver and
  address, the kit, the entries granted and left out, the duration, whom the
  grant is for and the reason. The page shows it as it is, under "Show the
  exact text you sign", and it is what is signed. ToolMesh writes it again from
  the stored request to verify the signature, so nothing the page or the
  requester adds can change it.
- **Signing.** Paste the private key (WIF or 64 hex characters) and press
  and hold the button to sign in the page; the key stays in the browser and
  only the signature is sent.
  Or copy the statement into a wallet that signs BIP-322 messages and paste
  the signature (with or without the `smp` prefix). On a page served over
  plain HTTP (other than localhost) the key field is disabled: use HTTPS.
- **Languages.** The page speaks English, German, French, Spanish and
  Japanese. It follows the browser's language; `?lang=de` picks one, and the
  language switch keeps the choice in the browser. The statement stays
  English: it is what ToolMesh verifies and records. In the other languages
  the page shows a reading aid beside it, line by line, which is not part of
  what is signed. The kit's description and warning appear as the grants
  file has them, and the requester's reason is never translated. The texts
  are in `internal/grants/web/i18n/<code>.json`; a file there adds a
  language, with the keys of `en.json`.
- **Once.** A signature approves its request once: approving takes the
  request from the store, and a statement names one request and its nonce.
- **Limits.** Refused approvals (a signature that does not verify, or
  choices that do not fit the request) are limited within 15 minutes to 5 per
  request and source address, 10 per request and 20 per source address;
  beyond that the page answers `429` with `Retry-After`. A successful
  approval clears the request's counters. The counters work like those of
  [login throttling](#login-throttling), with the same source address
  (see [Client address](#client-address)) and in Redis when it is
  connected, but apart from them: refused signatures never use up the login
  limits. An approval of a request that is not pending answers `404`, counts
  against no limit and leaves no audit entry, only a log line at `debug`
  level: it needs no credential, and it changes nothing.

The page loads only its own style sheet and scripts, which are part of the
ToolMesh binary (Content Security Policy `default-src 'none'`, no other
origin, no framing). Messengers that show link previews get a summary from
ToolMesh (kit, user, duration, tool counts, fingerprint), never the reason.
`/approve/` without an id offers the key setup only.

Set `TOOLMESH_ISSUER` to the address approvers reach ToolMesh at; it is the
base of the links in `request_grant` and the ToolMesh a statement names.
Without it, `request_grant` gives no link, and statements name the address
the page was loaded from.

#### Anchoring signed approvals

A signed approval proves what an approver approved only as long as nobody
can forge the signature. Should secp256k1, the curve of BIP-322 signatures,
ever be broken, an approval made before would look the same as one forged
after. So ToolMesh keeps every approval signed on the approval page and
anchors it with [OpenTimestamps](https://opentimestamps.org): the anchor
proves that the approval existed before a certain Bitcoin block was mined,
and it rests on SHA-256 and Bitcoin's proof of work, not on any signature.
A forgery made after a break cannot have an anchor from before it.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_GRANT_ANCHOR_CALENDARS` | the four public calendars below | Comma-separated `https` URLs of OpenTimestamps calendars, or `none` to keep and anchor nothing |

The default calendars are `https://alice.btc.calendar.opentimestamps.org`,
`https://bob.btc.calendar.opentimestamps.org`,
`https://finney.calendar.eternitywall.com` and
`https://btc.calendar.catallaxy.com`, run by three operators.

- **What leaves ToolMesh.** A SHA-256 digest of each approval, sent to
  each calendar with the user agent `ToolMesh`. The calendars also see the
  address ToolMesh connects from and when, so they learn when this
  installation approves something. Nothing at all is sent without signed
  approvals.
- **What is kept.** Right after an approval, ToolMesh writes a record of it
  to `grant-anchors.db` in the data directory, created readable by its
  owner only: the statement as it was signed, the signature, the address
  and the time of the approval. The approval does not wait for the
  calendars, and it stands when the record cannot be written within five
  seconds; the log then has an error, and the audit trail has the same
  data, which the next start takes over (below). Records are never
  deleted: they are the evidence. A statement names the user and the
  requester's reason, so the file holds personal data for as long as you
  keep it.
- **How it is anchored.** The record is anchored at once, as a window that
  starts and ends with it: the root of a merkle tree after RFC 6962 over the
  records of a span of time, today one record. Each calendar answers with a
  promise and puts it into Bitcoin within hours. ToolMesh asks the calendars
  every 30 minutes for the rest of the proof, until each calendar that
  promised has delivered. A record no calendar took is submitted again
  every 10 minutes, with one warning in the log per round. A calendar that
  holds no promise, such as one that failed at the first submission, gets
  the root at every ask, and the window waits for it until a day after the
  calendars first took the root. A calendar that
  has not put the root into Bitcoin two days after it was last submitted to
  it gets the root again, and its new promise replaces the old one. 14 days
  after the calendars first took the root ToolMesh stops asking; if no
  calendar has delivered by then, it logs an error, and the record stays
  kept. Each calendar's proof is also part of the window's proof, from
  which ToolMesh restores it should it become unreadable.
- **Calendars.** Give calendar URLs, not the aggregators the
  OpenTimestamps client uses (`a.pool.opentimestamps.org`): an answer may
  name only the calendar that gives it. Upper and lower case in the host
  and the port 443 make no difference. ToolMesh keeps each calendar's proof
  of a window apart, with a budget of 6 KiB, so that no calendar can crowd
  out another. It reads at most 10,000 bytes of an answer and takes at most
  eight attestations from it. The answer to a submission must be at most
  2 KiB, make one or two promises of that calendar, none at the submitted
  digest itself, and name no Bitcoin block. The answer to an upgrade must
  name a Bitcoin block and make no new promise. No answer may make the
  proof nest deeper than 192 operations.
  Anything else is refused, with one warning per calendar and round; the
  other calendars' answers are kept either way.
- **Approvals from before.** At every start ToolMesh takes the signed
  approvals from the audit trail that it does not keep yet, those within
  `AUDIT_RETENTION_DAYS` when `AUDIT_STORE` has `sqlite`, checks their
  signature and anchors them, up to 256 in one window. Their anchor proves
  when they existed from the time they are anchored on, not from their
  approval.
- **What it does not do.** It keeps the evidence of approvals made before a
  break; approvals made after one need another signature scheme. The time
  of the approval in the record is ToolMesh's statement; the anchor proves
  only that the record existed before the block. Approvals with an approver
  key on the [approver API](#approver-api) carry no signature and are not
  anchored, and neither is the rest of the audit trail.

`toolmesh proof` lists, exports and checks the evidence. It needs neither
the configuration nor a running ToolMesh:

```bash
# The approvals ToolMesh keeps, and how far their anchors are
docker compose exec toolmesh /toolmesh proof list

# Write <id>.approval.txt and <id>.approval.txt.ots to ./data
docker compose exec toolmesh /toolmesh proof export -out /app/data <id>

# Check the signature and the Bitcoin blocks, anywhere
toolmesh proof verify -esplora https://blockstream.info/api <id>.approval.txt
```

`verify` checks that the record is a ToolMesh approval, that the statement
names the address, and that the signature is the BIP-322 signature of the
statement by that address's key. Then it follows the proof from the
record's digest to each Bitcoin block it reaches and compares the block's
merkle root, fetched from the Esplora API given; without `-esplora` it
names the merkle root each block must have, to compare with your own node.
It trusts the Esplora server for the header of a block at a height: ask a
second one, or your own node, for evidence that matters. It checks at most
16 blocks of a proof and gives up after two minutes. It exits with 0 when
the approval is proven, 1 when something does not hold, and 3 while the
proof has not reached Bitcoin or no block was checked; export again later
to get the finished proof. `list` and `export` show the block a calendar
names without checking it. The approver's name is what the statement
says; compare the address with the approver's in the
[grants file](#grants-file) of the time.

The files stand on their own. The record is text: a header, the time of
the approval, where it was recorded from, the address and the signature,
an empty line, `Statement:` and the statement exactly as it was signed. The
proof is a regular OpenTimestamps file: the
[OpenTimestamps client](https://github.com/opentimestamps/opentimestamps-client)
checks it with `ots verify -f <id>.approval.txt <id>.approval.txt.ots`
against a Bitcoin node, and any BIP-322 verifier checks the signature of the
statement. ToolMesh accepts only proofs whose operations are SHA-256,
append and prepend.

#### Upgrading an installation that ran without authorization

Up to version 0.4, authorization was off unless `OPENFGA_MODE=restrict` was
set. So that an upgrade does not lock anybody out, ToolMesh treats the first
start of the embedded engine as an upgrade when `TOOLMESH_AUTHZ_MODE` is not
set and either `OPENFGA_MODE=bypass` is set or the data directory holds
`oauth-state.json` (OAuth clients and tokens) or `audit.db` (the audit trail
with `AUDIT_STORE=sqlite`) of an earlier run. Other files in the directory do
not count: a first start that ended early, by a mistake in `backends.yaml` for
example, leaves some too. ToolMesh then records the preset `open`, logs a warning,
and reports it in the security-posture summary on every start: every
authenticated caller may still call every tool. The record stays until you set
`TOOLMESH_AUTHZ_PRESET` or write a grants file.

An installation that ran with its own OpenFGA server
(`TOOLMESH_AUTHZ_MODE=external`) had authorization. Versions after 0.7.0
record that in the data directory (`.authz-bootstrap`), so that a later change
to the embedded engine is no upgrade. For one that ran up to 0.7.0 only, set
`TOOLMESH_AUTHZ_PRESET` with the change.

An installation whose callers only ever used API keys and whose audit trail
goes to the log has neither file. It starts with the
[default preset](#presets), so callers from `apikeys.yaml` get the rights of
their plan. To keep every tool open to them for now, set
`TOOLMESH_AUTHZ_PRESET=open`.

To have an upgraded installation start with the restrictive defaults instead,
set `TOOLMESH_AUTHZ_MODE=embedded` before the first start of the new version,
or set `TOOLMESH_AUTHZ_PRESET`.

#### Operations

- **Back up** `authz.db` and `.authz-bootstrap` with the rest of the data
  directory. The grants are written from configuration at every start, so a
  lost `authz.db` is created again without losing anything; the marker file
  keeps the upgrade decision of the first start, so an existing data directory
  is not taken for an upgrade a second time.
- **One process per data directory.** Two ToolMesh instances must not share
  one `authz.db`.
- **Cost.** A check takes about 0.5 to 0.6 ms. A tool listing does not check
  every tool on its own: tools without grants or denies of their own that
  share a backend and access classification are decided once, so filtering a
  listing of 3,000 tools takes about 115 ms.

### External mode

`TOOLMESH_AUTHZ_MODE=external` sends every check to an OpenFGA server you
operate (`OPENFGA_API_URL`, `OPENFGA_STORE_ID`), for example one that several
applications share. ToolMesh only reads from it: it writes neither a model
nor a tuple, and presets and the grants file do not apply. Each check asks
whether `user:<user ID>` has the relation `can_execute` on
`tool:<backend>_<tool>`; the model and tuples are yours.
`config/openfga/` holds an example model, tuples and a setup script.

### Disabling authorization

`TOOLMESH_AUTHZ_MODE=disabled` is the only way to switch the checks off.
Every authenticated caller may then call every tool. Authentication still
applies. ToolMesh reports it in the security-posture summary on every start
and records an audit entry with the status `authz_disabled` (tool
`toolmesh_authz`), so the audit trail shows from when on calls went
unchecked.

### Asking what a caller may do: `tell_me_my_rights`

Next to `discover_tools` and `execute_code`, ToolMesh lists the meta-tool
`tell_me_my_rights`. It tells the caller what it may do and decides nothing:
every call is checked again when it runs.

- Without arguments: per backend, how many tools the caller may call, how
  many a kit would add, and which kits; for `upload_file` and
  `create_upload_url`, which belong to no backend, the verdict.
- `backend: "<name>"`: the verdict for each tool of that backend.
- `tools: [...]`, the preflight (at most 500 tools): one verdict per tool,
  `allowed`, `escalatable` with the kits that would allow it, or `denied`,
  and the smallest set of kits found that covers every escalatable tool. An
  agent that checks all tools of a task first can then ask once for what it
  lacks, instead of collecting denials call by call.

The verdicts take the [gate policies](#gate-policies) into account, as a
call meets them after the authorization step: the pre-execution policies are
asked about every tool the caller may call or get through a kit, with the
kits the caller holds, no parameters and `ctx.preflight` set. A tool a
policy refuses is `escalatable` through the kits that cover it and with
which the gate passes (a held kit replaces the gate, except for policies
with the directive `enforce-with-kit`), or `denied` when no kit does; the
reason names the policy and its message. Discovery (`discover_tools`,
`toolmesh.discover`) does not ask the policies: its `grant_required` marker
comes from the kit definitions alone.

The policies are asked about one tool after the other: the overview asks
about every tool the caller may call or get through a kit, `backend` about
the tools of that backend, the preflight about the tools named. When the
caller gives up meanwhile, for example a client whose request timed out or
a script that reached its time limit, they stop, and the call ends with an
error such as `tell_me_my_rights: context canceled` instead of an answer
that left tools out.

Every answer also lists the kits the caller holds (`grants`, with id, expiry
and time remaining) and its pending requests (`requests`, each with its
approval link and fingerprint, so that the link can be handed over later), and
describes these kits with their warnings.

The built-in tools ToolMesh lists (`discover_tools`, `execute_code`,
`tell_me_my_rights`, and `request_grant` where offered) are `allowed` in a
preflight: ToolMesh runs them itself, without the authorization step and the
gate policies, and checks every tool that `execute_code` calls when it calls
it. The tools of the file broker, `upload_file` and `create_upload_url`, are
checked like the tools of a backend and get their verdict here (see [Rights of
the file tools](#rights-of-the-file-tools)). The answer shows only the tools
the caller may call or get through a kit. For any other name a preflight says
`denied` with the reason `unknown tool`, both when no tool has the name and
when the caller may not see the tool, so that it does not tell whether the tool
exists. Every call is recorded in the audit trail (tool `tell_me_my_rights`,
backend `toolmesh`): the answer is the first thing an agent that was taken over
would look up. In external mode there are no kits, so the verdicts are
`allowed` and `denied`; with authorization disabled, every tool is `allowed`
unless a policy refuses it.

## Gate Policies

The gate runs JavaScript policies (goja) on every tool call: in the
**pre-execution** phase with the tool name and parameters, before the
backend is called, and in the **post-execution** phase with the response.
Every `.js` file in the policies directory is a policy; policies run in file
name order, and a policy rejects a call by throwing. Nested `api.*` calls
inside a composite go through the pre-execution phase as well. For REST
backends the parameters a policy sees have passed the check against the
declared DADL types (see [Requests to REST backends](#requests-to-rest-backends)),
with declared defaults filled in, numeric strings converted to numbers and
numbers or booleans for string parameters converted to their text (`"42"`),
so a policy sees what the API receives. Write numeric comparisons with
`Number(ctx.params.x)` anyway: an integer beyond 2^53 stays a string to keep
it exact. Only top-level parameters are checked; values nested inside an
object or array parameter arrive as the caller sent them. Tools of MCP
backends and units are not checked against a declaration: their policies see
the caller's arguments, which are also what the MCP server receives.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_POLICIES_DIR` | `/app/policies` | The policies directory. The shipped `docker-compose.yml` mounts `./config/policies` there; examples are in `config/policies/examples`. |
| `GATE_EVALUATORS` | `goja` | The evaluator chain, comma-separated. |

A policy sees one object, `ctx`:

| Field | Content |
|-------|---------|
| `ctx.phase` | `"pre"` or `"post"` |
| `ctx.tool` | The tool's full name, `<backend>_<tool>`, or `upload_file` or `create_upload_url` |
| `ctx.toolAccess` | The tool's DADL `access` classification; `""` without one; `write` for `upload_file` and `create_upload_url` |
| `ctx.params` | The parameters. Changes made in the pre-execution phase reach the backend, and the audit entry [says so](#audit). A policy that leaves no object there refuses the call |
| `ctx.user` | The caller: `userId`, `companyId`, `roles`, `plan`, `authenticated`, `callerId`, `callerName`, `callerClass` |
| `ctx.response` | The result, in the post-execution phase; changes to `content` reach the caller and are recorded. An empty array, `null` or a deleted `content` withholds the result; any other value that is no array refuses the call. A failed call has its error text there, and a script gets `api_message` and `provider_code` of the error as the policies left them in it. Changes to the other fields have no effect. `null` in the pre-execution phase |
| `ctx.kits` | The kits the caller holds, whole or in part, by name; an empty array without any |
| `ctx.kitCovered` | `true` when one of them covers the tool |
| `ctx.preflight` | `true` when ToolMesh asks whether a call would pass without making it: for the verdicts of `tell_me_my_rights`, where `ctx.params` is empty, and to name the kits that would lift a refusal. Nothing runs or is recorded, and changes to `ctx.params` are discarded. A policy that requires a parameter should not refuse a preflight for its absence |
| `ctx.rateLimitExceeded(n)` | Whether the caller made more than `n` calls in the last hour |

What a policy leaves in `ctx` is read like `JSON.stringify` reads it: a
property that is not enumerable is left out, and so is a block that `delete`
took out of `content`. A number that is not exact as a float, such as a
`BigInt` above 2^53 can be, refuses the call; set such a number as a string.
A call whose policy runs for more than 5 seconds is refused. So is a call or
result that would take more than about 128 MB as objects of the policy: some
100,000 lists and objects, 250,000 members of objects or 500,000 numbers in
lists. Those that take more than 1 MB count together, 128 MB for one user and
256 MB for all: a further one waits up to 5 seconds and is refused then. The
text of a result is a single value, however long it is.

Policies load at startup. The log shows one line `loaded policy` per file,
and a warning for every tool-name literal in a policy that matches no
registered tool, a branch that would never fire.

Each policy is compiled once when it loads. Every evaluation runs it in a
fresh runtime of its own: a policy keeps no state from one call to the next,
and policies share none, so a global variable or a change to a prototype
lasts for one evaluation of one policy. A policy that does not compile is
logged as the error `policy does not compile, every call it runs for is
refused` and refuses each call it runs for with its `SyntaxError`. A policy
with a tagged template (`` String.raw`…` ``) is compiled for every evaluation
instead, as the template's strings array would be shared between runtimes;
the start log names it with the warning `policy uses a tagged template and
is compiled for every evaluation`. Compiling costs most for regular
expressions, so such a policy slows every call it runs for.

A policy's refusal of a call is logged as the warning `policy rejected
request`, with the policy, the tool, the user and the error. A refusal in a
preflight is logged at debug level only, as `policy rejected preflight`:
one overview of `tell_me_my_rights` asks the policies about every tool the
caller may use.

**Directives.** A policy declares how it relates to kits in its header
comment, the comment lines at the top of the file before the first line of
code, with a line of the form:

```javascript
// toolmesh: enforce-with-kit
```

- Without the directive a policy **yields to a kit**: when a kit the caller
  holds covers the tool, the policy is skipped in the pre-execution phase.
  This is the default, and the right choice for rules at tool granularity,
  such as a caller class that may not use write tools or a read-only
  posture: an approver has decided for this caller and this kit.
- With the directive a policy is **enforced with a kit**: it runs in the
  pre-execution phase whether or not a kit covers the tool. Use it for
  parameter filters and for conditions that narrow what a scope allows,
  such as refusing a force-push to `main` or turning a device off: a kit
  grants the tools, not every argument.

The post-execution phase runs every policy regardless, so masking and field
filters apply to kit holders too. The start log names the choice per policy
(`loaded policy name=readonly_gate.js pre_gate_with_kit=skipped`,
`loaded policy name=default.js pre_gate_with_kit=enforced`) and warns about
a directive it does not know. Among the shipped examples, `default.js`,
`github-branch-protection.js` and `shelly_write_protection.js` carry the
directive.

**When a kit replaces the gate.** After the authorization check, the
executor looks up whether a kit the caller holds covers the tool: a kit held
whole through its definition, a kit held in part through its granted entries
only. If so, the pre-execution gate runs only the policies with the
directive. The call is logged as `kit replaces the pre-execution gate` with
the kit and the skipped policies, and its audit entry carries `kit_applied`
(the kit) and `gate_skipped`, which names every other loaded policy,
post-execution-only policies included, as none of them ran in that phase.
A deny in the grants file still wins: it decides in the authorization step,
before the kit is looked at. Whether the steady-state grants would have
allowed the call as well does not matter: the kit applies whenever it
covers the tool. A preflight (`ctx.preflight`) skips the same policies for
a kit that covers the tool, which is how `tell_me_my_rights` tells
`escalatable` from `denied` and a refusal names the kits that lift it.

## Redis

| Variable | Default | Description |
|----------|---------|-------------|
| `REDIS_URL` | `redis://keydb:6379/0` | KeyDB/Redis connection URL (Docker Compose service name: `keydb`). Also holds kit requests and grants (see [Granting kits](#granting-kits)). `none` runs ToolMesh without Redis; when the variable is not set, ToolMesh tries `redis://localhost:6379/0` |

## Credential Store

`CREDENTIAL_STORE` selects where ToolMesh takes backend credentials from:

| Store | Values come from | Values are kept in |
|-------|------------------|--------------------|
| `embedded` (default) | `CREDENTIAL_*` environment variables | the process environment |
| `command` | the output of a command ToolMesh runs | ToolMesh's memory only |

### Embedded store

Credentials are stored as environment variables with the `CREDENTIAL_` prefix.

| Variable | Description |
|----------|-------------|
| `CREDENTIAL_<LOGICAL_NAME>` | Credential value for the given logical name |

Example:
```bash
CREDENTIAL_MEMORIZER_API_KEY=sk-mem-xxxxx
CREDENTIAL_BRAVE_API_KEY=BSA-xxxxx
```

**A credential that is not set.** A REST backend whose DADL reads a credential that has no value still loads, and its calls go out without authentication: public endpoints of an API work without a key. An API that needs the key answers them with 401 or 403. When the backend is loaded, at startup and on every reload of `backends.yaml`, ToolMesh logs a `WARN` line `credential not set` for each such credential, with the backend (`name`), the credential name of the DADL (`credential`) and the variable to set (`variable`): `CREDENTIAL_<NAME>`, or the variable an `env:` line of the entry remaps it to. Each call without it is logged at `INFO` as `bearer credential not found, skipping auth header` (or `apikey`, `basic auth` and so on). Where an API is used without a key on purpose, both lines can be ignored.

The calls of two kinds of backends fail with an error that names the credential instead of going out without it, and the `WARN` line says so: a backend that logs in for a session (`auth.type: session`) cannot log in, and a backend that authenticates as the calling user (`user_credentials`) sends no call without authentication. Of the latter, the `WARN` line reports the credentials that stay with the instance, such as an OAuth2 client id, and not the ones each user stores.

A credential the backend works without is not reported: a login field that `auth.login.optional` lists, and the `session_token_credential` of `sigv4`, which long-term keys come without. For the temporary keys of AWS (`ASIA…`), which are valid only with their session token, it is. The REST backends of a unit (`TOOLMESH_UNITS_DIR`) are not checked when they load; there, a credential that is not set shows only in the calls.

### Why the environment is not the place for credentials

Under Docker the values reach the container through `env_file:` or
`environment:`. Docker writes a container's environment in plain text into
the container configuration on the host
(`/var/lib/docker/containers/<id>/config.v2.json`, also shown by
`docker inspect`). Every credential then sits on the host's disk and in every
backup or snapshot of it, even when the `.env` file itself is stored
encrypted and decrypted only to start the container. Stdio backends inherit
the whole environment as well, so each of them receives every credential.

The `command` store avoids both: ToolMesh fetches the values itself and keeps
them in memory.

### Command store

| Variable | Default | Description |
|----------|---------|-------------|
| `CREDENTIAL_STORE` | `embedded` | Set to `command` |
| `TOOLMESH_CREDENTIAL_COMMAND` | *(none)* | Command line that prints the values. Required |
| `TOOLMESH_CREDENTIAL_RELOAD_IN` | `0` | Seconds between runs. `0` runs the command only at startup |
| `TOOLMESH_CREDENTIAL_COMMAND_TIMEOUT` | `30` | Seconds a single run may take |
| `TOOLMESH_CREDENTIAL_FORMAT` | `dotenv` | Output format: `dotenv` or `json` |
| `TOOLMESH_CREDENTIAL_JSON_PATH` | *(top level)* | With `json`: dot-separated path to the object that holds the values, e.g. `data.data` |

The settings carry a `TOOLMESH_` prefix because `CREDENTIAL_<NAME>` is the
namespace of the credentials themselves. Invalid values stop the start.

**The command.** ToolMesh runs it without a shell, since the image has none.
The line is split into arguments the way a shell splits words: single quotes,
double quotes and backslash escapes work. Pipes, redirections, `;`, `&&`,
variables, command substitution and a leading `VAR=value` are refused at
startup; there is no globbing. Give the program as an absolute path and mount
it read-only into the container, together with whatever it reads. It has to
run without a libc, as statically linked binaries do. The command inherits
ToolMesh's environment, which with this store holds no credentials.

In `.env`, put the command line in double quotes. Docker Compose reads the
file itself (`env_file`), and some of its versions end an unquoted value at
the first space and then stop at the rest of the line with an error such as
`unexpected character "-" in variable name`. Compose removes the quotes
before ToolMesh sees the value. Quotes that the command line itself needs
go inside single quotes around the whole value:
`TOOLMESH_CREDENTIAL_COMMAND='/usr/local/bin/helper "a b"'`.

A run fails when the command exits with a code other than 0, exceeds the
timeout, writes more than 1 MiB to stdout, prints no value at all, or prints
something that does not parse.

**dotenv output** (the default). One `KEY=value` per line, as
`sops -d --output-type dotenv` writes it and as `.env.example` shows:

- `#` comment lines and blank lines are skipped, a leading `export ` is
  ignored.
- Unquoted values are trimmed, a `#` after a space or tab starts a comment,
  and `\n` stands for a line break (the way sops writes multi-line values).
- `'single quotes'` keep everything literal. `"double quotes"` know the
  escapes `\n`, `\r`, `\t`, `\"`, `\\` and `\$`. Quoted values may span lines.
- Variables are not expanded. A later line wins over an earlier one.

**JSON output.** With `TOOLMESH_CREDENTIAL_FORMAT=json` the command prints one
JSON value, as `vault kv get -format=json` and `bao kv get -format=json` do.
`TOOLMESH_CREDENTIAL_JSON_PATH` selects the object that holds the values:
`data.data` for a KV version 2 secret of Vault or OpenBao, `data` for version
1, empty for the top level. Everything outside that object, such as request
and lease metadata, is ignored.

- Nested objects below the path are flattened: every string, number and
  boolean becomes a key named after its own member name, however deep it
  sits. `{"github": {"CREDENTIAL_GITHUB_TOKEN": "..."}}` gives
  `CREDENTIAL_GITHUB_TOKEN`.
- Numbers keep their written form. `null` values and arrays are skipped.
- A member name that is not an environment variable name, or that occurs
  twice after flattening, fails the run.
- Vault's `lease_duration` is not used; a KV version 2 secret reports `0`
  there.

Keys are environment-style names: `CREDENTIAL_<NAME>` for backend credentials,
and any other name that an `env:` remapping, a `credential_env` entry or one of
ToolMesh's own secrets (below) refers to. `RELOAD_IN` is reserved in both
formats.

**Where the values stay.** In a map in ToolMesh's memory, never in its
environment and never in the log. stdout is not logged; stderr is logged at
`WARN`, cut off after 4 KiB, so the command must not write secrets there. When
a run adds or drops keys, the log names the keys, not the values.

**Refreshing.** After `TOOLMESH_CREDENTIAL_RELOAD_IN` seconds the command runs
again. A key `RELOAD_IN` in the output (a line `RELOAD_IN=<seconds>`, or a
JSON member of that name) sets the delay until the next run instead;
`RELOAD_IN=0` ends the refreshing. A successful run replaces
the whole set at once, and keys it no longer prints are gone. A failed run
keeps the previous set and is retried after 30 seconds, then with a doubling
delay up to the interval in force. If the first run at startup fails, ToolMesh
exits with a non-zero code and the container's restart policy tries again.

Refreshed values reach REST backends with their next call. MCP backends read
theirs (`api_key_env`, `credential_env`) when ToolMesh connects to them: at
startup and when `backends.yaml` changes.

**ToolMesh's own secrets.** With the command store, `TOOLMESH_AUTH_PASSWORD`,
`TOOLMESH_API_KEY`, `REDIS_URL`, `TOOLMESH_USER_CREDENTIALS_KEY` and
`TOOLMESH_USER_CREDENTIALS_KEY_NEXT` are taken
from the output when it contains them, ahead of the environment, once at startup. Remappings (`env:` in
`backends.yaml`) resolve their keys in the output too, not in the environment.

**Stdio backends.** A stdio MCP server inherits ToolMesh's environment, which
with this store contains no credentials. Pass it what it needs with
`credential_env` in its `backends.yaml` entry: variable name in the child,
key in the store.

```yaml
backends:
  - name: github
    transport: stdio
    command: /usr/local/bin/github-mcp-server
    args: ["stdio"]
    credential_env:
      GITHUB_PERSONAL_ACCESS_TOKEN: CREDENTIAL_GITHUB_TOKEN
```

The child receives nothing else from the store. A key the store does not hold
keeps the backend from connecting. With the embedded store `credential_env`
reads the key from the environment, so the same entry works with both stores.

**Monitoring.** Two metrics follow the runs:
`toolmesh_credential_store_runs_total{result="success|failure"}` and
`toolmesh_credential_store_last_success_timestamp_seconds`. Alert when the last
success lies more than two intervals back, for example with a one-hour
interval:

```promql
time() - toolmesh_credential_store_last_success_timestamp_seconds > 7200
```

#### Example: an encrypted file with sops

[sops](https://github.com/getsops/sops) encrypts the values of a dotenv,
YAML or JSON file and leaves the key names readable, so the file can live in
git and its diffs stay useful. It takes its keys from
[age](https://github.com/FiloSottile/age) (a small file-encryption tool), PGP
or a cloud KMS. With age:

```bash
sops --encrypt --age <recipient> --input-type dotenv --output-type dotenv \
  secrets.plain.env > secrets/toolmesh.env
```

Mount the encrypted file and a static `sops` binary read-only, for example in
`docker-compose.override.yml` (`docker-compose.override.yml.example` has a
section to start from, including the mount for an agent's socket):

```yaml
services:
  toolmesh:
    volumes:
      - /usr/local/bin/sops:/usr/local/bin/sops:ro
      - ./secrets/toolmesh.env:/run/secrets/toolmesh.env:ro
```

The `.env` then holds no credentials, only the store settings:

```bash
CREDENTIAL_STORE=command
TOOLMESH_CREDENTIAL_COMMAND="/usr/local/bin/sops -d --input-type dotenv --output-type dotenv /run/secrets/toolmesh.env"
```

How sops gets its age identity is the operator's decision: a key file mounted
read-only (`SOPS_AGE_KEY_FILE` is a path, not a secret) or a key command. A
key file on the host travels with every copy of its disk; the next example
avoids it. Do not put the key itself into `.env` or `environment:`; it would
end up in the container configuration like any other value there. Change
values with `sops secrets/toolmesh.env`; ToolMesh picks them up at its next
run or restart.

#### Example: credentials sealed to the machine with ergosum

The sops example still needs one secret on the host, its age key, and
whoever copies the disk, a backup or the VM image copies that key too.
[ergosum](https://github.com/DunkelCloud/ergosum) (v0.2.0 or later) ties
that step to the machine instead of to a file: its daemon `ergosumd` seals a
file so that it opens only after a separate ergosum authority has called the
machine back where it was registered (its tailnet name, a fixed address, an
address in a permitted network). Only the sealed file lies on disk, and it
may sit in backups; a copy running elsewhere opens nothing.

Seal the credentials themselves, in the dotenv format described above, and
delete the plain file afterwards (`-recovery` adds an age-encrypted way
back):

```bash
ergosumd secret create toolmesh -threshold 2 -file /etc/toolmesh/credentials.sealed < credentials.env
```

Mount `ergosumd` (a static binary), the sealed file and the daemon's secret
socket into the container; `docker-compose.override.yml.example` has the
section. Then:

```bash
CREDENTIAL_STORE=command
TOOLMESH_CREDENTIAL_COMMAND="/usr/bin/ergosumd secret get -socket /run/ergosum/secret.sock -file /etc/toolmesh/credentials.sealed"
```

`ergosumd secret get` prints the file as it was sealed, so ToolMesh needs no
support for ergosum. To change a value, seal a new file. ergosum offers no
rotation, revocation or audit of access; Vault does, and ergosum can log the
machine in to Vault as well (next example).

#### Example: Vault or OpenBao through their proxy

Vault Proxy (`vault proxy`, in OpenBao `bao proxy`) logs in with its
auto-auth method and adds its token to every request that carries none
(`use_auto_auth_token`). The command then needs no token of its own, and
nothing is written to disk:

```bash
CREDENTIAL_STORE=command
TOOLMESH_CREDENTIAL_FORMAT=json
TOOLMESH_CREDENTIAL_JSON_PATH=data.data
TOOLMESH_CREDENTIAL_COMMAND="/usr/local/bin/vault kv get -format=json -mount=secret toolmesh"
TOOLMESH_CREDENTIAL_RELOAD_IN=300
VAULT_ADDR=http://127.0.0.1:8100
```

The KV secret `secret/toolmesh` holds the keys as a dotenv file would
(`CREDENTIAL_GITHUB_TOKEN`, `TOOLMESH_API_KEY` and so on). Mount the static
`vault` binary (or `bao`, with `BAO_ADDR`) read-only; the address is not a
secret. Bind the proxy's listener so that only ToolMesh reaches it, for
example on loopback in a network namespace shared with the ToolMesh
container: whoever reaches it acts with the proxy's token.

The proxy's own login needs a credential too, usually an AppRole secret ID
on disk. With [ergosum](https://github.com/DunkelCloud/ergosum) it needs
none: the ergosum daemon keeps a JWT in `/run/ergosum/token`, valid for 30
minutes and renewed on its own, which it receives only after the machine was
called back where it was registered. Point the proxy's auto-auth method `jwt`
at that file with `remove_jwt_after_reading = false`, since the daemon
replaces it; Vault or OpenBao check the token with their JWT auth method.

#### Example: short-lived tokens

A small program that requests an access token and prints it together with its
lifetime minus a margin keeps the token fresh. For a token that is valid for
an hour:

```bash
CREDENTIAL_EXAMPLE_TOKEN=eyJhbGciOi...
RELOAD_IN=3300
```

ToolMesh runs the program again after 55 minutes. If that run fails, the old
token stays in use while the retries back off (30 s, 60 s, 120 s, ...), so
leave a margin for a few of them. The program can print static values too,
for example by decrypting a file first and adding the token to its output.

## Credentials of Users

Some APIs have an account per person: a mailbox, a calendar, a personal API
token. With one stored credential every caller would act as the same account.
For such a backend ToolMesh can use the credential of the calling user instead.
Each user stores their own on a page of ToolMesh; a credential never passes
through a tool call. The reasons are in
[ADR-0004](adr/0004-credentials-of-users.md).

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_USER_CREDENTIALS_KEY` | *(empty)* | Turns the store for credentials of users and the page `/credentials` on: 32 random bytes as base64 or as 64 hex digits, the key the stored values are encrypted with. Create one with `openssl rand -base64 32`. With `CREDENTIAL_STORE=command` it may come from the command's output |
| `TOOLMESH_USER_CREDENTIALS_KEY_NEXT` | *(empty)* | The key to change to, in the same form. Set next to the key in use, it makes a start seal every stored value again under it (see [Changing the key](#changing-the-key)) |

Without the key the store and the page do not exist, and a backend that
declares `user_credentials` is not loaded. Keep the key like any other secret
of the instance, and keep a copy: without it the stored values cannot be read.
With the [command store](#command-store), keep it in the command's output
rather than in `.env`: every value of `.env` ends up in the container
configuration, where `docker inspect` shows it.

A key of another form, or a `user-credentials.json` that cannot be read, stops
ToolMesh at startup. ToolMesh takes the keys out of its environment once they
are read, so child processes started later, such as stdio backends, do not
inherit them.

At every start ToolMesh logs the id of the key it runs on (`keyId`, the
`key_id` that entries in the file carry; it names a key without revealing it)
and warns when stored values do not open under that key, with their number and
the ids of the keys they were sealed under.

### Changing the key

The keys are read at startup only. To change the key without anybody storing
anything again:

1. Set the new key as `TOOLMESH_USER_CREDENTIALS_KEY_NEXT`, next to the key in
   use, and start ToolMesh anew so that the setting reaches it. With Docker
   Compose that is `docker compose up -d`; `docker compose restart` keeps the
   environment the container was created with. ToolMesh seals every stored
   value again under the new key and runs on it. The log line
   `user credential store: change of key` says how many values it sealed
   again (`resealed`). If values are stored and this first start reports
   `resealed=0`, the two settings are the wrong way round.
2. Make the new key `TOOLMESH_USER_CREDENTIALS_KEY`, remove
   `TOOLMESH_USER_CREDENTIALS_KEY_NEXT` and start anew. Do not leave this for
   long: until then every start works like the first, which also means that
   a value sealed under the old key is still taken and sealed again.
3. Keep the old key until that start has run without the warning
   `stored values do not open under TOOLMESH_USER_CREDENTIALS_KEY`, and for as
   long as you keep backups of `user-credentials.json` from before the change.
   A file restored from such a backup is brought to the new key the same way,
   with the old key as the key in use.

- The file is written once, after every value is sealed again. If that fails,
  ToolMesh does not start and nothing has changed.
- A value that neither key opens stays unreadable, and a warning says how many
  there are.
- Both keys come from the same place: if the key in use is in the output of the
  command store, a key in `.env` does not replace it.
- `TOOLMESH_USER_CREDENTIALS_KEY_NEXT` without `TOOLMESH_USER_CREDENTIALS_KEY`,
  or with the same key, stops ToolMesh at startup.
- Users sign in on the page again after the change: its sessions are derived
  from the key.
- A key replaced without these steps leaves the stored accounts in the file
  but unreadable; the page shows them as such and users store them again.
- A new key does not undo a leak. If a key and `user-credentials.json` may
  have been copied, every user changes the stored credentials at their API
  and stores them again.

### Declaring them

In `backends.yaml`, an entry lists under `user_credentials` the credential
names of its DADL that every user stores for themselves. An item is the name:

```yaml
  - name: tracker
    transport: rest
    dadl: tracker.dadl
    user_credentials:
      - tracker_token
```

or a mapping with the name and the texts the page shows (`label` up to 80
characters, `hint` up to 300):

```yaml
  - name: mail
    transport: rest
    dadl: mail.dadl
    user_credentials:
      - name: mail_login
        label: Mailbox login
        hint: Your mail address and an app password.
        format: basic
```

`format: secret` (the default) stores what the user enters. `format: basic`
asks for a username and a password and stores `Basic <base64(username:password)>`,
the value of an HTTP `Authorization` header. It is for a DADL that sends one
credential as that value, in a session login body or with `type: apikey`,
`header_name: Authorization` and no `prefix`. A DADL with `type: basic` reads
two credentials and encodes them itself: list its `username_credential` and
`password_credential` as two items of the default format. `format: acl` is for
a limit of the account and described under
[Limiting what an account reaches](#limiting-what-an-account-reaches).

- The DADL stays as it is. Which of its credentials are per user is the
  operator's decision; credentials not listed stay with the instance.
- A listed name is read from what the calling user has stored and from nowhere
  else: there is no fallback to `CREDENTIAL_<NAME>`.
- The names follow the [credential binding](#credential-and-host-binding) of the
  entry like any other: a name outside the entry's namespace also has to be in
  `credentials:`.
- Every listed name must be one the DADL's auth block reads, for `oauth2` one
  that its flow reads. A backend with a name it does not read is not loaded: a
  typo would otherwise leave the real one with the instance. The same goes for
  a name listed twice or also remapped with `env:`, an unknown `format`, a DADL
  that declares a parameter named `account` itself, and a store that is off.
  The `ERROR` line `backend refused` names the reason, and the startup
  security-posture summary lists the backend; the other backends keep running.
- A `user_credentials` key without a name under it (the key alone, an empty
  list, an empty item) is an error of the file, like a misspelled key.
- A backend with user credentials never sends a call without authentication.
  Where a missing credential of the instance otherwise means "send without a
  header", such a backend fails the call.
- With `flow: jwt_bearer`, the `token_uri` inside a service-account key that a
  user stored has to be a host of the backend (its `base_url` domain or
  `allowed_hosts`), unless the DADL declares `token_url`.
- `user_credentials` works for `transport: rest`. An MCP entry (`http`,
  `stdio`) that sets it is refused, and a unit with a backend that sets it is
  not loaded.
- Stored accounts belong to the entry's `name`. After a rename of the entry the
  page lists them under "No longer used" and users store them again.

### Accounts and the `account` parameter

A user can store several accounts for one backend, each under a label, for
example the mail address. A label has 1 to 100 characters: letters a to z,
digits and `@ . _ + -`, starting with a letter or digit, without spaces. Upper
and lower case are the same label. Every tool of such a backend takes a
parameter `account` besides its own:

- With one stored account, `account` may be left out.
- With several, a call has to name one. A call that names none fails and lists
  the labels, so an agent can pick.
- ToolMesh consumes the parameter; the API never receives it.
- Labels are names, not secrets. They appear in tool calls, in the log and in
  the audit trail. The audit entry of a call names the account it used in its
  metadata (`account`), also when the call left the parameter out.

**Whose accounts.** Accounts belong to a user id. A call uses what the user
with the caller's `user_id` stored: a key in `apikeys.yaml` calls with the
accounts of the `users.yaml` user of the same name, and a key whose `user_id`
has no password login can never have any. With `TOOLMESH_AUTH_PASSWORD` there
is one user (`TOOLMESH_AUTH_USER`), shared by everyone who knows the password
and by `TOOLMESH_API_KEY`.

**Policies.** A [gate policy](#gate-policies) sees the label as
`ctx.params.account`, trimmed and in lower case, so it can limit which account
a caller uses; the child calls of a composite are checked with the account the
composite was called with. Two things to mind: a call that leaves `account` out
uses the user's only stored account, which the policy does not see, so refuse
such calls where the account matters; and a policy yields to a kit unless it
carries the `enforce-with-kit` directive.

**Errors.** A call whose user has stored no account ends as an error result,
not as a request without authentication: the text says what is missing and
names the page (its full address when `TOOLMESH_ISSUER` is set or the page has
[an address of its own](#where-the-page-is-served)). Nothing is
sent to the API. The result carries the code `user_credential_missing`,
`user_credential_unknown_account`, `user_credential_ambiguous_account`,
`user_credential_incomplete` or `user_credential_unreadable`, and for a
[refresh token that the API replaces](#refresh-tokens-that-the-api-replaces)
also `user_credential_superseded`.

OAuth2 access tokens, session tokens and the cookies of a session login are
kept per user and account, never shared. Only the cookies of the login are
kept for such sessions; a cookie that a tool response sets is not.

### Refresh tokens that the API replaces

Some OAuth2 APIs issue a new refresh token with every token request and no
longer accept the one that was sent. A DADL says so with
`rotates_refresh_token: true` in its auth block, for the flows `refresh_token`
and `authorization_code`, and lists `refresh_token_rotation` under
`requires.features`:

```yaml
requires:
  features: [refresh_token_rotation]
backend:
  auth:
    type: oauth2
    flow: refresh_token
    token_url: https://auth.example.com/oauth2/token
    client_id_credential: books_client_id
    client_secret_credential: books_client_secret
    refresh_token_credential: books_refresh_token
    rotates_refresh_token: true
```

ToolMesh then stores each new refresh token in place of the one it sent,
before it uses anything else of the answer. That takes a store that is written
at run time. The credential store of the instance is read-only, so the refresh
token of such a backend has to be a credential of users:

```yaml
  - name: books
    transport: rest
    dadl: books.dadl
    user_credentials:
      - name: books_refresh_token
        label: Refresh token
```

Client id and client secret may stay with the instance, as `CREDENTIAL_<NAME>`.
Each user stores the refresh token of their own consent on the page, once.

**Loading.**

- A backend whose DADL declares `rotates_refresh_token` while its refresh
  token is not listed under `user_credentials` is not loaded. The `ERROR` line
  `backend refused` names the credential to list; the other backends keep
  running. A backend of a unit (`TOOLMESH_UNITS_DIR`) has no
  `user_credentials` and cannot use such an API.
- A DADL that declares `rotates_refresh_token` has to list
  `refresh_token_rotation` in `requires.features`; one that does not is not
  loaded, and `lint-dadl` reports it. The entry makes a ToolMesh version
  without this feature refuse the file instead of losing the refresh token
  with its first token request. A DADL that lists the feature without the
  declaration loads with a warning, at load and from `lint-dadl`: that is
  what a misspelled key leaves behind, and the refresh token is then treated
  as one that stays.

**Token requests.**

- The token requests of one account run one at a time, also while
  `backends.yaml` is being loaded again. Calls that arrive together wait for
  one request, so a refresh token is not sent twice.
- A token request is not cut short when the call that started it is aborted or
  runs out of time: the API replaces the refresh token as soon as it takes the
  request. The call waits for the answer, 30 seconds at most, and the refresh
  token of the answer is stored. Calls that only wait for it leave with their
  own deadline. A stop of ToolMesh does not wait for a token request that is
  running: an answer that comes after it is lost, as one that never arrives
  is (see below).
- The refresh token of an answer with a status in the 2xx range is stored
  first, also when the rest of the answer cannot be used, such as an answer
  that is a form (`application/x-www-form-urlencoded`, with an access token)
  and not the JSON object that token requests ask for. An
  answer without a refresh token, or with the one that was sent, leaves the
  stored one in place. A refusal (any other status) changes nothing.
- If the answer never arrives, because the connection breaks after the API
  took the request, the new refresh token is lost with it. The next token
  request sends the stored one, which the API may refuse; the user then stores
  a new one.

**When the new refresh token cannot be stored,** for example because the data
directory is full, the call ends as an error result with the code
`user_credential_superseded`. ToolMesh remembers the token, sends no further
request with the stored one, which the API no longer accepts, and tries to
store the new one with every call of the account. Each such call writes an
`ERROR` line with the cause: `oauth2 refresh token issued by the API could not
be stored; calls fail until it is` for the call that got the token, and the
same with `could still not be stored` for the calls after it. Once the store
takes the token, calls work again. This holds through a reload of
`backends.yaml`. A restart in that state loses the token: the user then stores
a new refresh token on the page. A refresh token of more than 16 KiB cannot be
stored at all; the calls of such an account fail until its user stores another
one.

**On the page.**

- The check after a save requests a token, so the store then holds the next
  refresh token already. The one that was typed in is used up, also when the
  check then ends with a refusal and the save is taken back: for another try,
  get a new refresh token from the API.
- A save that the API refuses puts back what the account held before. If the
  API has replaced that refresh token in the meantime, because a call renewed
  it while the save was under way, the account goes on with the one that
  replaced it. For this ToolMesh keeps the last four replacements of an
  account in memory, until it stops or the account is removed.
- A refresh token stored while a token request of the account runs is kept.
  The call that was renewing fails with a message to repeat it.
- The time the page shows for an account stays the time the user stored it.

**What to mind.**

- Each account needs a refresh token of its own. One refresh token stored for
  two accounts, or also used by another program, keeps working only for
  whoever renews first.
- A copy of `user-credentials.json` holds the refresh tokens of its moment.
  After a restore from a backup, the accounts of such a backend hold refresh
  tokens the API has replaced since, and their users store new ones.
- Run such a backend on one instance. Instances do not share the store, and
  each would send a refresh token the other has used up.

A DADL without the declaration keeps the refresh token as it is stored, in
either store. If its token endpoint issues another refresh token anyway,
ToolMesh logs at `WARN`, once per load of the backend, that `the token
endpoint issued another refresh token than the one sent, and the DADL does not
declare rotates_refresh_token`: the new one is not kept, and the next token
request may fail.

### Limiting what an account reaches

Some APIs let a login say what the session may reach: which mailboxes, which
calendars, whether it may send. With such an API a user can store a limit next
to the credentials of an account, for the agents that call with it. ToolMesh
keeps the limit with the account and hands it to the API at login. The API
enforces it. ToolMesh does not read it.

The DADL carries the limit as a field of its session login and says that the
login may go without it:

```yaml
  auth:
    type: session
    login:
      method: POST
      path: /session
      body:
        login: "credential:mail_login"
        scope: "credential:mail_scope"
      optional: [scope]
```

`optional` lists fields of the body's top level whose value is one credential
reference. Such a field is left out of the login when its credential has no
value. Any other failure to read the credential fails the login: a limit that
is stored and cannot be read is never taken for no limit. The key is a
ToolMesh extension that DADL spec v0.2 does not define.

In `backends.yaml` the limit is one more entry of `user_credentials`:

```yaml
  - name: mail
    transport: rest
    dadl: mail.dadl
    user_credentials:
      - name: mail_login
        label: Mailbox login
        format: basic
      - name: mail_scope
        label: ACL
        hint: 'Example: {"mailboxes":["INBOX","Projects/*"],"send":false}'
        format: acl
        optional: true
```

- `format: acl` takes one JSON object of up to 4096 bytes, in the form the API
  defines, and stores it compact. The login carries it as that object, not as
  a string. It is no secret: the page shows the stored value, and the audit
  entry of a change names it. It needs a DADL with `auth.type: session`.
- `optional: true` lets an account go without the value. Such an account
  reaches what its credentials reach. Without the key every account has to
  hold one, and a call of an account that does not fails with
  `user_credential_incomplete`: the operator decides whether a limit is the
  user's choice or a condition. `optional: true` is for a limit only
  (`format: acl`) and needs a DADL that can leave the value out: the
  credential is the value of a field that `auth.login.optional` lists, and of
  no other. At least one credential of an entry is not optional.
- A backend whose entry asks for what its DADL cannot do is not loaded, with
  the reason in the `backend refused` line.

What follows from this:

- An agent selects an account with `account` and gets what that account's
  limit allows. It can neither read nor set nor widen the limit: the limit is
  no tool parameter, and the page asks for the user's password.
- Two accounts can hold the same credentials and different limits, for example
  one that reaches every mailbox and one for the inbox.
- A changed limit applies from the account's next call: storing or removing it
  ends the session ToolMesh keeps for the account.
- The check after a save logs in with the limit. When the API answers that
  login with 400, 401 or 403, as an API does for a limit that is not
  well-formed or that is wider than it allows this ToolMesh, the page reports
  the refusal and the account is as it was before. An API that answers
  otherwise leaves the check undecided: the limit stays stored, and the calls
  of the account fail at the login until it is corrected. The check tells that
  the API took the login, not that it honors the limit; the DADL has to send
  it where the API reads it. The health check of the DADL has to be one a
  limited session can answer.
- What a limit can say is up to the API, and so is what happens to a name in it
  that matches nothing there.
- Removing or renaming the entry of a limit while the DADL keeps the optional
  field takes the limits away: the login then reads that name from the
  instance, which has none. What users stored stays in the store, unused.
  ToolMesh logs a `WARN` at startup and after every reload for a backend whose
  users hold values under names it does not ask them for.
- The limit binds agents that call through this entry. The credentials of the
  account open everything the account can reach; whoever holds them is not
  bound.

### The page

`/credentials` is where a user stores, replaces and removes accounts.

- **Sign-in.** With the user's ToolMesh password, the one of the login at
  `/authorize` (`users.yaml` or `TOOLMESH_AUTH_PASSWORD`), under the same
  [failed-login limits](#login-throttling) and counters. An installation
  without a password login cannot use the page. A session ends 15 minutes after
  sign-in, without renewal, and earlier when the user's password changes, the
  user is removed or the user signs out. A signed-out session is remembered by
  the process that signed it out: after a restart, or on another instance, its
  cookie would be accepted again for what is left of the 15 minutes.
- **What it shows.** The backends with user credentials of which the user may
  call a tool, by the same [authorization](#authorization) as a tool call. Per
  backend the stored accounts with the time they were stored, and a form.
  Never a stored secret. The limit of an account (`format: acl`) is no secret
  and is shown. A form is answered with a redirect to the page, so a reload
  never sends a credential a second time.
- **The check.** After storing, ToolMesh sends the
  [health check](#backend-health-checks) the DADL declares, with the new
  credentials. If the API answers 401 or 403, or refuses the login or token
  request, the page says so and the credentials are not kept: what the account
  held before is put back. If the check cannot tell, for example because the
  API does not answer, the account is stored and the page says that it is
  unchecked. A DADL without a health check is stored unchecked. The check
  runs to its end also when the browser goes away. A save is one write to the
  store, so an account never exists with a part of what was entered, and a
  refused save is taken back whole: every entry is again what it was, also
  one that can no longer be read.
- **Audit.** Every stored and removed account is recorded, with backend
  `toolmesh` and the tool `user_credential_store` or `user_credential_remove`.
  The entry carries the user and, in its metadata, `backend`, `account`,
  `credentials` (the names) and `check` (the outcome). A save the API refused
  is recorded as an error. The value of a secret is never recorded. The value
  of a limit is, as `value:<name>`, also for a save the API refused, and
  `removed` lists the optional credentials a save took away: the trail tells
  which limit applied from when on.
- **Limits.** 50 accounts per user and backend; 20 saves per user in ten
  minutes, of which the API may refuse 5; 16 KiB per value, 4096 bytes for a
  limit, no line breaks in a value. The counts are kept per process. They bound
  how often a user can make
  ToolMesh try credentials against an API.

- **Sessions at the API.** Storing or removing an account ends the token or
  session ToolMesh keeps for that account, so its next call authenticates with
  what is stored then. The user's other accounts keep theirs.

### Where the page is served

By default the page is at `/credentials` of the main listener, next to the MCP
endpoint. Put it behind TLS like the rest of ToolMesh, with [built-in TLS](#tls)
or a proxy. That is all an instance needs that is reached directly or through a
proxy you run yourself.

Whatever ends TLS in front of the page reads every form sent to it: the
ToolMesh password at sign-in and each credential a user stores. If that is a
proxy someone else runs, such as a CDN in front of a public MCP endpoint, a
third party is in that path. For this case the page can have a listener of its
own, on an address that does not pass that proxy, for example on a private
network or a VPN. This is optional:

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_CREDENTIALS_BIND` | *(empty)* | Address the page's own listener binds, such as `:8444` or `10.0.0.5:8444`. Empty leaves the page on the main listener |
| `TOOLMESH_CREDENTIALS_URL` | *(empty)* | The address users open that listener at, scheme and host, such as `https://toolmesh.internal.example:8444`. Required with `TOOLMESH_CREDENTIALS_BIND` |
| `TOOLMESH_CREDENTIALS_TLS_CERT` | *(empty)* | PEM file with the certificate of that listener. With it and the key the listener serves https itself |
| `TOOLMESH_CREDENTIALS_TLS_KEY` | *(empty)* | PEM file with the key of that certificate |

- With the listener, the main listener answers `/credentials` with 404. The
  listener serves the page and nothing else.
- Messages that send a user to the page name `TOOLMESH_CREDENTIALS_URL`. The
  page is at that address and nowhere else: a request that reaches the
  listener under another host name gets no page (status 421), and a form is
  accepted from that address only. A proxy of your own in front of the
  listener has to pass the `Host` header on.
- Give the page a host name of its own. Browsers do not keep cookies apart by
  port, so with the host name of the main listener and another port, what
  stands in front of the main listener is sent the page's session cookie.
  ToolMesh warns at startup about such an address.
- `TOOLMESH_CREDENTIALS_BIND` needs a port from 1 to 65535.
- Without certificate files the listener speaks plain http: put a TLS proxy of
  your own in front of it, or use it on a network that is encrypted already.
  With them, ToolMesh looks at the files once a minute and loads them again
  after a change, so a renewed certificate needs no restart.
- The settings go together. ToolMesh does not start with
  `TOOLMESH_CREDENTIALS_URL` or the certificate files but no
  `TOOLMESH_CREDENTIALS_BIND`, with a listener but no address, with one of the
  two files alone, with files that hold no certificate, or with an address it
  cannot bind.
- In Docker, publish the listener's port on the address users reach it at.
  `docker-compose.override.yml.example` has the lines.
- A credential passes the page once, when it is stored. Calls take it from the
  store and send it from ToolMesh to the backend's API; it does not travel
  through the MCP endpoint.

The session cookie is marked `Secure` when the page's address
(`TOOLMESH_CREDENTIALS_URL`, otherwise `TOOLMESH_ISSUER`) is an `https` address
or the request arrived over https, directly or as `X-Forwarded-Proto: https`
from a proxy.

The page puts the comments `<!--email_off-->` and `<!--/email_off-->` around
its content. A Cloudflare zone with Email Address Obfuscation otherwise
replaces the mail addresses on the page and shows them again with a script,
which the page's Content-Security-Policy does not run: account labels that are
mail addresses would be unreadable.

### What to know before turning it on

- The values are in `user-credentials.json` in `TOOLMESH_DATA_DIR`. Each value
  is sealed with AES-256-GCM; user, backend, account, name, time and a short id
  of the key are readable. A value is padded to a multiple of 256 bytes before
  it is sealed, so the file does not tell a short password from a long one;
  a larger value, such as a service-account key, shows its size in steps of
  256 bytes. An
  entry copied to another user or account in the file does not open. Back the
  file up with the data directory, the key apart from it.
- If a proxy that someone else runs ends TLS in front of ToolMesh, it reads
  what users type into the page. Give the page
  [a listener of its own](#where-the-page-is-served) then.
- The file belongs to one process. Several instances do not share it.
- Accounts belong to a user id and outlive the user. Removing a user from
  `users.yaml` leaves their accounts in the file, unused; whoever is given
  that id later would call with them. ToolMesh warns at startup about accounts
  of users who cannot sign in. Before reusing an id, stop ToolMesh and remove
  its entries from `user-credentials.json`.
- A backend with user credentials is not monitored in the background: a
  background check has no user. `/health` and the metrics do not list it, and
  `<backend>_health` checks the caller's own account.
- Whoever operates the instance and holds the key can read the stored values.

## Timeouts

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_MCP_TIMEOUT` | `120` | Timeout in seconds for a request to a downstream MCP server, from sending it until its answer has been read. The streams on which a server sends notifications are not bound by it. A request that runs into it got no answer from the server, also when ToolMesh asks whether a session still answers (see [Tools that change while ToolMesh runs](#tools-that-change-while-toolmesh-runs)). |
| `TOOLMESH_EXEC_TIMEOUT` | `120` | Tool execution timeout in seconds — context deadline for a single backend call. Falls back to `TOOLMESH_ACTIVITY_TIMEOUT` if set (backwards compat). It also bounds how long a call keeps the session of an MCP server backend in place that has stopped answering (see [Tools that change while ToolMesh runs](#tools-that-change-while-toolmesh-runs)). |
| `TOOLMESH_CODE_TIMEOUT` | `120` | Wall-clock budget in seconds for one `execute_code` run. Bounds a whole orchestration of `toolmesh.*` calls, so set it at least as high as the slowest backend timeout times the number of calls chained in one run (e.g. a committee of slow models). |
| `TOOLMESH_CODE_MAX_CONCURRENT` | `16` | `execute_code` runs in progress at once; `0` for no limit. One user may hold at most half of them, rounded up (8 with the default), so a single caller cannot keep every other user waiting; a run beyond that share is refused at once. A run keeps its slot until its answer has been sent, and another run of the same user waits up to 10 seconds for that. A run that finds every slot taken waits up to 10 seconds for one and is then refused with an error result. On a deployment with a single user, that user can run half the limit in parallel; raise the limit there if needed. Must be an integer of `0` or more; anything else stops the server at startup. |
| `TOOLMESH_CODE_MEMORY_LIMIT` | `512` | Memory in MB that one script run may use: an `execute_code` run, or a call of a composite or unit tool. A run that uses more ends with an error, and the server goes on. Must be an integer of `32` or more; anything else stops the server at startup. |

Increase these for backends that need more time, e.g. browser-based web fetchers processing heavy pages, or `execute_code` runs that fan out across several slow models:

```bash
TOOLMESH_MCP_TIMEOUT=180
TOOLMESH_EXEC_TIMEOUT=180
TOOLMESH_CODE_TIMEOUT=600
```

Each script runs in a process of its own: an `execute_code` run, and each call of a composite or unit tool. ToolMesh starts its own binary again for it, without the server's environment, so no credential reaches that process; its `toolmesh.*` and `api.*` calls go back to the server and through the same pipeline as a direct call. The process has a memory limit (`TOOLMESH_CODE_MEMORY_LIMIT`) and a small stack, and it is ended one second after the end of the run's time when the script does not stop by then, as inside a long built-in function of the JavaScript engine. A script that passes one of these limits ends with an error of its run, the calls it made are listed, and its slot is free again. The time of a run begins once its process runs; starting the process takes about 30 ms on Linux. ToolMesh starts one such process at startup to check that it can, and logs `script processes cannot be started` when it cannot, such as when `/proc` is missing or its binary lies on a filesystem it may not execute from; tools called directly keep working then. The process bounds memory, stack and time; it runs as the same user as the server, and what keeps a script from files, the network and other processes is the sandbox, which offers none of them. What else bounds a run is the cap of 50 `toolmesh.*` calls, 10 MB of arguments for one call and 64 MB for all calls of a run together (a text argument longer than 4 KB is cut short in the listing of a failed call), a call-stack depth cap and `TOOLMESH_CODE_MAX_CONCURRENT`: the processes of parallel `execute_code` runs take at most `TOOLMESH_CODE_MAX_CONCURRENT` times `TOOLMESH_CODE_MEMORY_LIMIT` (16 × 512 MB with the defaults), and a composite or unit tool takes one such process per call in progress. The server itself holds, for each run, the arguments or the result of the call in progress and up to 30 MB of results for the listing: at most 10 MB each of failed calls, of read tools and of all others; a result beyond that reaches the script and is listed by its size. In a container with a memory limit, such as the `mem_limit: 1g` of `docker-compose.yml`, these processes count against that limit; on Linux, when it runs out, the kernel ends a script process before the server, and that run ends with the error that the system ended its process.

> Long tool calls no longer trip a "connector isn't responding" error: ToolMesh streams the `tools/call` response over SSE and emits keepalives while the backend works, so the MCP client's idle timer never fires mid-call. The per-request write deadline is also lifted for tool calls, so these timeouts — not the HTTP server's `WriteTimeout` — are the real bound. Once the answer is there, the client has a minute to take it, and a second more for each 64 KiB; after that the connection is closed. An `execute_code` run keeps its slot until then. The answers to one user's tool calls and requests for the tool list that have not been read yet may take 64 MB together. A further one waits up to 10 seconds for room, or not at all when as much is waiting already; then its call gets an error that says that the call ran and that its result is left out. Answers of up to 64 KiB do not count.

## Errors in execute_code

A tool call that fails inside an `execute_code` script throws. The script
catches a `ToolError` and decides whether it goes on:

```javascript
const pages = [];
for (const id of ids) {
  try {
    pages.push(await toolmesh.wiki_read_page({ id }));
  } catch (e) {
    if (e.code !== "not_found") throw e;   // a missing page is fine, anything else is not
  }
}
return pages;
```

A `ToolError` is an `Error` (`e instanceof ToolError` holds, and so does
`e instanceof toolmesh.ToolError`) with these properties:

| Property | Content |
|----------|---------|
| `name` | `"ToolError"` |
| `message` | What failed, as text. Starts with the call: `toolmesh.<tool> failed: ...`. Cut after 4096 bytes; the response lists the error result the call returned |
| `tool` | Canonical name of the tool, `<backend>_<tool>` |
| `backend` | Name of the backend that owns the tool; empty for a built-in tool such as `request_grant` |
| `trace_id` | ID of the call in the log and in the audit trail. Empty when the call failed before it was recorded (arguments that could not be coerced) and for a built-in tool other than `upload_file` and `create_upload_url` |
| `code` | What kind of failure it is, see the next table |
| `http_status` | The status the API answered with. Only for an API's answer |
| `provider_code` | The API's own error code (`errors.code_path` of the DADL). Only when the API gave one |
| `api_message` | The API's message (`errors.message_path`). Only when the API gave one |
| `retryable` | `true` when the failure is temporary and the same call can be made again without doing anything twice |
| `result` | The content of the error result, when the backend answered the failure with a JSON object or array: for a command over SSH that ended with an exit code, `e.result.exit_code` and `e.result.stdout`; for an MCP server, the JSON it sent with `isError`. Absent otherwise, and for the error status of a REST API, whose message is `api_message`. Not enumerable, so `JSON.stringify(e)` and a returned error leave it out |

A URL in `message`, `api_message` or `provider_code` has lost its query,
where a credential can sit. With [output policies](#gate-policies),
`api_message` and `provider_code` say what the policies left of them in the
error text, and are missing when a policy rewrote the text around them.

| `code` | Failure |
|--------|---------|
| `not_found`, `conflict`, `rate_limited`, `unauthorized`, ... | The API answered with an error status. The code is the semantic code of the [DADL spec, section 8.2](dadl-spec-v0.2.md): what `errors.map` of the tool names, else the default for the status |
| `invalid_input` | The arguments do not match the tool's declaration, or the API answered 400 or 422 |
| `denied` | The caller is not authorized to call the tool |
| `gate_rejected` | A [gate policy](#gate-policies) rejected the call, or its response |
| `timeout` | The call did not end in time (`TOOLMESH_EXEC_TIMEOUT`, the backend's own timeout, or status 408) |
| `tool_error` | The call failed and no more is known: an MCP server answered with `isError`, the connection failed, a command over SSH ended with an error |

A DADL can map a status to a code of its own (`insufficient_funds`), and a
backend can use one (`user_credential_missing` for a
[credential of the user](#credentials-of-users) that is not stored). Treat a
code the script does not know like `tool_error`.

`retryable` is `true` when the API answered with a status the DADL lists
under `retry_on` or `not_ready_on`, ToolMesh has made the retries the DADL
allows, and the call is one ToolMesh repeats itself. For a `POST` or `PATCH`
without `idempotency` or `retry_unsafe` it stays `false`: the API may have
carried the write out. It is also `true` for a
[resumable upload](#resumable-uploads) that stopped incomplete: the same
call again continues it.

A failure the script does not catch ends it. So does a failure that ends in
a promise whose rejection nothing handles when the script is done, such as
the callback of `items.forEach(async (item) => { ... })`, or a promise the
script started and never awaited: the script would reach its end without
the failure and without the data, so the run fails and says so. Use
`for (const item of items) { await ... }` or `await Promise.all(...)`. In
both cases the response lists the calls that were made and says what
happened, and in the second case what the script returned; the results of
read calls are listed by their size only, since the script is run again,
unless the call set `include_results`.

Three things end a script whatever it catches: a call refused for a missing
[hint proof](#backend-hints), the time limit of the run
(`TOOLMESH_CODE_TIMEOUT`) and the limit of 50 calls.

A run answers at most 10 MB. A return value that takes more as JSON fails the
run. Of the calls listed next to it, or without a return value, those that no
longer fit appear without their result, with its size (`resultBytes`) and a
`notice`, and a failed one without its arguments when these do not fit
either. The script itself gets every result in full.

`toolmesh.discover()` and `toolmesh.describe()` reach no backend and do not
count as calls. A script may call them 100 times together; one more ends the
run. The query of `toolmesh.discover()` and of `discover_tools` has at most 500
bytes, the `pattern` of `discover_tools` too, and a pattern that is expensive
to match, by large repeat counts such as `.{0,1000}`, is refused. A user runs
two searches of `discover_tools` at a time; a further one waits up to 5 seconds
and is then refused.

In the response every failed call is listed with its arguments (`params`,
secrets redacted) and with `toolError`, an object with the properties above
except `result`, which the entry itself carries. That holds whether the
script caught the failure or not.

Composites of a DADL throw the same `ToolError` for a failed `api.*` call.
There `message` starts with `composite <name>: api.<tool> failed:`,
`trace_id` is the ID of the composite's own call, and `result` does not
occur: a composite calls the REST tools of its own backend.

### Failures as values (`TOOLMESH_CODE_ON_ERROR=return`)

Before v0.7.0 a failed call did not throw. It resolved to a value, and the
script went on:

| Failure | The call resolved to |
|---------|----------------------|
| Arguments could not be coerced | `undefined` |
| The call ended without a result (connection failed, timeout) | an object `{error, tool}` |
| An error result (API error status, denied, gate, `isError`) | the error text; when that text is JSON, the parsed value, which cannot be told from a result |

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_CODE_ON_ERROR` | `throw` | How a failed tool call reaches an `execute_code` script. `throw`: the call throws a `ToolError`. `return`: the call resolves to the values of the table above. Any other value stops the server at startup. |

Set `TOOLMESH_CODE_ON_ERROR=return` when scripts or stored prompts rely on
the old behavior, for example a loop that is meant to go on after a failed
call.
ToolMesh then says in the description of `execute_code` and at the top of
every `discover_tools` listing that failed calls do not throw, so that a
model checks the values.

One run can choose the other mode with the argument `on_error` of
`execute_code` (`"throw"` or `"return"`). Use it to move scripts over one at
a time: give a script `try`/`catch` around its calls, run it with
`on_error: "throw"`, and switch the server once all of them run that way.
`toolmesh_codemode_swallowed_errors_total` ([metrics](metrics.md)) counts
the scripts that finished with a failed call behind them. As long as it
grows, scripts on this server get failures they may not look at.

The reasons for the change are in
[ADR-0008](adr/0008-tool-errors-in-execute-code.md).

## Instructions and Skills

Tool descriptions say what a tool does. They do not say that your tickets are in one system and the documentation in another, or how your team writes a wiki page. Two kinds of text tell the model, and you write both:

- **Instructions**, a short text every client gets when it connects: which systems are here and what to use when.
- **Skills**, longer texts for one kind of task each. The client gets their names and descriptions and loads a skill when a task calls for it.

What an agent must know before it uses one backend belongs in the [hint of the backend](#backend-hints), which ToolMesh can enforce. Instructions and skills are advice: whether a client passes them on and whether the model follows them is up to those two.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_INSTRUCTIONS_FILE` | `/app/config/instructions.md` | The file with the instructions |
| `TOOLMESH_SKILLS_DIR` | `/app/config/skills` | The directory of the skills, one directory for each |

Both are optional. Without them the endpoint behaves as if there were no such settings.

**Every authenticated caller can read all of it**, whatever its [grants](#authorization) allow, also the names of systems it may not use. So put no credentials and nothing confidential into these texts. And they reach the agents of all users: whoever can write to these files influences what those agents do. Reading them passes no [policy](#gate-policies) and leaves no audit entry; the log has a line `skill file read` with the file and the user.

### Instructions

```bash
cp config/instructions.md.example config/instructions.md
```

```markdown
ToolMesh gives you the systems of Example Inc.

- Tasks and their state: `tickets`. Look for an existing ticket before you create one.
- Documentation and decisions: `wiki`. When a question is about how we do something, search there first.
- `netbox` has the hosts and addresses. It is the source of truth; the wiki can be out of date.
```

The text is sent as `instructions` with `initialize` and `server/discover`. Keep it short, because it takes up room in the context of every conversation. Claude Code shows a model the first 4,096 characters, so ToolMesh logs a warning above that; it does not use a file of more than 32 KiB.

### Skills

A skill is a directory with a `SKILL.md` and, if you like, more files it refers to:

```text
config/skills/
└── wiki-pages/
    ├── SKILL.md
    └── references/
        └── naming.md
```

```markdown
---
name: wiki-pages
description: How to write or change a page in the wiki. Use it before creating a page and when asked about naming or structure.
---

1. Search the wiki for the topic first and extend an existing page where there is one.
2. Name the page as described in references/naming.md.
```

`name` is the name of the directory: lowercase letters, digits and single hyphens. By the `description` a model decides whether to load the skill, so say in it what the skill is for and when to use it.

ToolMesh serves them with the MCP extension [Skills](https://modelcontextprotocol.io/extensions/skills/overview) (`io.modelcontextprotocol/skills`: `skills/list`, `skills/get` and `resources/read`, with addresses such as `skill://wiki-pages/SKILL.md`). A client has to support that extension; one that does not sees no skills, and its tools work as before. Skills that the MCP servers behind ToolMesh offer are not passed on.

What a skill can have:

- **Text files only**: `.md`, `.txt`, `.csv`, `.json`, `.yaml`, `.yml`, encoded in UTF-8. A skill with any other file, a script for example, is not used, since a client could run it on the machine of the user. Hidden files and what editors save on the side (`SKILL.md~`, `#SKILL.md#`) are ignored.
- **Names** of files with letters, digits, `.`, `-` and `_`.
- **Symbolic links** to a file, or for the whole directory of a skill, when they are relative and stay in the directory of the skills. Any other link is refused.
- **A frontmatter every parser reads the same way.** Clients compare it with what ToolMesh says about it and drop a skill where the two differ. So values that YAML parsers disagree about have to be in quotes, such as `"yes"`, `"12:30"`, `"0755"` or `"2026-01-31"`; anchors, tags, tabs and `---` inside a value are refused. For a description over several lines use `>-`: with `>` it ends in a line break, which some clients lose.
- **Limits**: 64 characters for the name, 1,024 for the description and 32 KiB for the whole frontmatter; 512 files in a skill, 1 MB per file, with paths of up to 10 levels and 400 characters. All skills together have at most 100 skills, 16 MiB of files and 512 KiB in the list a client gets; the skills that no longer fit, in alphabetical order, are left out.

### Changing them

ToolMesh looks at the files every 5 seconds and puts a change in force once two looks in a row find the same, so 5 to 10 seconds after it is saved and without a restart. New and removed skills are covered as well. The log line is `instructions and skills loaded, in force now`, with the names of the skills that were added, removed and changed. As long as one of the files keeps changing, ToolMesh waits with all of them.

- **A text with a mistake does not stop anything.** ToolMesh starts without it and loads the others. When a text that is in force gets a mistake, the version from before stays in force until the file is right again or ToolMesh restarts. Both are logged at `ERROR` with the file, the line and the reason, and [`toolmesh check`](#checking-the-configuration-toolmesh-check) reports them before a start.
- **Clients notice it later.** ToolMesh sends no change notifications. A client reads the instructions when it connects, and many keep the list of skills for a while: in Claude Code a new session or `/mcp` and *Reconnect* gets the new texts, and hosted clients can take longer.
- **Mount the directory**, not single files, as for [users.yaml](#changing-users-and-api-keys). The shipped `docker-compose.yml` does.

## File Broker

The file broker holds files that tool calls pass around without sending their content through the conversation: `upload_file` fetches a public URL into it, `POST /files/upload` takes a file directly (multipart field `file`, optional `ttl`), and tools with a binary response (audio, images, PDFs) return a download URL under `/blobs/<id>` instead of the bytes. Files are kept in `blobs/` in the data directory for their TTL: 1 hour by default, at most 24 hours for uploads, at most 100 MiB each unless `TOOLMESH_FILE_BROKER_MAX_FILE_BYTES` says otherwise. Files left there by a previous run are removed at startup, since the index of files lives in memory.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_FILE_BROKER_ENABLED` | `true` | `false` switches the file broker off: `upload_file` and `create_upload_url` are not offered, `/files/upload`, upload URLs and `/blobs/` answer `404`, and a tool with a binary response returns an error instead of a download URL. Must be `true` or `false`; anything else stops the server at startup. |
| `TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES` | `0` (no limit) | Bytes all files together may take. |
| `TOOLMESH_FILE_BROKER_MAX_BYTES_PER_USER` | `0` (no limit) | Bytes the files of one user may take. |
| `TOOLMESH_FILE_BROKER_MAX_FILE_BYTES` | `104857600` (100 MiB) | Bytes one file may have, for `upload_file` and `POST /files/upload`. Raise it for files that only a [resumable upload](#resumable-uploads) sends on; any other tool still takes at most 100 MB per request. |

The two quota limits must be plain integers of bytes, `0` or more, and the file limit a plain integer above `0`; anything else stops the server at startup. A larger file limit has two neighbors to check: a reverse proxy in front of ToolMesh may cap request bodies on its own (Cloudflare does at 100 MB on its smaller plans), so a larger file reaches the broker through `upload_file` from a URL; and `upload_file` gives a fetch 60 seconds, so the source has to deliver the file within that time. `POST /files/upload` spools a file to a temporary file while it reads the request, so a file briefly takes its size twice on disk. While the broker is on without `TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES`, the startup security-posture summary lists it as a relaxed control. Switch the broker off on an instance where callers have no files to exchange, such as a public demo.

- **Deleting a file.** `DELETE /blobs/<id>` needs MCP authentication and succeeds only for the user the file was created for, the same user it counts against. For anyone else it answers `404`, as for an unknown ID. A file created without a user cannot be deleted this way and goes after its TTL.
- **What counts.** A file counts from the moment it is written until it is deleted (`DELETE /blobs/<id>`) or removed after its TTL, which happens within a minute of the TTL running out. Uploads through `/files/upload` and `upload_file` count against the user who made the call, and so do binary responses of that user's tool calls.
- **A file that does not fit is refused.** `/files/upload` answers `507 Insufficient Storage`; `upload_file` and a tool with a binary response return an error. The message names the limit, the bytes already in use, and how to make room. A file of unknown length stops as soon as it reaches the limit, and nothing of it stays on disk. Each refusal is logged at `WARN` as `blob refused: file broker quota exceeded` with the `owner`.
- **Lowering a limit** keeps the files already stored; it only keeps new ones out until enough of them are gone.

### Rights of the file tools

`upload_file` requests a URL that the caller chooses, and both it and `create_upload_url` store a file. They therefore go through the same steps as the tools of a backend: [authorization](#authorization), the [gate policies](#gate-policies) in both phases, and the audit trail.

- **Grants.** Both count as `access: write` and belong to no backend. A caller with `all_tools`, with `access: [write]` or with the tool by name may call them; a grant on `backends` does not cover them. With the preset `team`, plan `free` may not. `tools/list` shows them only to callers who may call them. `tell_me_my_rights` names the kits that would add them. To give them to everyone:

  ```yaml
  grants:
    - everyone: true
      tools: [upload_file, create_upload_url]
  ```

  With an own OpenFGA server (`TOOLMESH_AUTHZ_MODE=external`) the store needs `can_execute` on `tool:upload_file` and `tool:create_upload_url`.
- **Policies.** `ctx.tool` is `upload_file` or `create_upload_url` and `ctx.toolAccess` is `write`. `ctx.params.url` is the whole URL, so a policy can limit the hosts `upload_file` may reach. When a server answers with a redirect, the policies are asked again with the URL it leads to, and a policy that refuses the call or changes any of its parameters ends it. A kit that covers `upload_file` replaces the policies as for any tool; the directive in the first line keeps this one in force:

  ```javascript
  // toolmesh: enforce-with-kit
  if (ctx.phase === "pre" && ctx.tool === "upload_file" && ctx.params.url) {
    if (!/^https:\/\/([a-z0-9-]+\.)*example\.com\//i.test(ctx.params.url)) {
      throw "upload_file may only fetch from example.com";
    }
  }
  ```

- **Audit.** Every call has an entry, also one that was refused or whose fetch failed, with `toolmesh` as the backend. For `upload_file` the metadata names the host of the URL (`url_host`) and those that redirects led to (`redirect_hosts`), and the URL is recorded without userinfo, query and fragment, which often carry a credential.
- **`POST /files/upload`** is no tool: every authenticated caller may store a file of its own there, within the quota. ToolMesh requests nothing for it.

### File handles in tool arguments

A file in the broker is named by its handle, `tm-blob://<id>`. A `file_url` parameter takes the bare handle and gets the file streamed. In the arguments of REST tools, composites and units, any other string that is as a whole a handle with a format is replaced: `#base64` by the Base64 text of the file, `#dataurl` by a `data:` URL with the media type of the file, `#url` by the download URL. The tools of MCP and SSH backends get a handle as it is written.

- **What policies and the audit trail see.** The value is put in before the argument check and the [pre-execution gate](#gate-policies), so that they, the audit entry and the API get the same value, as they would if the caller had written it out. That holds for `#base64` and `#dataurl` with values of up to 4 KiB, 256 KiB per call. For a longer one, and for every `#url`, the policy and the audit entry see the handle with the size and the SHA-256 of the file: `tm-blob://<id>#base64;size=<bytes>;sha256=<hex>`, for `#dataurl` followed by `;type=<media type>`. The request then carries exactly the file with this digest, or the call fails. A policy that must not let content pass unseen can refuse a value that starts with `tm-blob://`. The [DADL specification](https://dadl.ai/spec) v0.2 describes this differently in sections 6.2.4 and 6.2.5, where policies see the handle alone and the formats work in every parameter; what stands here is what ToolMesh does.
- **Composites and units.** Their arguments are resolved the same way before their own gate check, except that a bare handle stays, since the script may pass it on to a `file_url` parameter. Their script therefore gets a longer value as the handle with size and digest, and the call it passes the handle to sends the content; that includes the tool of an MCP server in a unit. A script may send the files its arguments name, each with a handle as a value of its own, and those stored since it started, also through a composite it calls. A handle it takes out of a longer text is refused. A bare handle among the arguments names its file in every form, so a policy on what a composite or unit sends has to look at it as well.
- **Only in the request body.** `#base64` and `#dataurl` are for body parameters. In a path, query or header parameter they fail the call; pass the value itself there. `#url` works in any parameter.
- **Limits.** A file put in with `#base64` or `#dataurl` may have up to 10 MB. All handles of one call together may expand to 50 MB, or to the tool's `max_body_size` if that is smaller; a handle that occurs several times counts each time. The call is refused by the sizes, before a file is read. Such a value stays in memory several times over until the API has answered, so the calls of one user may hold 50 MB of them at a time and those of all users 100 MB: a further one waits, and fails with a timeout when its time is up. A call whose handles expand to 1 MiB or less does not wait. For large files use `#url` or a `file_url` parameter, which do not count here. A tool that sends `multipart/form-data` has the file of a `file_url` parameter in memory during the call; the requests that carry files may take 100 MB for one user and 200 MB for all users together, and a further one waits in the same way. A file whose size its host does not say counts with the tool's `max_body_size`. While a call waits, the connection to the host of the file stays open; when the host closes it, the call fails and says that it had waited.

### Upload URLs

An agent that holds a file itself, rendered or downloaded with a local shell, gets it into the file broker without a credential of its own. The built-in tool `create_upload_url` returns a one-time URL; the agent sends the file there with a plain `PUT` and passes the returned `tm-blob://` handle on like one from `upload_file`.

```bash
# upload_url comes from create_upload_url
curl -fsS -T short.mp4 -H 'Content-Type: video/mp4' "$UPLOAD_URL"
```

- **One file, one hour.** The URL takes one file and accepts requests for one hour after it was created. The handle is part of the answer of `create_upload_url` and works once the file is complete; a `PUT` after that gets the same answer again and stores nothing. The file counts against the quota of the caller who created the URL, and its TTL (`ttl`, 1 hour by default, 24 hours at most) starts when it is complete.
- **Size and parts.** The file may be as large as the file broker's limit for one file (`max_bytes` in the answer of `create_upload_url`, 100 MiB by default). A proxy may cap a request below that, Cloudflare at 100 MB on its free and pro plans; then the file goes in parts: one `PUT` per part, in order, each with `Content-Range: bytes FIRST-LAST/TOTAL`. `create_upload_url` suggests 32 MiB per part (`part_bytes`). A part is stored completely or not at all, which also lets an interrupted upload continue: `GET` on the URL answers with the bytes stored (`received`), and the client sends the part that starts there. A part sent again because its answer got lost is answered `409` with `received`, and the client goes on with the next one.
- **Answers.** JSON with `received`, `complete` and `size`: `202` after a part, `201` when the file is complete, then also with `expires` and `content_type` of the file. No answer names the file: the handle comes only with `create_upload_url`, so the URL does not let anyone read what was uploaded. `409` while another request writes to the same URL or when a part does not start at `received`, `413` over the size limit, `507` over the quota, `400` for an empty file or a body that does not match its `Content-Range`, `404` for an unknown or expired URL. `500` when ToolMesh could not store a part; when the part file has lost what was stored before, the answer says so, `received` is back at 0 and the file has to be sent again from the start.
- **Optional checks.** With `size`, the URL takes only a file of exactly that size, and the size is checked against the limit and the quota when the URL is created. `content_type` sets the media type; without it, the `Content-Type` of the first `PUT` counts.
- **The URL is a credential.** Its token is the only one: whoever holds the URL can upload one file into the creator's quota until the file is complete or the hour is over. ToolMesh keeps only a hash of the token. The request log writes the path as `/files/upload/[REDACTED]`, and so do the `DEBUG` lines that log tool results and parameters, such as the answer of `create_upload_url`. One user may hold 16 upload URLs whose file is not complete, the server 256.
- **Slow connections.** A request to an upload URL, and an authenticated `POST /files/upload`, has 10 minutes to send its body and get the answer; other requests keep the server's shorter timeouts.

## Backend Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_BACKENDS_CONFIG` | `/app/config/backends.yaml` | Path to backend configuration YAML |
| `TOOLMESH_POLICIES_DIR` | `/app/policies` | Path to output gate policy directory |

**Strict reading.** `backends.yaml` is read strictly. A key that no field of an entry claims stops ToolMesh at startup with the line of the key, and so do two entries with the same `name`, whatever their transports, with the lines of both: `entries share a name: "wiki" in lines 12 and 48`. Remove or rename all but one of them. Names are compared as written, as tool calls are routed: `github` and `GitHub`, or `my-api` and `my_api`, are two backends with tool names of their own. They share a credential namespace, though (see [Credential and host binding](#credential-and-host-binding)), and `my-api` and `my_api` also the names of their tools in `execute_code` (see [MCP server backends](#mcp-server-backends)). White space around a name is the one difference the credential namespaces ignore, so a quoted name with white space around it, such as `"wiki "`, stops ToolMesh as well, with its line: `name has spaces around it: "wiki "`.

**Changes without a restart.** ToolMesh checks the modification time of `backends.yaml` every 5 seconds and loads the backends again after a change. A backend the change adds can be called right away, through `tools/list`, `discover_tools` and `execute_code` alike, and a backend it removes is gone from all three. A script that is running in `execute_code` while the reload lands keeps the tools it started with; the next script gets the new ones. A file that does not load keeps the previous backends: the log line is `hot-reload failed, keeping current backends`. An entry that does not load in a file that does, such as one whose DADL file is missing or does not parse, one with a `transport` other than `http`, `stdio`, `rest` or `ssh`, or a backend refused for its credential binding, is left out, also when its backend ran before the change: the reload ends where a restart on the same files would. Its own line gives the reason (`failed to parse DADL file`, `backend refused`, `SSH backend refused`), and the reload ends with `backends hot-reloaded with errors`, which names the entries left out in `backends` and their number in `not_loaded`. Only a reload that loaded every entry logs `backends hot-reloaded successfully`. At startup, entries that do not load are summed up the same way in the line `entries of backends.yaml did not load and their tools are not served`. An MCP backend that does not answer is not among them: it stays configured and is connected as soon as it answers. A reload reads `backends.yaml` once and loads every backend from that reading, so a change saved while a reload runs is loaded by the next one. A DADL file is read when its backend is loaded, so after changing only a DADL, touch `backends.yaml` to load it.

Units (`TOOLMESH_UNITS_DIR`) and the built-in `echo` backend are not part of `backends.yaml`. They are loaded at startup and stay as they are through every reload; changes to a unit, to its `unit.yaml` or to a DADL a unit uses take effect after a restart. A reload that would load a backend under the name of a running unit is refused as a whole: the log line `hot-reload failed, keeping current backends` names the unit, and the previous backends stay. Rename the entry, or restart ToolMesh. At startup an entry in `backends.yaml` takes precedence, and a unit of the same name is skipped. The `backends` list of a `unit.yaml` follows the names rule of `backends.yaml`: a unit with two backends of the same `name`, or with a name with white space around it, is not loaded, and the log line `failed to load unit` names the lines. So is a unit whose `unit` name has white space around it. The rule holds within one list: a backend of a unit may have the name of a `backends.yaml` entry or of a backend of another unit, and then shares its credentials (see [Credential and host binding](#credential-and-host-binding)).

A reload connects every MCP backend anew: new sessions, and for `transport: stdio` a new child process per backend. The sessions and child processes of the backends it replaces are ended once the calls already running on them have returned, so a reload cuts no call off; calls that start after the reload go to the new sessions. The wait lasts as long as the slowest of those calls, which `TOOLMESH_EXEC_TIMEOUT` bounds. Every ended session is logged as `disconnected backend` with the backend's name. Once they are ended, the new sessions of HTTP backends are asked whether they still answer, since some servers answer no session after one of theirs has ended (see [Tools that change while ToolMesh runs](#tools-that-change-while-toolmesh-runs)). A reload that fails keeps the running sessions and ends those it opened itself; the running sessions of HTTP backends are then asked as well. At shutdown the sessions in use are ended: a call that is still running gets 5 seconds to return and the child process of a `stdio` backend 5 seconds to end, then both are stopped.

### Credential and host binding

Every REST backend is bound to its `backends.yaml` entry. The binding comes from the operator's configuration, never from the DADL: a DADL cannot read the credentials of another backend, and the hosts its own credentials go to are limited as described below.

A DADL is code you install. It decides which requests its backend sends with that backend's credentials, so load DADLs only from sources you trust, as you would a program. ToolMesh keeps the credentials of different backends apart. The host binding narrows where a backend's own credentials can go, as a second line of defense; it cannot make a malicious DADL safe, any more than a configuration can make a malicious ToolMesh build safe.

- **Credentials.** Each configured entry has a namespace: its `name` upper-cased with `-` as `_`, followed by `_` (entry `shelly-cloud`: `CREDENTIAL_SHELLY_CLOUD_*`). A credential belongs to the entry whose namespace is the **longest** that starts its name, so `CREDENTIAL_GITHUB_ENTERPRISE_TOKEN` belongs to an entry `github-enterprise`, not to an entry `github`. Every named entry counts, whatever its transport: REST and MCP entries in `backends.yaml`, units and the sub-backends in `unit.yaml`. A backend reads a credential only if its entry owns it, or if the entry lists it in `credentials:` or maps it with `env:`. A credential in no namespace, or in one that two spellings of an entry name share (`my-api`, `my_api`), belongs to no entry and must be listed. The division follows the configuration on every reload: adding an entry `github-enterprise` takes its credentials away from `github` at once. REST entries need a `name`; an entry without one is refused.
- **Hosts.** Credentials, session cookies, OAuth2 token requests and session logins go only to the host of the effective `base_url` (the entry's `url`, or the DADL's `base_url`) on its port (for an `http` `base_url` on port 80 also its `https` form on 443), to the other hosts of its registrable domain by the public suffix list on the default port, and to the entries of the entry's `allowed_hosts:` list. An entry is a host (`api.example.com`), a wildcard for any depth below a domain (`"*.example.com"`, quoted in YAML) or an IP address (`10.0.0.5`, `"[2001:db8::1]"`), each on the default port, or with `:port` (`files.example.com:8443`) on that port only. An entry with a scheme, a path or other text is a configuration error and the backend is not loaded. With an `https` `base_url`, credentials go out over https only. The public suffix list includes shared hosting domains: `googleapis.com`, for example, is such a suffix, so each Google API host is a domain of its own and needs `allowed_hosts`. Many shared SaaS domains whose customers each get a subdomain, such as `atlassian.net`, `zendesk.com` or `service-now.com`, are not on that list: there, the tenants of other customers count as the same registrable domain, and only the DADL keeps the credentials on your tenant. Use a DADL you have checked for such a service, or one whose tools all stay on the `base_url` host. To make this visible, a backend whose DADL names other hosts of its domain says so when it is loaded: the `INFO` line `backend sends its credentials to other hosts of its base_url's domain as well` lists them under `hosts`. A host you list in `allowed_hosts:` is confirmed and no longer reported.
- **Checked at load.** The credentials the DADL's auth type reads (including `credential:<name>` in a session login body) and the scheme, host and port of `token_url`, absolute tool paths, an absolute health check path and the session login URL are checked when the backend is loaded, at startup and on every reload of `backends.yaml`. With `include_tools`, tools outside it are not checked: no request for them can be sent, and with `allow_private_url` their hosts do not count as destinations the configuration names. The health check tool is checked in any case. A backend that breaks the binding is not loaded: an `ERROR` line `backend refused` names it, each violation (with the entry that owns a refused credential), and the lines for its entry, in two groups (see [Lines the refusal names](#lines-the-refusal-names)). The other backends keep running and ToolMesh starts; the startup security-posture summary lists the refused backends at `ERROR`. There is no global switch, only these per-entry lines.
- **Checked again at run time.** The same binding is enforced where credentials are injected, where token and login requests go out, and where the cookie jar of a session backend adds cookies, for every request and every redirect hop. When an entry sets no `url` and the DADL's own `base_url` is `http`, ToolMesh warns at load that credentials go out unencrypted. A `token_uri` that a `jwt_bearer` service-account credential supplies itself is operator data and is not checked.
- **Names.** A DADL names credentials with letters, digits and `_` only; other names, and parameter defaults of the form `credential:<name>`, are refused when the DADL is parsed. In `credentials:` and `env:` the same applies; `env:` keys are read in upper case, so `credential_foo` and `CREDENTIAL_FOO` are the same key, and an entry with both is refused.
- **No secret.** `credential: none` in an auth block is the placeholder of DADLs for APIs without authentication. It is never looked up and needs no binding.
- **Units.** REST sub-backends of a unit are bound the same way through their `unit.yaml` entries. A sub-backend with the same `name` as a `backends.yaml` entry, or as a sub-backend of another unit, has the same namespace: both own its credentials, and each runs with the restrictions of its own entry only, so the `allowed_hosts` and `include_tools` of the `backends.yaml` entry do not apply to the sub-backend. That is how a unit uses the credentials of a backend. To keep them apart, give the sub-backend a name of its own; it then reads them only if its entry lists them in `credentials:` or maps them with `env:`.

Examples of entries that need a line, with the entry named like the DADL:

```yaml
  - name: shelly-cloud            # reads shelly_auth_key, outside CREDENTIAL_SHELLY_CLOUD_*
    transport: rest
    dadl: shelly-cloud.dadl
    credentials: [shelly_auth_key]

  - name: youtube                 # token_url on oauth2.googleapis.com
    transport: rest
    dadl: youtube.dadl
    allowed_hosts: [oauth2.googleapis.com]
```

#### Lines the refusal names

The `backend refused` line sorts the lines for the entry by what they do:

- **`add_to_backends_yaml_entry`** holds the lines that keep the binding as it is. There is one kind: for a credential name outside the entry's namespace, an `env:` line that gives this backend a credential of its own (`CREDENTIAL_<ENTRY>_<NAME>`, which you then set).
- **`check_before_adding`**, with a `warning`, holds the lines that give the DADL what it names: `credentials:` for a name outside the entry's namespace, which makes the backend read that variable itself, the one every entry reads that owns or lists the name, and `allowed_hosts:` for every host and port the DADL names beyond the binding, which sends this backend's credentials there. That includes another port of the backend's own host, where another service may listen, and another host of its domain on a port of its own. The DADL chose these names and destinations. Add such a line only when you know the destination belongs to the API, or that the backends are meant to share the credential. A host that an entry could not name exactly, such as one written with a `*` in a tool path, gets no line; it needs a change to the DADL.

The second case is common when one DADL serves two backends. An entry that points `openai.dadl` at a server of your own reads `openai_api_key`, which belongs to the entry `openai` when that is configured too. `credentials: [openai_api_key]` would send the OpenAI key to your own server; the `env:` line gives the backend a key of its own:

```yaml
  - name: my-llm                  # openai.dadl against an OpenAI-compatible server
    transport: rest
    dadl: openai.dadl
    url: "https://llm.example.com/v1"
    env:
      CREDENTIAL_OPENAI_API_KEY: CREDENTIAL_MY_LLM_OPENAI_API_KEY
```

**Upgrading.** After an upgrade, backends whose DADLs read credentials outside their entry's namespace, or use hosts outside the registrable domain of their `base_url`, are refused until these lines are added. `docker compose run --rm toolmesh check` with the new image lists them before the upgrade ([`toolmesh check`](#checking-the-configuration-toolmesh-check)); a credential that is not set, and whose name does not read like one, shows there as `(hidden)`. Or check the log for `backend refused` after the first start, add the lines it names under `add_to_backends_yaml_entry`, check the ones under `check_before_adding` before you add them, and the next reload of `backends.yaml` loads the backends. A DADL with a credential name other than letters, digits and `_`, or with a parameter default `credential:<name>`, is refused when it is parsed and needs a change to the DADL itself.

### Backend hints

A backend entry can carry a `hint:`: what an agent must know before it uses this backend in this deployment, such as a naming convention or a page to read first. Say what the caller must do, not what the backend is; the description from the API definition already says that.

```yaml
backends:
  - name: wiki
    transport: rest
    dadl: wiki.dadl
    hint: >-
      Page names start with a type prefix and use lowercase words joined by
      underscores. Read the page naming_rules before you create or rename a page.
    hint_required_for: [write, dangerous, admin]
```

Without `hint_required_for` the hint is advice. ToolMesh attaches it to the first tool call each user makes into the backend and forgets on restart whom it has told. It cannot tell one conversation from the next, because an MCP request carries no session, so a second conversation of the same user gets no hint.

A backend without a description of its own, such as an MCP server, also shows its hint in the description of `execute_code`, which a model sees before its first call. The hints of these backends stand there first, and the descriptions of the other backends follow. ToolMesh keeps the whole text within the 16,384 characters that Claude Code passes on. With many backends it shortens the longest descriptions, which then end in `…`; `discover_tools` finds the tools of every backend either way.

With `hint_required_for` the hint is a precondition and reaches every conversation:

- **Which tools.** The list names access classes, single tools, or both. A class (`read`, `write`, `admin`, `dangerous` or one a DADL defines) covers every tool of that class. A tool name covers that tool, written as the backend calls it (`create_page`) or with the backend prefix (`wiki_create_page`). `all` covers every tool of the backend, including tools without a class. An entry that covers no tool, such as a misspelled name, is reported in the log with a warning at startup.
- **Refusal.** A script that calls such a tool without proof is refused before it runs. None of its calls is executed, so nothing is read twice and no write is left half done. The refusal carries the hint and an argument for `execute_code`: `"proofs": ["<backend>:<digest>"]`.
- **Proof.** The agent runs the same code again and passes that argument next to `code`. The proof holds for that one run; the agent keeps it in its conversation and passes it with each script that needs it. A new conversation does not have it, is refused once, and has the hint before its first such call.
- **Fixed scripts.** The proof is an argument of the run and not part of the script. A script cannot present a proof on its own, so a turn of the agent lies between the refusal and the next run. A script whose text must stay as it is, such as one a scheduled agent runs unchanged, needs no change: the agent that starts it passes the proof.
- **How a script is checked.** ToolMesh looks in the text of the script for the tools it names, as `toolmesh.<tool>` or `toolmesh["<tool>"]`. A name in a comment counts as well. A tool the script reaches under a name it computes is refused at the call instead, and the script stops there, also when it catches errors. The error says how many calls ran before it, so that the next run does not repeat them. The result lists those calls: read calls by the size of their result only, since the script reads again anyway, and all others in full.
- **Expiry.** The proof is a digest of the backend name, the hint text and the date (UTC). It expires at the end of the day and when you change the hint. A script that passes an expired proof is refused before it runs and gets the hint in force with the new proof. A proof holds across restarts, and across instances with the same configuration.
- **Audit.** Each tool a refusal names is an audit entry with status `denied` and `hint_required` in its metadata. The log has a line for every refusal, also for one that only an expired proof caused. The refusal comes after authorization: a caller that may not call the tool gets the authorization denial and not the hint.

Limits:

- The proof shows that the hint was delivered to the conversation. It does not show that the agent followed it, and it is no access control: who may call a tool is decided by [authorization](#authorization).
- A script can read a page the hint points to and write in the same run. The agent then sees the page only after the write. A hint that asks for reading something first should ask for it in a run of its own.
- A direct MCP call to such a tool (a tool listed under `expose_tools`) cannot carry a proof and is refused with the same text. Agents reach these tools through `execute_code`.
- A caller without a model behind it cannot react to the refusal: nothing reads the hint and passes the proof. Do not list tools that such callers use.
- Calls a composite tool makes on its own are not checked; the access class of the composite decides.
- `hint_required_for` without a `hint` is a configuration error: ToolMesh does not start with such a `backends.yaml`, and a reload keeps the previous backends.

### MCP server backends

ToolMesh connects to an MCP server (`transport: http` or `stdio`) in revision 2026-07-28 where the server speaks it, and with the `initialize` handshake of 2025-11-25 where it does not. Nothing is configured for that: ToolMesh asks `server/discover` first, and a server of the older generation that answers with an error gets the handshake. A stdio server that says nothing to a request before `initialize`, or ends on it, is started again and gets the handshake directly; that costs up to ten seconds at the first connect and nothing afterwards. The `connected to backend` log line names the revision in `protocol`.

ToolMesh announces no client features to a backend: no roots, no sampling, no elicitation. A backend that asks for one of them anyway, with a request of its own or by answering a tool call with `input_required`, gets no input; the tool call fails with a message that names what was asked for.

Revision 2026-07-28 deprecates parts of MCP that a later revision may remove, among them the HTTP+SSE transport (a `url` that ends in `/sse`), roots and sampling. ToolMesh logs a warning, once per backend and feature, when a backend uses one of them, so that the log tells which backends that will concern:

- `backend uses a part of MCP that revision 2026-07-28 deprecates`, with `feature` (`http+sse transport`), when the backend is connected
- `backend asked its client for input, which ToolMesh does not provide`, with `method` (`sampling/createMessage`, `roots/list`, `elicitation/create`), when the backend asks

Logging is deprecated as well, but a backend is not reported for it: servers built with an SDK announce the capability whether they log or not.

A tool parameter that a backend marks with `x-mcp-header` is repeated in the `Mcp-Param-…` header of ToolMesh's request to that backend, as the revision asks. The mark is not passed on in the schema ToolMesh lists for the tool.

An MCP server can declare [behavior hints](#tool-annotations) for its tools (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`). A client may run a tool marked read-only without asking its user, so a server that marks a writing tool read-only, by mistake or on purpose, takes that question away from the user. ToolMesh therefore does not pass a server's hints on by default. An entry with `trust_annotations: true` has `tools/list` give its tools under `expose_tools` the hints its server declares, as the server declares them at the time: a server that changes them while ToolMesh runs changes them in `tools/list` as well. Set it only for a server whose hints you have checked and whose operator you trust. `readOnlyHint` and `idempotentHint` are passed on when they are `true`; `false` is their default. On a REST or SSH entry the setting does nothing and is reported with the warning `trust_annotations is honored for MCP server backends only, ignoring it`.

```yaml
  - name: docs
    transport: http
    url: "https://docs.example.com/mcp"
    expose_tools: [search_docs]
    trust_annotations: true       # pass on the server's hints for search_docs
```

Where the name of one MCP backend starts the name of another, as `git` and `git_hub` do, a tool name belongs to the backend with the longest name that starts it: `git_hub_search` is the tool `search` of `git_hub`, on every call. That is the rule the rights of a call are checked by. A call that this backend does not offer fails; it is not passed on to the backend with the shorter name. A tool of the shorter backend whose name falls under the longer one (`hub_search` of `git`) cannot be called. It is not listed and not promoted, and the log names it with the warning `tool is not reachable: its name is routed to another backend`. Renaming one of the two backends makes it reachable again. The same holds for backends of any transport: with a REST backend `git_hub`, a tool `hub_search` of the MCP backend `git` is neither listed nor promoted, and the same warning names it, since calls of `git_hub_search` reach `git_hub`.

Two tools can also share a name in `execute_code`, where a script calls a tool as `toolmesh.<name>` and every character of the tool name other than a letter, a digit or `_` becomes `_`. The tool `read` of a backend `notes-app` and the tool `app_read` of a backend `notes` are both `toolmesh.notes_app_read`. Such a name belongs to the tool of the backend with the longer name, here `notes-app`, whatever order the backends are listed in. Between backends with names of the same length, and between two tools of one backend, the tool whose name needs no replacing keeps it, otherwise the name that sorts first. The other tool cannot be called from `execute_code`. `discover_tools`, `toolmesh.discover` and `toolmesh.describe` do not show it, and `tell_me_my_rights`, which takes tool names as `discover_tools` prints them, answers for the tool the name reaches. A direct call of the other tool's full name, or of its name under `expose_tools`, still reaches it, and `tell_me_my_rights` answers for it when asked with its name under `expose_tools` or with a full name that has a character a sandbox name cannot have; a full name that is at once the sandbox name of the first tool is answered for the first tool. The log names it with the warning `tool is not reachable from execute_code: another tool has its sandbox name`, with the names of both tools and their backends, once while the two share the name: at startup, or at the first `execute_code` run after the tool list changed. One tool list logs at most 20 such pairs, and a line with the number of the others. Renaming one of the two backends makes both reachable; two tools of one backend can only be told apart by renaming one of them on that backend.

The rule holds as well when an MCP server adds a tool while ToolMesh runs. Where the MCP backend has the longer name, the tool it adds takes the name from the other backend's tool, and a script that used the name reaches the added tool from then on, given the rights for it. The warning shows when that happens; `include_tools` keeps an MCP backend from adding tools at all.

A backend that returns its tool list in pages is read to the end of the list, for at most 100 pages. A backend that returns a cursor even then is cut off there, with the warning `tool list cut off`. So is a list of more than 5000 tools, 16 MiB or about a million JSON values, where a page counts also with what is not kept of it, such as its metadata: the backend keeps the tools up to that point. A tool that takes more than 256 KiB as JSON, or whose name is longer than 256 bytes, is left out, with the warning `tools left out for their size`, which is repeated only when other tools are left out.

An answer of an MCP backend may have up to 16 MiB, after unpacking where it is compressed, and about a million JSON values (1048576), since a small value such as an empty list takes many times the memory of its text. One with more values fails its call with `the answer of the backend has more than 1048576 JSON values`; a notification with more is ignored, or fails the call on whose stream it comes. Over Streamable HTTP, a larger one, as JSON or as an event of a stream, fails its call with `the answer of the backend is larger than 16 MB`, and the session stays. Over HTTP+SSE (a `url` that ends in `/sse`) and `stdio`, where all answers come over one connection, and on the stream of notifications, a larger message ends the session, and the backend is connected again. Over these connections a message whose JSON is nested deeper than 1000 levels, or is no JSON-RPC message, ends the session too.

A call that the server refuses with an HTTP status, for example `413` for an argument larger than the server takes, fails with `the backend answered the call with HTTP status 413 Request Entity Too Large`, or over Streamable HTTP with the JSON-RPC error the refusal carries. One that it answers over Streamable HTTP with something that is no JSON-RPC message, such as a login page, fails with `the backend answered the call with something that is no JSON-RPC message`. One whose answer breaks off, and whose rest the server refuses or does not send, fails as well. None of them ends the session that all callers of the backend share. ToolMesh asks the backend within 5 seconds after such a call, with a `ping` and for its tool list, and connects it again when the server refuses both, with whatever status. `429` does not count: a server that has too many requests to answer keeps its session. So does one that refuses the `ping` alone. A server of revision `2026-07-28` has no `ping`, and no session to be replaced; ToolMesh reads its tool list.

#### Tools that change while ToolMesh runs

An MCP server can add and remove tools while it runs, and come back from a restart with another list. ToolMesh follows that without a restart of its own:

- **When the backend says so.** A backend that sends `notifications/tools/list_changed` has its list read again at once. A backend that sends many of them is read once every 5 seconds at most.
- **At an interval.** The list of every connected backend is read again every 60 seconds, because not every change is announced: a server may send no notification, the stream a notification arrives on may be down, and a server of revision 2026-07-28 that was restarted answers the next request like the one before. The stream of such a server is not opened again once it has ended; from then on its changes are found by this reading.
- **After the connection was lost.** A backend whose session has ended is connected again in the background, and its list is read over the new session. That happens at once for a session that had lasted a minute, and at the growing intervals below for a backend whose sessions end sooner. A call that finds the session closed connects the backend itself and is sent over the new session, and so is a call the server answers with `404` when it answers a `ping` over the same session with `404` too, because it no longer knows the session, for example after a restart. A call that was running when the session ended, or whose connection broke, is not sent again: the backend may have run it. An error the backend sends, whatever its text or code, neither replaces the session nor repeats the call.
- **When a session stops answering.** Before each reading, ToolMesh asks the session of an HTTP backend with a `ping` whether it still answers. A session that answers neither the ping nor the reading that follows, 10 seconds each, is replaced: calls no longer go to it, the calls running on it are left to finish, and once it is closed the backend is connected again. Until then a call to the backend fails at once as not connected. The log line `backend did not answer on its session, connecting it again once that session is closed` names the backend. Any answer keeps the session, an error included, and so does the answer to a call on it; only a server that refuses the ping and the reading with an HTTP status is connected again, as described above. Only what the server sends counts: a ping or a call that runs into `TOOLMESH_MCP_TIMEOUT` got no answer, and neither did a call that fails because the connection does. A call that ran on the session when it fell silent keeps it until the call has returned, at most until the call's deadline (`TOOLMESH_EXEC_TIMEOUT`), and the session is asked again as soon as those calls have returned, also when the periodic reading is off: a server that handles one request at a time says nothing while it works on a call, and the calls that come meanwhile wait for it as they would otherwise. Calls that come after it fell silent do not keep it. A backend that leaves pings unanswered and answers the reading keeps its session; the log line `backend did not answer a ping but answered the reading of its tool list` names it once. From then on its reading after a ping without an answer gets 60 seconds instead of 10, and so does that of a backend whose session was replaced before it had answered any ping, until one of its sessions does: a server that ignores pings and takes longer than 10 seconds for its tool list loses its session once at most. A session can stop answering without ending when a server serves all of its sessions over one connection: such a server answers only the session opened last, and no session at all once one of them has been closed. A reload of `backends.yaml` opens the new session before it closes the old one; once it has closed sessions, the old ones or, when it is refused, those it opened itself, the sessions in use are asked at once, and so is the session of a backend when another session of it has ended. A server of revision 2026-07-28 is not asked, it keeps no session, and neither is a `stdio` backend, which is a process of its own for every session.
- **When the backend was down.** A backend that cannot be connected when ToolMesh starts, or when `backends.yaml` is loaded again, is tried again after 5 seconds and then at doubling intervals of up to 5 minutes. The log line `backend is not connected, trying again later` names the backend, the error and the wait. A call to a backend that is not connected fails at once, and has the next attempt made within 5 seconds.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_MCP_REFRESH_INTERVAL` | `60` | Seconds between two readings of the tool list of a connected MCP backend, at most `86400`. `0` turns the periodic reading off: the list then follows notifications and reconnects only, a server of revision 2026-07-28 whose stream has ended is not followed until it is connected again, and a session that stops answering is found only after a reload or a notification. |

A changed list shows in `discover_tools`, in `execute_code` and, for tools under `expose_tools`, in `tools/list`. A script that is running in `execute_code` keeps the tools it started with; the next script gets the new ones. Every reading goes through the checks of the first: `include_tools` decides what the backend exposes, a tool whose name is routed to another backend is left out, and the entries of `include_tools` and `expose_tools` are compared with what the backend offers. A tool under `expose_tools` that the backend did not offer at startup is promoted once the backend offers it.

A reading that finds another list is logged as `backend tool list changed`, with the names of the tools `added`, `removed` and `changed`, at most 20 names each. A tool counts as changed when it keeps its name and gets another description, another input schema or, with `trust_annotations`, other hints. A reading that finds the list as it was logs nothing. While a backend is slow to answer, calls to the other backends and to its own tools go on.

A backend of revision 2026-07-28 that returns its tool list in pages gets a new session after 1000 pages read with a cursor, or 64 MiB or about four million JSON values of them, logged as `replacing the session of backend`. The SDK ToolMesh uses keeps every such page for as long as a session lasts. Calls that are running on the old session finish there.

What this means for a configuration:

- A tool that a backend adds is available to every caller whose rights cover it. A grant for a whole backend (`backends`, `all_tools`) covers the tools the backend adds later, as it does after a restart; a grant or a deny that names tools covers those names only, so a deny does not reach a tool the backend adds under another name. Where a backend must not gain tools on its own account, name its tools in `include_tools`: a tool outside the list is neither listed nor callable, whenever the backend starts to offer it.
- The description and the input schema of a tool are what a model reads about it, and a backend can change them at any time. The `changed` names in the log line are the record of that.

ToolMesh's own endpoint sends no change notifications (see [Protocol revisions](#protocol-revisions)); a client gets a changed list with its next `tools/list`.

### SSH backends

A backend with `transport: ssh` runs commands on hosts over SSH. It gives an agent no shell. A command file lists the commands as templates: a fixed argument vector with placeholders for typed parameters. Each command is a tool; a call picks one and fills in its parameters, and ToolMesh builds the command line. For every call ToolMesh connects, logs in with the backend's key, runs the one command without a terminal and disconnects. Nothing is kept between calls.

```yaml
backends:
  - name: web
    transport: ssh
    commands: ssh/linux-host.yaml          # the command file, relative to this file's directory
    ssh:
      user: toolmesh                       # the account on the hosts
      hosts: [web1.example.com]            # host or host:port
      known_hosts: ssh/known_hosts         # the keys of the hosts, OpenSSH format
      key_credential: web_ssh_key          # CREDENTIAL_WEB_SSH_KEY holds the private key
      passphrase_credential: web_ssh_key_passphrase   # only for a key under a passphrase
```

| Key | Description |
|-----|-------------|
| `commands` | Path of the command file. Required |
| `ssh.user` | Account on the hosts. Required |
| `ssh.hosts` | One or more hosts, each `host` or `host:port` (`"[2001:db8::1]:2222"` for IPv6 with a port). Required |
| `ssh.known_hosts` | Path of a file in OpenSSH `known_hosts` format with the key of every host. Required |
| `ssh.key_credential` | Name of the credential that holds the private key |
| `ssh.key_file` | Path of a private key file, instead of `key_credential`. Exactly one of the two is required |
| `ssh.passphrase_credential` | Name of the credential that holds the passphrase of the key |

Relative paths start at the directory of `backends.yaml`. `hint`, `hint_required_for`, `include_tools`, `env` and `health_check` work as for other backends. `expose_tools` is ignored with a warning. An entry with `dadl`, `url`, `command` or `user_credentials` is refused, as is one whose command file does not pass the checks below; the log names the reason in a line `SSH backend refused`, and the other backends keep running.

#### The command file

```yaml
backend:
  type: ssh
  description: Status, logs and restarts of services on a Linux host
  defaults:
    timeout: 30s
  tools:
    journal_tail:
      description: Last lines of a unit's journal
      access: read
      argv: [journalctl, -u, "{unit}", -n, "{lines}", --no-pager]
      params:
        unit:  { pattern: "[a-z0-9@_.-]+\\.service" }
        lines: { type: integer, default: 100, min: 1, max: 500 }
    service_active:
      description: Whether a service runs
      access: read
      argv: [systemctl, is-active, "{unit}"]
      success_exit_codes: [0, 3]
      params:
        unit: { enum: [caddy, toolmesh] }
    service_restart:
      description: Restart a service
      access: write
      argv: [sudo, -n, systemctl, restart, "{unit}"]
      params:
        unit: { enum: [caddy, toolmesh] }
```

A command takes these keys:

| Key | Description |
|-----|-------------|
| `description` | What the command does. Required; it is what a caller chooses the command by |
| `access` | Access class: `read`, `write`, `admin`, `dangerous` or a name of your own. Required |
| `argv` | The program and its arguments, one list item per argument. Required |
| `params` | The parameters the placeholders in `argv` stand for |
| `timeout` | Longest run, connect included. Default `30s`, at most `10m` |
| `max_output` | How much of stdout and of stderr the result carries, each. Default `128KB`, at most `4MB` |
| `success_exit_codes` | Exit codes that are a result and no failure. Default `[0]` |

`backend.defaults` sets `timeout` and `max_output` for all commands. A parameter takes `type` (`string`, the default, `integer`, `number` or `boolean`), `default`, `description` and its limits: `pattern` or `enum` for a string, `min` and `max` for a number, `enum` for either, `max_length` for a string (default 1024 bytes).

A placeholder is `{name}`; an item may hold several, next to literal text (`"--since={since}"`). Write `{{` and `}}` for literal braces, and put items with a placeholder in quotes, since YAML reads a bare `{unit}` as a mapping.

The file is read strictly, and a file that leaves a command wider than its author may have meant is refused:

- A key the file format does not know.
- A command without `description` or `access`.
- A string parameter with neither `pattern` nor `enum`. A pattern must match the whole value, anchors or not. To take any text, say so: `pattern: ".*"`.
- A parameter without `default` that is marked `required: false`: every placeholder needs a value. A parameter without a default is required.
- A placeholder in `argv[0]`, a placeholder without a parameter, a parameter no placeholder uses, a parameter named `host`.
- A `default` outside the parameter's own limits.

#### How a call becomes a command line

- **Checked first.** Arguments are checked against types and limits before the [pre-execution gate](#gate-policies) runs, with defaults filled in, so a policy sees the values the command line is built from. A refused argument is an `invalid_input` error and reaches no host.
- **One argument per item.** Every `argv` item becomes one argument in single quotes. Whatever a value contains (`;`, `$(...)`, quotes, spaces, line breaks), the program receives it as that one argument; it cannot add an argument or start a second command. sshd hands the command line to the login shell of the account, so that shell has to read single quotes the way a POSIX shell does. bash, dash, zsh and fish do, and are tested; csh, PowerShell and `cmd.exe` do not.
- **No options from values.** A string value that starts with `-` is refused, since the program would read it as an option. Values of an `enum` and the `default` are the author's and are exempt. An integer or number is at least `0` unless the parameter declares a lower `min`.
- **The result** is a JSON object: `host`, `command` (the line as it was sent), `exit_code`, `stdout`, `stderr`, `duration_ms`, and `stdout_truncated` or `stderr_truncated` when output was cut at `max_output`. Bytes that are no UTF-8 arrive as the replacement character. A command that ends with an exit code outside `success_exit_codes`, or by a signal (`signal`), is an error result with the same content.
- **Timeout.** When the time is up, ToolMesh asks the host to end the command (`SIGTERM`) and closes the connection. The result is an error with `timed_out: true` and the output so far. Without a terminal, a program that ignores the signal and writes nothing keeps running on the host; where that matters, bound it there (`timeout 60 ...` in `argv`).
- **Failures before the command.** A host that is down, a refused login and a host key that is not the known one fail the call; nothing was run. The caller reads which host and what went wrong. File paths, credential names and what to do about it are in the log, in a line `SSH backend cannot connect`.

A template is as wide as its program. `[sh, -c, "{script}"]` is a shell again, and programs such as `find` (`-exec`), `tar`, `awk`, `git`, `docker` or an editor run other programs on request. Prefer exact programs with constrained values, and limit the account at the host as well: an account of its own, `restrict` and `from=` in `authorized_keys`, and `sudoers` entries with exact commands for the privileged templates. Use `sudo -n`: there is no terminal for a password prompt.

#### Key and passphrase

The private key comes from the [credential store](#credential-store): `key_credential: web_ssh_key` reads `CREDENTIAL_WEB_SSH_KEY`. With the command store the key and its passphrase live in Vault, OpenBao, a sops file or a file sealed with ergosum, and never in ToolMesh's environment. The value is the key in OpenSSH or PEM form. A source that holds one line per value can carry it with `\n` written for every line break, or as the whole key in base64 (`base64 -w0 id_ed25519`).

A key under a passphrase needs `passphrase_credential`, the name of the credential with the passphrase. With `key_file` the encrypted key stays in a file on the ToolMesh host while its passphrase comes from the credential store, so neither place alone holds a usable key.

```bash
# .env, or the output of the command store
CREDENTIAL_WEB_SSH_KEY="-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA...\n-----END OPENSSH PRIVATE KEY-----"
CREDENTIAL_WEB_SSH_KEY_PASSPHRASE=the passphrase
```

Key, passphrase and `known_hosts` are read for every connection: a rotated key or an added host key takes effect with the next call, without a restart. One key serves all callers of the backend; who may call which command is decided by [authorization](#authorization). An entry named `web` owns `CREDENTIAL_WEB_*` ([credential and host binding](#credential-and-host-binding)), so the DADL of another backend cannot read the key.

#### Host keys

ToolMesh connects only to a host whose key `known_hosts` lists. There is no setting that turns the check off and no trust on first use. Collect the keys once and compare their fingerprints with the hosts' own before you rely on the file:

```bash
ssh-keyscan web1.example.com >> config/ssh/known_hosts
ssh-keygen -lf config/ssh/known_hosts     # compare with: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub on the host
```

Use `ssh-keyscan -p <port>` for a port other than 22. A host with several keys is asked for one of the types the file lists for it.

#### Several hosts

With more than one entry in `ssh.hosts`, every tool takes the required parameter `host`, whose value is one of the entries as written. Rights stay per backend and tool: a caller that may call `web_service_restart` may call it on every host of `web`. Hosts that need different rights get entries of their own, which can share a command file.

#### Health

The health check of an SSH backend connects to every host and logs in, without running a command. It runs at startup, after a reload and every 15 minutes, and the `health_check` block tunes it as for [REST backends](#backend-health-checks). `/health` reports a failing backend with one of these reasons: `ssh_key_unavailable` (the key or its passphrase cannot be loaded), `ssh_known_hosts_unreadable`, `ssh_host_key_unknown`, `ssh_host_key_rejected` (the host presents another key), `ssh_login_refused`, or a transport error such as `connection_refused` or `timeout`. With several hosts the reason says how many failed; the log line `SSH health check failed` names the host. There is no `<backend>_health` tool.

#### What it does not do

- No shell and no session. Each call is one command; a `cd` or a variable does not last to the next call.
- No terminal and no input: programs that prompt or draw a screen do not work, and a command gets nothing on stdin.
- No file transfer, no port forwarding, no agent forwarding, no jump host.
- Login with a key only, and with one key per backend. There are no credentials of users for this transport.

### Requests to REST backends

These rules apply to every REST backend, whatever its `backends.yaml` options:

- **Redirects.** A redirect to the origin of the request (same scheme, host and port), or from `http` to `https` on the same host, is followed unchanged. A redirect from `https` to `http` is refused. A redirect to any other origin is refused when it would send the request body again (`307`, `308`) and otherwise followed with only content negotiation headers (`Accept*`, `User-Agent`, `Range`, conditional headers): injected credentials, other custom headers and the `Referer` are dropped. Once a hop has left the origin, the rest of the chain is treated as foreign, also a hop back to the original host. An API that needs credentials on another host has to name that host in its DADL.
- **A `3xx` that is not followed.** A redirect that is refused, or that goes beyond 10 hops, fails the call as a transport error. A `3xx` that comes back as the answer, such as `304 Not Modified`, `300`, a redirect without a `Location` header or a `307`/`308` whose request body (a streamed `file_url`) cannot be sent again, fails the call with the error code `unexpected_status`, with and without an `errors` block, as DADL spec v0.2 section 8 requires. Its body is never passed on as the result: a streamed binary response with such a status fails the call and stores nothing, and on a later page of an `auto` pagination such a status ends the pagination, as a `4xx` or `5xx` there does, without adding its body to the pages before it.
- **Error answers without an `errors` block.** A call that fails on a status outside `2xx` and whose tool has no `errors` block, and any streamed binary call that fails, gets the default error code of DADL spec v0.2 section 8.2 for the status, and its text quotes the API's answer, at most 4 KiB of it. On a tool with `response.redact` the quote is redacted with the tool's paths, or left out when they cannot be applied to it: when the answer is not JSON, when it is larger than 64 KiB (the answer of a binary tool can be up to 100 MB, and parsing it would cost many times that in memory), or when the tool has a `result_path` or `transform`, since the paths then name places in the shaped result. A tool with an `errors` block quotes what `message_path` and `code_path` find in the answer instead, and the first KiB of the answer when a `message_path` is set and finds nothing in it; `response.redact` does not apply to that text, since DADL spec v0.2 section 9.3 keeps error answers out of the response pipeline.
- **Token and login requests** (`auth.type: oauth2` and `session`) never follow redirects. They use the same connection rules as tool calls: `allow_private_url` and `tls_skip_verify` apply to them too.
- **Session login URL.** `login.path` is appended to `base_url` and must stay on the host of `base_url` (with the same userinfo, if `base_url` has any); it has to start with `/`.
- **Path parameters.** A path parameter value fills one path segment. Where its placeholder is a whole segment, with `/` before it and `/`, `?` or the end of the path after it (`/interface/ethernet/{id}`), what RFC 3986 allows in a segment is sent as it is: letters, digits, `-` `.` `_` `~`, `!` `$` `&` `'` `(` `)` `*` `+` `,` `=`, `:` and `@`. Everything else is percent-encoded, `/`, `?`, `#`, `%`, `;`, white space and every byte outside ASCII among it. An ID such as `*3D`, as the RouterOS REST API hands them out, thus reaches the API as `*3D`, and a value that is already percent-encoded is encoded once more: `%2A` is sent as `%252A`. Where the placeholder shares its segment with other text of the tool path (`{id}.json`, `Orders(Id='{id}')`), `!` `'` `(` `)` `*` `,` are encoded as well (`%2A3D.json`): the tool path can give them a meaning there, and a value with `'` and `,` sent as it is could close the quote and add a key of its own. A backend with `auth.type: sigv4` sends the path in the encoding its signature covers, with these characters encoded wherever they stand. The values `.` and `..` are refused, also with white space around them or with `+` there, which a server that form-decodes its path reads as a space, and so is a value with such a part between two `/` (`../admin`). A value with `/` is refused when a part of it is empty, at either end or between two `/` (`/`, `a/`, `a//b`): a proxy that decodes `%2F` and merges slashes would read `/projects/%2F` as `/projects/`, the collection instead of one object. A value that contains a control character, `;` or a backslash is refused as well: a server or proxy can cut a `;` suffix off a path segment or read a backslash as `/`, and would then see `..;` or a `..` followed by a backslash as a dot segment. The same rules apply to the value once percent-decoded, since a proxy that forwards the decoded path to a server that decodes it again reads `%2e%2e` as `..`: `%2e%2e`, `a%2F..%2Fb`, `%2F` and `..%3B` are refused. They are checked through four rounds of decoding, and a value that still holds escapes after the fourth is refused. An object whose name holds such text, such as an S3 key `report%3Bfinal.pdf`, cannot be addressed through ToolMesh. Only the `%XX` escapes are decoded for this check, not decodings of single servers such as `%u002e`. A joined URL that leaves the scheme, host or path prefix of `base_url` is refused before any request is sent, as is a tool path that does not parse. Only a DADL tool path that is itself an absolute `http(s)` URL with a host addresses another host, and parameter values cannot make a relative path into one: a call whose values would turn a path such as `{a}//{b}/x` into a URL is refused. The scheme, host and port of an absolute tool path must not contain a `{placeholder}`, which `lint-dadl` and the loader refuse. They also refuse a `{placeholder}` after a `?` or `#` in a tool path (`/search?q={q}`): a path parameter is escaped as a path segment, which leaves `&` and `=` as they are, so its value could add query parameters. Declare such a parameter with `in: query`. A `/` in a value is sent encoded (`%2F`) and stays one path segment, as `group%2Fproject` needs. A proxy in front of the API that decodes `%2F` still turns such a value into two segments, which the API may route to another resource, so such a proxy should not decode it; the rules above only keep it from turning a value into a step up the path or an empty segment.
- **Parameter types.** Arguments are checked against the declared DADL types before the [pre-execution gate](#gate-policies) runs: `boolean` takes only `true` or `false`, `integer` a whole number or a string of decimal digits with an optional sign, `number` a number or a plain decimal string, `array` and `object` their JSON forms, `string` a string, number or boolean but no array or object. The file types are passed as given, except that a query parameter takes an array only when it is declared `array` (see [Array query parameters](#array-query-parameters)). A mismatch is answered with an `invalid_input` error and never reaches the gate or the API. Accepted numeric strings become numbers (an integer beyond 2^53 stays a string), a number or boolean for a `string` parameter becomes the text the request carries (`42` becomes `"42"`, also in a JSON body), and declared defaults are filled in before the gate, in the same form as a value the caller sends (the default `"5"` of an `integer` parameter becomes `5`), so the gate and the API see the same values. For this to hold for every parameter, a DADL is refused when it is parsed if a parameter of a tool or composite has no `type` or one other than `string`, `integer`, `number`, `boolean`, `array`, `object` and `file_url` (the types of the DADL schema), or a `default` that does not fit its type, such as `"false"` for a `boolean`, or the array default of a query parameter that could not go out as a caller's array would (see [Array query parameters](#array-query-parameters)).
- **Error texts.** A transport error names only scheme and host of the request URL, never its path or query, which can hold a query-injected credential; this includes OAuth2 token and session login requests. The text of an error result has userinfo, query and fragment removed from every URL in it. The audit log and the tool result see the same reduced form.
- **Credentials an API quotes back.** An API may repeat what it was sent, for example in a link it builds from the request URL, in an error page or in an answer that echoes the request headers. ToolMesh replaces the credentials it sent with a call by `[REDACTED]` in the result, the error text and the metadata, for every `auth.type` and every status: keys, tokens and passwords, the token or cookie of a session login, and the secrets of the login or token request, as sent and as JSON, HTML or a URL escapes them. Of a header with several parts, such as `Basic <pair>`, `<user> <secret>` or `Token token="<secret>"`, each secret part counts too. The key an MCP server gets (`api_key_env`) is replaced the same way in its answers, its tool descriptions and what the log says of them; the lines of `LOG_LEVEL=debug` may show it. Not searched for are a credential shorter than 8 bytes, a cookie shorter than 16 or with the name of a setting or a user (`timezone`, `last_page`, `username`), more than 16 cookies of a call (those with the name of a secret and those sent last come first), a user name next to a password, and a login field or extracted value whose name says who or where somebody is and not what proves it (`userId`, `X-User-Id`, `username`, `shop_login`, `database`). The name of the login field decides before that of the credential. Every place where the text of a credential stands is replaced, also where it is an ordinary word of the answer: use a generated password, not a word or a name. In a JSON answer a number that is a credential becomes the string `"[REDACTED]"`. A file that a tool with `response.binary` downloads is stored as the API sent it.
- **Private addresses.** With `allow_private_url: false` a backend may not resolve to loopback, private, link-local, carrier-grade NAT (`100.64.0.0/10`), documentation, benchmarking (`198.18.0.0/15`), multicast or reserved addresses, nor to a NAT64 (`64:ff9b::/96`), 6to4 or IPv4-compatible (`::/96`) address embedding one of them, nor to site-local `fec0::/10`. `allow_private_url` defaults to `true` for backends in `backends.yaml`, since the operator configures their URLs. It covers only the destinations the configuration names: the host and port of `base_url` (or the `backends.yaml` `url`), of `token_url` and of absolute tool paths. Any other destination, such as the target of a redirect, must resolve to a public address, checked when the connection is made. The redirect and credential rules above hold either way.

### REST backend options

A REST backend in `backends.yaml` takes these keys under `options`:

| Option | Default | Description |
|--------|---------|-------------|
| `timeout` | `30s` | HTTP timeout of a non-streaming call, a Go duration. |
| `streaming_timeout` | `10m` | HTTP timeout of a streaming call (SSE), a Go duration. |
| `blob_ttl` | `1h` | How long the download URL of a binary response stays valid. |
| `max_response_size` | `10MB` | Largest non-binary response body the backend may return, a size such as `25MB` or `512KiB` (KB, MB and GB count in 1024). At most `100MB`; a larger value is clamped, with a warning. |
| `sigv4_region` | the DADL's `auth.region` | Region a backend with `auth.type: sigv4` signs for. See [AWS Signature Version 4](#aws-signature-version-4). |

```yaml
- name: osv
  transport: rest
  dadl: osv.dadl
  options:
    max_response_size: "50MB"
```

A value that does not parse is reported at startup with a warning, and the default applies; a malformed `sigv4_region` instead keeps the backend from loading, since its requests would be signed for the wrong region. A ToolMesh version that does not know an option ignores it.

### Unknown keys in a DADL

A DADL may be written for a newer ToolMesh. A key that this version does not know is ignored, and the log says so in a `WARN` line with the key, its place and its line: `unknown key "redcat" in response (line 16): not implemented by this ToolMesh version, ignored (DADL spec 15.3)`. The backend is loaded.

For masking, ignoring a key can mean handing out a secret. A DADL that lists `redact` in `requires.features` is therefore not loaded when its masking may not take effect as written:

- an unknown key stands in a `response` block, where it may be a misspelled `redact`;
- `redact` stands at a place where nothing reads it, such as directly under a tool, or below an unknown key;
- no `response` block of the file declares a `redact` path.

The `ERROR` line `failed to parse DADL file` names the key and its line, and the other backends keep running. Such a file gives up the tolerance for newer keys in its `response` blocks: a key that only a later ToolMesh knows refuses it there, too. Without the entry in `requires.features` ToolMesh warns and loads the file, so list `redact` wherever you use it.

`lint-dadl` checks a file before it is deployed. It reports as errors what stops the file from loading, keys that DADL does not define, keys that DADL defines only at another place, and `redact` or `idempotency` used without the entry in `requires.features`. A key that DADL defines at that place and this version does not implement is a warning.

### Response size

A response body larger than the backend's `max_response_size` is not passed on. The call fails with the error code `response_too_large` and the status the API answered with; the message names the limit and the size of the body, and the log has a warning `response body exceeds the size limit`. A body cut off at the limit would not be the API's answer: a cut-off JSON document is not valid, and a caller could take a part of the result for all of it. A response the API sends in pages with `pagination.behavior: auto` fails the same way when one of its pages is too large. A retry does not follow a response that is too large, since the same request brings the same body again.

To get a result, narrow the request (filters, a smaller page, a more specific query), or raise `max_response_size` for the backend. A body is held in memory whole and parsed again for `result_path` and `transform`, so a high limit costs memory with every large call. The output of a `transform` is capped at 10 MB on its own.

Binary responses (`response.type: file_url` or a binary content type) have a limit of 100 MB, which `max_response_size` does not change. Above it they fail with the same error code; `response.streaming` sends them to the file broker without holding them in memory.

### Response pipeline errors

A DADL shapes a response with `response.result_path` and `response.transform` before it is returned (DADL spec §9). How a failure there ends depends on its kind:

- **The expression is invalid.** A `result_path` or a jq `transform` that cannot be parsed or compiled — a syntax error, a jq keyword such as `label` as a function name, a function jq does not have — fails on every response. ToolMesh reports it when the DADL is loaded, with an `ERROR` line `invalid response expression in DADL` that names the backend and the tool (or `defaults`); the backend still loads. A call of such a tool fails with the error code `invalid_transform` and the status the API answered with. The request has been carried out by then; the message says so, so that a write is not repeated because of the error. The DADL needs fixing.
- **The response does not fit the pipeline.** A `result_path` that the response does not contain, a body that is not JSON, an answer that cannot be converted from XML (`response.format: xml`, see [XML responses](#xml-responses)), or a jq error on the data passes the body on as the API sent it, the [credentials it quotes](#requests-to-rest-backends) aside, with a `WARN` line `response transformation error` naming backend and tool. DADLs rely on this: a backend-wide `result_path: "$.results"` unwraps the lists of an API and leaves its single objects, which have no such field, as they are, and a backend-wide pipeline meets the plain text of an endpoint that does not answer in JSON. On a tool with `response.redact` the body is never passed on unshaped; the call fails instead.
- **The body is empty.** A write answered without content passes through; there is nothing to shape, and nothing is logged.

### XML responses

S3, IAM, STS and other APIs answer in XML. A DADL declares this with `response.format: xml`, and ToolMesh converts the answer to JSON before `result_path`, `transform` and `redact` read it:

```yaml
requires:
  features: [xml_response]

backend:
  name: objects
  type: rest
  base_url: https://s3.example.com
  defaults:
    response:
      format: xml
      xml_arrays: [Contents, CommonPrefixes]
    errors:
      format: xml
      message_path: $.Error.Message
      code_path: $.Error.Code
  tools:
    list_objects:
      method: GET
      path: /{bucket}?list-type=2
      access: read
      params:
        bucket: { type: string, in: path, required: true }
        prefix: { type: string, in: query }
      response:
        transform: >-
          {objects: [.ListBucketResult.Contents[]? | {key: .Key, size: (.Size | tonumber)}],
           truncated: (.ListBucketResult.IsTruncated == "true")}
```

The answer `<ListBucketResult><Name>example-bucket</Name><IsTruncated>false</IsTruncated><Contents><Key>a.txt</Key><Size>12</Size></Contents></ListBucketResult>` becomes `{"ListBucketResult": {"Name": "example-bucket", "IsTruncated": "false", "Contents": [{"Key": "a.txt", "Size": "12"}]}}`, and the transform makes `{"objects": [{"key": "a.txt", "size": 12}], "truncated": false}` of it.

- **Mapping.** The answer becomes an object with one member, named after the root element. An element with neither attributes nor child elements becomes a string: its text, with entities decoded and white space kept; an empty element is `""`. Any other element becomes an object: its attributes are members named `@` and the attribute's name, its child elements members named by theirs, and its text, if there is more than white space, the member `#text`. Text around child elements (mixed content) is joined as it stands into `#text`, so its place between the elements is lost. Namespaces are dropped: names are local names (`s3:Key` is `Key`), `xmlns` declarations are not attributes, and of two attributes with the same local name the first is kept. Values stay strings, `<Size>12</Size>` is `"12"` and `<IsTruncated>false</IsTruncated>` is `"false"`; a transform converts them (`tonumber`, `== "true"`). Comments and processing instructions are skipped. Keys come out sorted, not in document order.
- **Lists.** Child elements with the same name become an array, in document order. Whether an element is an array then depends on how often it occurs: a listing with one object would have `Contents` as an object, one with two as an array. `xml_arrays` names the elements that are always arrays, also when they occur once: `Contents` and `CommonPrefixes` for S3, `member` for the lists of IAM and STS. An element that does not occur is absent, not an empty array; write `.Contents[]?` or `(.Contents // [])` in a transform. The names in `xml_arrays` are local names and apply at any depth, the root element included.
- **Errors.** Error answers are read as XML too, so `errors.message_path` and `errors.code_path` apply to their JSON form: `$.Error.Message` and `$.Error.Code` for S3, `$.ErrorResponse.Error.Message` and `$.ErrorResponse.Error.Code` for IAM and STS. `errors.format` decides: `xml` reads the error answers as XML whatever the tool's `response.format`, `json` and `text` do not, and without it the error answers follow `response.format`. With `errors.format: xml` under `defaults`, as above, the error answers of a tool with `format: json`, such as S3 `GetObject`, are read as XML too. An error answer that is not XML, such as the HTML page of a proxy, is read as before. The credentials sent with the call are searched for in an XML error answer also after the conversion, which joins text that CDATA sections, comments or child elements split; if one turns up there, the converted answer with the credential replaced takes the place of the XML. The tool's `redact` paths are applied to that form at once, by the rules under Redaction below, so that an error message or error text that quotes it shows nothing the tool redacts; on a tool with `result_path` or `transform`, whose paths name places in the shaped result, the whole answer becomes `[REDACTED]`, and `errors.message_path` and `errors.code_path` find nothing in it, so the error carries the status without the API's message and code. A streamed `binary` or `file_url` tool (`streaming: true`, `stream_handling: collect`) reads at most 64 KiB of an error answer. An error answer longer than that, or one whose read breaks off, is not read whole and cannot be converted, so a credential could not be searched for in its decoded form: when the call sent one, the error text leaves out any such answer of a tool whose error answers are read as XML, the HTML page of a proxy as well as an XML answer.
- **Redaction.** `response.redact` paths are written against the converted answer (after `result_path` and `transform`, as always): `$.GetSessionTokenResponse.GetSessionTokenResult.Credentials.SecretAccessKey`. Since an element is an array only when it repeats, a redact path of a tool with `format: xml` matches the same elements however often an element occurs: a name that meets an array applies to each of its items; `[0]` and `[-1]` take an element that occurs once as a list of one; and `[*]` and `.*` select each occurrence of an element and each child of an occurrence, what `[*]` selects in a list and what `.*` selects in a single element. This holds after a name (`$.R.Keys.Key[*].Secret`, `$.R.Keys.Key.*.Secret`) and at the start of a path that follows `result_path` (`$[*].Secret`, `$[0].Secret`). Likewise `#text` also matches an element without attributes and child elements, which is a plain string, and a name with a dot, which XML allows, is written with its dot: `$.R.Secret.Key` matches `<Secret.Key>` as well as `<Secret><Key>`. A path can only match more this way, never less: `$.R.*` redacts `R` as a whole. If an answer cannot be converted, a tool with `redact` fails instead of passing the XML on; the error names the rule the answer breaks, and the line for a syntax error, but quotes nothing of the answer. A tool whose own response block is `binary` or `type: file_url` stores its answer without the pipeline, so a `redact` list under `defaults.response` could not reach it; a DADL with that combination is refused when it is parsed, as one with both in the same block already was.
- **`result_path` and `transform`.** `result_path` reaches elements by the same rules, so what it selects does not depend on how often an element occurs either, with one difference: `[*]` and `.*` select only the occurrences of an element, the items of a list or the element itself when it occurs once, never its children, whose names a redact path after it needs. `$.R.Keys.Key[*]` is a list of `Key` elements however many there are, also of one; `$.R.Keys.Key.Id` is the one `Id`, or the list of them when `Key` repeats. So `$.*` does not unwrap the root element; name it instead. A name with a dot cannot be written in `result_path`; select its parent, or use a transform (`.R["Secret.Key"]`). A `transform` is not held to these rules: jq sees the converted answer as it is, and iterating an element that occurs once (`.Key[]`, `map(...)`) yields the values of its children without their names, where several elements yield objects, and a redact path after the transform no longer finds the secret among those values. On a tool with `redact`, list every element its transform iterates in `xml_arrays`.
- **Defaults.** `format` and `xml_arrays` describe the API, not a single tool, so a tool with a `response` block of its own still takes them from `defaults.response`, unlike the other keys of the block: the tool's `format` wins over the default one, and the `xml_arrays` of both add up. `format: json` on a tool turns the conversion off for it, for example for S3 `GetObject`, whose answer is the object itself. A `binary` or `file_url` tool stores its answer as it is; only its error answers are read as XML.
- **Limits.** The answer must be UTF-8 XML with one root element and nothing but white space outside it. A document type declaration (`<!DOCTYPE ...>`) is refused, so no entity declared there is expanded and no external document is loaded; only the five predefined entities and character references are decoded. Elements may nest 64 deep, and an answer may have 200,000 elements and attributes. The size limit is the backend's `max_response_size`; the converted answer is held in memory next to it. An answer that breaks one of these rules, or is not XML at all, is handled like any answer that does not fit the pipeline (see [Response pipeline errors](#response-pipeline-errors)): it is passed on as the API sent it, with a `WARN` line, and on a tool with `redact` the call fails. An empty answer passes as it is.
- **What it does not do.** It guesses no types and keeps no order between different elements. `pagination.behavior: auto` does not read XML answers: the paginator finds no cursor, and the first page is the result; leave paging to the caller with a parameter for the continuation token. A [health check](#backend-health-checks) reads the answer as it is: `expect_path` and `auth_expires_path` find nothing in an XML answer, and a failed check does not read `errors.message_path` and `errors.code_path` in an XML error answer, so it reports the status without the API's message. For an XML API, leave `expect_path` out, so that the status decides.

`response.format` and `response.xml_arrays` are a ToolMesh extension: DADL spec v0.2 does not define them; it reserves `errors.format: xml` and leaves its parsing to the implementation. A file in which a response block declares `format: xml` must list `xml_response` in `requires.features`, or it is refused when it is parsed, so that a ToolMesh version without the conversion refuses the whole file instead of returning XML where the tool's pipeline expects JSON. A validator that checks strictly against the v0.2 schema rejects the file.

### Results that are not ready yet

Some APIs answer a read with a 2xx status other than `200` while they are still preparing the result, and expect the same request again a little later. GitHub's repository statistics, for example, send `202` with an empty body until their cache is filled. Left alone, such a response is a success, and the caller gets the empty body as the result.

A DADL tool names these statuses in `not_ready_on`:

```yaml
get_stats_contributors:
  method: GET
  path: /repos/{owner}/{repo}/stats/contributors
  not_ready_on: [202]
```

- **What happens.** A response with a listed status is not passed on. ToolMesh sends the same request again under the tool's effective `errors.retry_strategy` and waits before each retry; without a declared strategy it retries three times with exponential backoff, starting at one second. A status from `errors.retry_on` that turns up in between draws on the same `max_retries`.
- **When the result does not arrive.** The call fails with the error code `not_ready` and the last status, so the caller can tell "ask again later" from an empty result. The waits count toward `TOOLMESH_EXEC_TIMEOUT`.
- **Where it is allowed.** On `GET` and `HEAD` tools only, with 2xx statuses other than `200`; a DADL whose tool declares it with another method or status is refused when it is parsed, as is the combination with a streamed binary response. On a write, `202` usually says the operation was accepted, and a second request would start it again. The key belongs to one tool: under `defaults` it is an unknown key, reported and ignored. A non-2xx status to retry belongs in `errors.retry_on`.
- **What it does not do.** It repeats one request. It does not follow a `Location` header, call another endpoint or read a job state from the body; an API that hands out a job to poll is outside its scope.

`not_ready_on` is a ToolMesh extension: DADL spec v0.2 does not define the key. A ToolMesh version that does not know it warns and ignores it, and the tool then returns the not-ready response as its result; a validator that checks strictly against the v0.2 schema rejects the file.

### Array query parameters

A query parameter declared `type: array` goes out as one pair per element, under the name the DADL declares and in the order of the array:

```yaml
params:
  ids:      { type: array, in: query }   # ids: [7, 9]          -> ?ids=7&ids=9
  "tags[]": { type: array, in: query }   # "tags[]": ["a", "b"] -> ?tags%5B%5D=a&tags%5B%5D=b
```

Most APIs read repeated keys as a list (OpenAPI's `style: form` with `explode: true`). APIs built on PHP or Rails want brackets in the key, so their DADL declares the name with them, as `"tags[]"`, and ToolMesh sends it as declared. The pairs of different parameters are ordered by name.

- **Elements.** Strings, numbers and booleans are written like scalar values (`1234567`, `true`) and encoded, so an `&` or `=` in an element cannot add a parameter. A `null` element is skipped, and an empty array sends no pair, as does an array of `null`. A declared `default` that is an array goes out the same way. A DADL whose array default could not go out as a caller's array would is refused when it is loaded, as by `lint-dadl`: an element that is an array, an object, an unquoted date (YAML reads `2026-01-31` as a date, so write it in quotes) or `.nan`, `.inf` or `-.inf`, more than 1000 elements, or an array default for a query parameter not declared `array`.
- **Required arrays.** A parameter that is `required` needs an element that is not `null`. `[]` and `[null]` would send no pair, so a filter the API needs would be missing from the request; the call is answered with `invalid_input` and `missing required parameter`, as a `null` value is. A declared `default` does not stand in for them: it is used only when the value is left out or `null`. A `required` array whose `default` holds no element other than `null` is refused when the DADL is loaded. An empty string is an element like any other: `[""]` satisfies `required` and goes out as the name with an empty value (`codes[]=`), as `""` satisfies a required `string` parameter. An API that reads an empty value as no filter then answers as if there were none; a [gate policy](#gate-policies) sees the `[""]` and can refuse it.
- **What is refused.** The [type check](#requests-to-rest-backends) answers these with `invalid_input` before the [gate](#gate-policies) runs, and no request is sent: an element that is itself an array or an object, which has no form in a query; an array of more than 1000 elements, since every element adds a pair to the URL of every page and every retry; a number that is not finite (`NaN` or `Infinity` in an `execute_code` script) and a byte array (a script's `Uint8Array` or `Uint8ClampedArray`), which JSON cannot carry as a list of numbers, so the gate and the audit log would not see the values the API gets; and an array for a query parameter of any type other than `array`, `file_url` and `file` included. A string that holds JSON text (`"[\"a\",\"b\"]"`) is not an array and is answered the same way, as any value of the wrong type.
- **Pagination.** With `pagination.behavior: auto` every page carries the same pairs as the first.
- **AWS Signature Version 4.** A backend with `auth.type: sigv4` sends the query in the canonical form its signature covers, sorted by name and then by value (see [AWS Signature Version 4](#aws-signature-version-4)). There the elements of an array go out sorted, not in the order of the array: `ids: [9, 7]` as `ids=7&ids=9`. SigV4 servers sort the query the same way when they check the signature.
- **Other forms.** A comma-separated list (`ids=7,9`) or indexed keys (`ids[0]=7`) are not generated. For an API that wants a comma-separated list, declare a `string` parameter and say in the tool description how to fill it.

```yaml
requires:
  features: [array_query]
```

A ToolMesh version without the feature `array_query` sends an array as one value in Go notation (`tags[]=[a b]`), which an API takes for a single filter value that matches nothing, or something else, without an error. A DADL whose array query parameters must not reach such a version lists `array_query` in `requires.features`: an older ToolMesh then refuses the whole file. The entry is optional; a DADL without it gets the form above all the same. `array_query` is a ToolMesh extension: DADL spec v0.2 does not say how an array goes into a query.

### Path parameters with slashes

A path parameter takes one segment of the path: a `/` in its value goes out encoded as `%2F`. Some APIs need a value that spans several segments, such as an S3 object key `reports/2026/q1.csv`. A placeholder written `{name+}` (a greedy label, the notation of the AWS API references: `/{Bucket}/{Key+}`) takes such a value. Its `/` stay separators, each segment between them is encoded like any path parameter, and a value with a `.` or `..` segment, also with white space around it, is refused, so it cannot walk up the path. An empty segment is refused too, so the value cannot start with `/` or hold `//`: a server that merges slashes would read `/bucket//` as `/bucket/`. As for any path parameter, both rules apply to the value once percent-decoded as well (`a/%2e%2e/b`, `a/%2F/b`). A single trailing `/` (`reports/`, an S3 folder marker) is taken when the label ends the path. The parameter is declared as usual (`key: { type: string, in: path, required: true }`). A path has at most one greedy label, and it fills a whole segment: `/` before it, and `/`, `?` or the end of the path after it.

```yaml
requires:
  features: [greedy_path]
```

`{name+}` is a ToolMesh extension: DADL spec v0.2 does not define it. A file with a greedy label must list `greedy_path` in `requires.features`, or it is refused when it is parsed, so that a ToolMesh version without the notation refuses the whole file instead of sending the placeholder as it stands. A greedy label must name a parameter of its tool declared with `in: path`.

### AWS Signature Version 4

S3, IAM and STS, and the object stores that speak the S3 API (Wasabi, MinIO, Cloudflare R2, Hetzner and Linode Object Storage, among others), take no token: the client signs every request with its secret key. A DADL declares this with `auth.type: sigv4`:

```yaml
requires:
  features: [greedy_path]       # for {key+} below

backend:
  name: objects
  type: rest
  base_url: https://s3.eu-central-2.wasabisys.com
  auth:
    type: sigv4
    access_key_credential: objects_access_key
    secret_key_credential: objects_secret_key
    session_token_credential: objects_session_token   # optional
    region: eu-central-2
    service: s3
  tools:
    list_objects:
      method: GET
      path: /{bucket}?list-type=2
      access: read
      params:
        bucket: { type: string, in: path, required: true }
        prefix: { type: string, in: query }
    get_object:
      method: GET
      path: /{bucket}/{key+}
      access: read
      params:
        bucket: { type: string, in: path, required: true }
        key:    { type: string, in: path, required: true }
```

- **What happens.** ToolMesh signs each request with AWS Signature Version 4 (`AWS4-HMAC-SHA256`) for `region` and `service`, the signing name of the API (`s3`, `iam`, `sts`, ...). It sets `X-Amz-Date`, `X-Amz-Content-Sha256` (the hash of the body, which S3 and the IAM API of some S3-compatible stores require) and `Authorization`, with a session token also `X-Amz-Security-Token`. The signature covers method, path, query, the headers of the request, the idempotency key among them, and the hash of its body; the secret key never leaves ToolMesh. Path and query go out in the encoding the signature covers, the query parameters sorted. A retry is signed anew. A header value with a tab, a control character or a character outside ASCII is refused, since servers normalize such values differently.
- **Credentials.** `access_key_credential` and `secret_key_credential` are required. `session_token_credential` is optional: temporary credentials from STS come with a token, long-term keys without one, and with no value in the store the request is signed without a token. The token is used without white space around it, as the transport sends it; one with white space inside is refused. S3 quotes the token in some error answers, as text and as hex bytes; ToolMesh replaces it there, and in the usual encodings of it, with `[REDACTED]` before the answer reaches the caller, a log or the audit trail. An `Accept-Encoding` of the DADL is not sent, so compressed answers are decompressed before they are searched. This holds for an API that quotes the token in these forms; it is no guarantee against an API that hides it. Successful answers are searched for the token too, but credentials the API issues are passed on: a tool that hands out some, such as STS `GetSessionToken` or `AssumeRole`, needs `response.redact` (see Responses below). The access key ID is not secret and is not replaced. As with the other auth types, a backend whose access key or secret key is not set sends its requests unsigned, which a bucket with public read access answers.
- **Keys per user.** With `user_credentials`, list the access key and the secret key together, or neither: a pair of which one half comes from the user and the other from the instance is refused at load. A session token listed there is required like the keys, so list it only when every user stores temporary credentials, and only together with the keys. With the users' keys and no token listed, the instance's token is not sent. A call without the user's keys is not sent.
- **Body.** A body that ToolMesh builds (JSON, form or multipart) is hashed, and the hash is signed. A `file_url` passed on as the raw body is streamed and goes out as `UNSIGNED-PAYLOAD`, which S3 accepts when the length is known; a source that answers without `Content-Length` is sent in chunks, and S3 refuses that. Over an `http` `base_url` such a body has no protection against changes on the way. For another service a streamed body is refused.
- **Object keys.** An object key with `/` goes in a greedy label, `/{bucket}/{key+}` (see [Path parameters with slashes](#path-parameters-with-slashes)), which sends its `/` as `/`, the way the AWS SDKs do. For `s3` and its variants (`s3express`, `s3-outposts`, `s3-object-lambda`), a path with an encoded `/` (`%2F`) or a `.` or `..` segment is refused, signed or not: S3 knows no other reading for `%2F` than a separator, and a server that decodes the path first would take a bucket value `bucket/key` as an object, turning a bucket operation into an object operation. For other services an encoded `/` stays encoded. As with every path parameter, a value with `;`, `\` or a control character is refused, also once percent-decoded (`%3B`, `%5C`, `%0A`), so keys with such text (`report%3Bfinal.pdf`) cannot be addressed.
- **Region.** `options.sigv4_region` in the `backends.yaml` entry replaces `auth.region`, for an entry whose `url` points to another region or provider than the DADL's (Cloudflare R2 signs for `auto`). A malformed region, or the option on a backend without `sigv4`, keeps the backend from loading.
- **Responses.** S3, IAM and STS answer in XML. With `response.format: xml` ToolMesh converts the answers to JSON, so that `result_path`, `transform`, `redact` and the `errors` paths read them (see [XML responses](#xml-responses)). Without it the result is the XML text: `result_path` and `transform` leave it as it is, and a tool with `response.redact` fails on it instead of passing it on unredacted. A tool that hands out credentials, such as STS `GetSessionToken` or `AssumeRole`, needs `format: xml` and `redact` on `SecretAccessKey` and `SessionToken`.
- **What it does not do.** No presigned URLs, no `aws-chunked` signing of a streamed body (it goes out as `UNSIGNED-PAYLOAD`), no bucket in the host name (the bucket is part of the path), no renewal of temporary credentials, and no AWS credential chain such as instance roles or profiles: the keys come from the credential store.

`auth.type: sigv4` is a ToolMesh extension: DADL spec v0.2 does not define it. A ToolMesh version without it refuses the file, as the spec requires for an `auth.type` it does not implement, instead of calling the API unsigned. A validator that checks strictly against the v0.2 schema rejects the file.

### Resumable uploads

Some APIs take a large file in a session of its own instead of in one request. Google's resumable upload protocol is the common example, spoken by the YouTube Data API, Drive and the Cloud Storage JSON API: one request opens the session and carries the metadata, the file follows in chunks, and after an interruption the client asks how much the API has stored and continues from there. A DADL tool declares it with `upload`:

```yaml
requires:
  features: [resumable_upload]

backend:
  tools:
    upload_video:
      method: POST
      path: /upload/youtube/v3/videos
      access: write
      upload:
        protocol: google_resumable
      nest_body_keys: true
      params:
        part:                 { type: string, in: query, default: "snippet,status" }
        snippet.title:        { type: string, in: body, required: true }
        status.privacyStatus: { type: string, in: body, default: private }
        file:                 { type: file_url, in: body, required: true }
```

- **What happens.** ToolMesh sends the tool's request with `uploadType=resumable`, the body parameters except the file as JSON metadata, and the file's size and media type (`X-Upload-Content-Length`, `X-Upload-Content-Type`). The API answers with the session in its `Location` header. ToolMesh then sends the file in chunks of 8 MiB. After a broken connection, a `408`, `429`, `5xx` or a status from `errors.retry_on`, it waits under the tool's `errors.retry_strategy` or the API's `Retry-After`, asks the API how much it has stored and continues from there. The API's answer to the last chunk is the result of the call and passes `result_path`, `transform` and `redact` like any other.
- **The file.** A `tm-blob://` handle from `upload_file` or `POST /files/upload`. Only a stored file stays the same between the calls that continue an upload, so an `http(s)` or `file://` URL is refused. Store the file for as long as the upload may take: a file is kept for 1 hour unless `upload_file` or the upload form asks for more (`ttl`, at most 24 hours). The tool's `content_type`, if set, is the file's media type; otherwise the type stored with the file. `max_body_size` bounds the whole file and is not capped at the 100 MB of a single request; how large a stored file can be is set by `TOOLMESH_FILE_BROKER_MAX_FILE_BYTES`.
- **Calling again continues.** ToolMesh keeps the session, keyed by backend, tool, caller, account and the arguments of the call, the handle of the file among them. No chunk starts with less than 15 seconds left before `TOOLMESH_EXEC_TIMEOUT`, and a chunk still running 5 seconds before it is cut off; with a timeout of 15 seconds or less no chunk starts at all. A call that stops this way, and one whose transfer failed `max_retries` times in a row, fails with the error code `upload_incomplete` and says how many bytes the API has confirmed. The same call again continues the upload. Once the upload has finished, the same call again returns the API's answer from then for an hour (metadata `upload_repeated`) and does not upload the file a second time. A session that has not finished is kept for 24 hours after its last use. The sessions live in the process and outlast a reload of `backends.yaml`; after a restart the same call starts a new upload.
- **Once the last byte has gone out, the session is not given up silently.** The API can complete the upload only with the chunk that carries the file's last byte. Until that chunk has been sent, nothing can exist: an error drops the session, and the next call starts a new upload. After it, any other error keeps the session and says so: the same call again asks the API how far the upload got. To start over on purpose, store the file again and pass the new handle. Should the stored file expire first, the next call still asks the API and returns the finished upload if there is one; if the API has only part of the file, the call says how much, and a new handle starts a new upload.
- **What else the caller can get.** `upload_in_progress`: another call with the same arguments is sending the file right now. `upload_outcome_unknown`: the whole file was sent, but the API no longer knows the session, or the tool's address changed in a reload, so the session must not be asked with the new configuration; the API may or may not have created the resource, so look before calling again, because the next call starts a new upload. A session the API dropped, or a tool that moved, before the last byte went out gets a new session without a word.
- **Safeguards.** The session URI authorizes the upload, and every request to it carries the backend's credentials. It must keep the scheme, host, port and path of the request that opened it, the requests of an upload follow no redirect, and the URI appears in no log line, result or error; the queries of URLs in the API's error messages, and the upload ID wherever it stands, are removed for the same reason. A `Range` header outside the file is refused, and answers that do not move the upload forward count as failures.
- **Where it is allowed.** On `POST`, `PUT` and `PATCH` tools with exactly one `file_url` parameter; not together with `content_type: multipart/form-data`, a binary or streamed response, `not_ready_on`, `idempotency` or pagination, and no parameter or path query may be named `uploadType` or `upload_id`. A DADL that uses `upload` without listing `resumable_upload` in `requires.features` is refused when it is parsed.

`upload` is a ToolMesh extension: DADL spec v0.2 does not define the key. Because the file lists `resumable_upload` in `requires.features`, a ToolMesh version without the feature refuses the whole file, with all its tools, instead of ignoring the key and sending the file as the body of the session request. A validator that checks strictly against the v0.2 schema rejects the file.

### Backend health checks

A DADL can declare a health check ([DADL spec §4.6](dadl-spec-v0.2.md#46-health-check-since-v02)):
the cheapest request that shows the API is reachable and the configured
credential works. Auth is injected as for every other call, so an expired
token shows up here instead of as a surprise `401` on the next real call. For
such a backend ToolMesh

- runs the check in the background at startup, after every `backends.yaml`
  reload and every 15 minutes, so a revoked or expired credential is reported
  before an agent needs the backend;
- offers it as the tool `<backend>_health`. It returns a standardized result
  instead of the API response, `{ok, http_status?, error_code?, latency_ms,
  checked_at, auth_expires_at?, error?}`, and never fails: a failed check is a
  successful call with `ok: false`. Like every tool it passes authorization; it
  is classified `access: read`. `discover_tools` lists it for a pattern but
  does not rank it in query mode, and neither does `toolmesh.discover()`;
- reports backends whose check fails, or whose credential is about to expire,
  on `/health` and in the [metrics](metrics.md#toolmesh_backend_health_up-gauge).

The check never runs as part of a regular tool call. Backends without a
declared check are not affected.

An [SSH backend](#ssh-backends) needs no declaration: its check is to connect
to every host and log in, and it is monitored like a declared one. It has no
`<backend>_health` tool.

A backend with [credentials of users](#credentials-of-users) is the exception:
it is not checked in the background and does not appear on `/health` or in the
metrics, the polling and threshold settings of its `health_check` block have no
effect, and `<backend>_health` checks the caller's own account without counting
toward a state.

`health_check` in `backends.yaml` tunes the monitoring per backend. Every key
is optional:

```yaml
backends:
  - name: tailscale
    transport: rest
    dadl: tailscale.dadl
    health_check:
      interval: 1h                 # poll hourly (default: 15m, minimum 30s, 0 turns polling off)
      degrade_after: 2             # consecutive failures before the backend counts as degraded (default: 1)
      warn_before: 7d              # warning window before a known credential expiry (default: 7d)
      auth_expires_at: 2026-10-16  # when the credential expires, if the API does not say (ISO 8601)
      # enabled: false             # no checks and no /health entry; tailscale_health stays callable
```

Choose the interval by how soon you want to hear about a broken credential
and by what the API allows: every check is a real, authenticated request.
Set `degrade_after: 2` when an alert follows the degraded state, such as an
alert on [`toolmesh_backend_health_degraded`](metrics.md#toolmesh_backend_health_degraded-gauge):
with the default of 1, a single failed check, from the API restarting, a
deploy or one timeout, counts as degraded until the next check passes, a
whole interval later. With 2, a backend counts as degraded once it has failed
two checks in a row, one interval later than with 1.
With `interval: 0` the check runs only at startup, after a reload, and
whenever someone calls `<backend>_health`. Every result, polled or on
demand, counts toward the backend's state. `auth_expires_at` covers APIs whose check endpoint does not report when
the credential expires, such as an API key with a fixed lifetime: record the
date when you issue the key. When the DADL extracts an expiry from the check
response (`auth_expires_path`), that value wins. Durations take Go syntax
(`90s`, `15m`, `12h`) or days (`7d`). A malformed value costs only that
setting and is logged at startup; the backend loads regardless.

#### What `/health` reports

`/health` answers `{"status":"ok"}` while every monitored backend passes.
Otherwise it names the affected backends:

```json
{
  "status": "degraded",
  "backends": {
    "tailscale": {
      "status": "degraded",
      "reason": "health check failing since 2026-10-30T09:15:00Z (2 consecutive): unauthorized (HTTP 401)",
      "checked_at": "2026-10-30T09:30:00Z",
      "failing_since": "2026-10-30T09:15:00Z"
    },
    "gitlab": {
      "status": "warning",
      "reason": "credential expires at 2026-11-03T00:00:00Z",
      "checked_at": "2026-10-30T09:00:00Z",
      "auth_expires_at": "2026-11-03T00:00:00Z"
    }
  }
}
```

`status` is `degraded` when any backend is degraded, `warning` when any is
inside its expiry window, `ok` otherwise. The HTTP status stays `200` in every
case, so a container liveness probe does not restart ToolMesh over an upstream
credential; have an uptime monitor check the `status` field instead (for
example a keyword or JSON query monitor). `/health` needs no authentication, so
it carries backend names and short reasons only: the semantic error code, the
HTTP status or the transport error, never response content.

## Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_LEVEL` | `info` | Log verbosity: `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | `json` | Output format: `json` or `text` |
| `DEBUG_BACKENDS` | *(empty)* | Comma-separated backend names for per-backend debug file logging |
| `DEBUG_FILE` | *(empty)* | Path to the debug log file (e.g. `debug.log`). Both `DEBUG_BACKENDS` and `DEBUG_FILE` must be set to activate. |

**Secure default.** The default level is `info`, which does not log request payloads. Raise it to `debug` only while diagnosing an MCP communication issue: at `debug` level ToolMesh logs request URLs and request/response payloads. In the URL of a backend request, the value of a query-string API key (`auth.inject_into: query`) is replaced by `[REDACTED]` and a password in the URL by `xxxxx`, and the URL of an MCP server backend is logged without its query string; payloads and other parameters are logged as they are and can hold what callers and APIs send. **Do not run `debug` in production.** Prefer the per-backend debug file (below) to scope tracing to a single backend without turning on global debug.

At `debug` level, ToolMesh logs the complete request/response flow between clients and backends:
- Incoming JSON-RPC method, params, and request ID
- Outgoing JSON-RPC results and errors
- Backend connection lifecycle (connect, discover, disconnect)
- Tool call parameters sent to MCP backends and their responses
- Executor pipeline steps (authz, credential injection, gate pre, execution, gate post)

### Per-backend debug file

When troubleshooting a specific backend, set `DEBUG_BACKENDS` and `DEBUG_FILE` to write debug-level output for only the named backends to a separate file. The file also includes the ToolMesh startup banner (version, commit, build date) so recipients have full context. Normal stdout logging continues at the global `LOG_LEVEL` unchanged.

```bash
DEBUG_BACKENDS=github
DEBUG_FILE=debug.log
LOG_LEVEL=error          # keep stdout quiet but for the audit lines, debug goes to the file
```

The `./data` directory is typically volume-mounted to the host, so the debug file is directly accessible without `docker cp`.

## Commands that change the configuration

These commands write `users.yaml`, `apikeys.yaml` and `backends.yaml`, so that nobody has to compute a hash or indent an entry:

| Command | What it does |
|---------|--------------|
| `toolmesh init` | Sets up a new installation: a login and a first API |
| `toolmesh user add <name>` | Adds a user and asks for the password. `--role`, `--plan` and `--company` say what the [authorization](#authorization) goes by |
| `toolmesh user set-password <name>` | Gives a user another password, which ends the sessions signed in with the old one |
| `toolmesh user remove <name>` | Removes a user. API keys with the same `user_id` go on working; the command says so |
| `toolmesh apikey add <user_id>` | Makes a new API key, prints it on stdout, once, and stores its SHA-256. Takes `--caller-id` as well |
| `toolmesh apikey remove <user_id>` | Removes a key. When the `user_id` has several, `--sha256` with the beginning of its hash or `--caller-id` says which one |
| `toolmesh backend add <name>` | Adds a REST API whose DADL file is in the DADL directory: `<name>.dadl`, or the one `--dadl` names. `--url` sets the address of the API. The command names the credentials the API needs; it neither asks for their values nor writes them |

`toolmesh <command> --help` lists the flags. Users who sign in by a [credential of their own](#credentials-of-users), SSH backends, MCP servers and all other settings of an entry stay a matter for the editor.

**With Compose.** The `toolmesh` service mounts `./config` read-only, so that a server under attack cannot give itself a user. The commands run in a service of their own, `toolmesh-admin`:

```bash
docker compose run --rm toolmesh-admin user add alice --role admin
```

It can write to `./config`, and in exchange has no network, no published port and none of the secrets in `.env`: its entry passes on where the files are and what the authorization goes by, and nothing else. It belongs to the profile `admin`, so `docker compose up` leaves it alone, and `run` starts it for one command and removes it. When your `docker-compose.yml` is older than the service, copy it from the [shipped file](../docker-compose.yml). Mounts of your own for the configuration or the DADL files, in a `docker-compose.override.yml` for example, have to be there for both services, and so does a locally built image. Installations whose configuration is generated or read-only on the host as well take the output of `--dry-run`.

**In scripts and for agents.** At a terminal, a command asks for what is missing: the password, the address of an API whose DADL file names none, and with `init` the login and the API. Everywhere else it asks nothing. What is missing is then an error that names the flag, before anything is written, and the password comes on stdin with `--password-stdin`:

```bash
printf '%s' "$PASSWORD" | docker compose run --rm -T toolmesh-admin user add alice --role admin --password-stdin
KEY=$(docker compose run --rm -T toolmesh-admin apikey add ci-bot --plan pro)
```

There is no flag for the password, since arguments show in the list of processes and in the history of the shell. Only what a script reads goes to stdout, that is the new key and the file of `--dry-run`; everything else goes to stderr. The exit codes are `0` for done, `1` for not done and `2` for wrong usage.

**What happens to the file.**

- Comments, the order of the entries, blank lines and every other entry stay as they are, and so do the owner and the mode of the file. A file that does not exist yet is created with the owner of its directory, `users.yaml` and `apikeys.yaml` readable by that owner only.
- A comment inside an entry goes with the entry. One above it stays, since it can be about more, and the command says in which line. An entry below it that is commented out stays as well, with the comments between the two.
- The file is replaced in one step. ToolMesh and everybody else read the old file or the new one, never a part. When somebody else saves the file while the command runs, the command writes nothing and says so. The same holds for commands that run at the same time: run them one after the other, or again when one says that the file was changed.
- A link is followed within its directory only. When `users.yaml` is a link to somewhere else, run the command with `TOOLMESH_USERS_CONFIG` set to the file itself; the other files have such a setting too.
- Before it writes, the command checks the configuration with the change as [`toolmesh check`](#checking-the-configuration-toolmesh-check) does. An error the change would bring into the file, or a DADL file that does not load, stops it. What else is new, such as a grant in `authz.yaml` for a user who is gone, it reports. Mistakes from before do not stop it. When a running ToolMesh refuses the file because of one, such as a user listed twice, the command says that the change is not in force; the exit code is `0`, since the file is written.
- An entry that is written in a way the command cannot change without touching something else, such as a list in brackets with entries in it, is refused and stays as it is. Edit it by hand then.
- The hash of a new password has the bcrypt cost that is the most common one in the file, at least 10 and at most 14.
- `--dry-run` runs the same checks, prints the complete new file on stdout and writes nothing. It holds the password hashes of all users. The key of `apikey add --dry-run` is thrown away.

A running ToolMesh puts a changed `users.yaml` or `apikeys.yaml` in force [within 10 seconds](#changing-users-and-api-keys) and a changed `backends.yaml` [within 5](#backend-configuration), without a restart. A new credential in `.env` takes `docker compose up -d`.

**A first login changes who can sign in.** `TOOLMESH_AUTH_PASSWORD` counts only while there is no `users.yaml`, and `TOOLMESH_API_KEY` only while there is no `apikeys.yaml`. The command that creates one of these files says so.

**A new installation.** `toolmesh init` asks for the first API, suggesting the Hacker News one that ships with ToolMesh and needs no key, and for the kind of login: an API key for Claude Code and scripts, a password for clients that open a browser. It then does what `backend add` and `apikey add` or `user add` do, for a user `owner` with the role `admin` and the plan `pro`, and ends with the commands that start ToolMesh and connect Claude Code. A login or an API that is there already stays, so the command can be repeated. Without a terminal it takes the answers as flags:

```bash
cp .env.example .env
docker compose run --rm -T toolmesh-admin init --login api-key --backend hackernews
docker compose up -d
```

## Checking the Configuration (`toolmesh check`)

`toolmesh check` checks the configuration a server would start with and reports everything it finds in one run. The server stops at the first error, and a grant for a backend that does not exist it does not mention at all.

```bash
docker compose run --rm toolmesh check

# The findings as JSON
docker compose run --rm -T toolmesh check --json
```

This starts a container of its own with the settings and files of the service and publishes no ports, so it works next to a running ToolMesh as well as without one. (Compose starts KeyDB if it is not running; `--no-deps` leaves that out, the check does not need it.)

To check whether your configuration works with a new version, pull the image and check with it before the update. The running container keeps the old image until `up`:

```bash
docker compose pull toolmesh
docker compose run --rm toolmesh check
docker compose up -d
```

**What it checks.** The environment, `backends.yaml` with the DADLs and the SSH command files it names, the credentials the backends read (set or not set), `unit.yaml` of every unit, `users.yaml`, `apikeys.yaml`, `authz.yaml`, `caller-classes.yaml`, the policies, the [instructions and the skills](#instructions-and-skills), the TypeScript tool definitions and the certificate files, with the functions the server loads them with. After that it compares the files with each other: whether every backend, tool, user, role, plan, company and access classification that a grant, a deny or a kit in `authz.yaml` names exists, whether the kits of the approvers do, whether two backends have one name, and whether policies, `include_tools`, `expose_tools` and `hint_required_for` name tools that exist. For an SSH backend it also reads the `known_hosts` file and opens the private key, and for a stdio backend it looks whether the program is there.

**What it leaves alone.** It writes nothing, also not to the data directory, and connects to no backend and not to Redis. It starts no stdio server, logs in nowhere and runs no policy and no script of a unit. There are two things it does as a start does: with `CREDENTIAL_STORE=command` it runs the credential command once, with [its timeout](#command-store), and for a REST backend with `allow_private_url: false` it looks up the host name of the API. Whether a host answers, [`toolmesh doctor`](#diagnostics-toolmesh-doctor) tells.

**What it cannot check.** Which tools an MCP server has is known only once ToolMesh is connected to it, and which tools a unit has only once its backends are connected and its script has run. The check reports the names of such tools as not checked, and for a unit also its backends and its script. A backend that does not load is an error of its own; the names of its tools are then not checked either. The security controls that are relaxed (`SECURITY POSTURE` in the start log) are not part of the report: they are choices, not mistakes in a file. It does not say either whether the data directory can be written, whether a port is free, and whether an account that users stored credentials for still exists.

**Findings.** Each has a severity, the file, the line, a code and a message:

```text
/app/config/backends.yaml:7: warning: backend "github": invalid timeout option, using default [entry_doubtful]
/app/config/authz.yaml:4: error: grant 1: there is no backend "githb" (similar: github) [backend_unknown]
/app/config/authz.yaml:9: info: grant 2: the tool "wiki_search" is not checked: the tools of an MCP server are known only once ToolMesh is connected to it [not_checked]

Read: /app/config/backends.yaml, /app/dadl/github.dadl, /app/config/authz.yaml
1 error, 1 warning, 1 not checked
```

| Severity | Meaning |
|----------|---------|
| `error` | ToolMesh does not start with it or does not load the entry, a tool fails at every call because of its DADL, or a rule in `authz.yaml` names a backend, a tool or a user that does not exist |
| `warning` | ToolMesh starts and works with it, but ignores something, logs a warning about it, or it is most likely a mistake. Credentials that are not set or cannot be used are warnings, and so is a role that no configured caller has |
| `info` | The check cannot tell |

**Exit codes.** `0` when no finding is an error, warnings or not; `1` when at least one is, or when the report cannot be written; `2` for a wrong argument.

**JSON.** `--json` prints one object:

```json
{
  "errors": 1,
  "warnings": 0,
  "infos": 0,
  "files": [
    "/app/config/backends.yaml",
    "/app/config/authz.yaml"
  ],
  "findings": [
    {
      "severity": "error",
      "file": "/app/config/authz.yaml",
      "line": 4,
      "code": "backend_unknown",
      "message": "grant 1: there is no backend \"githb\" (similar: github)"
    }
  ]
}
```

`files` lists the files that were read, with their paths in the container. `file` is empty when the finding is about the environment; the message then names the setting. `line` is 0 when the finding is about no single line. The fields and the codes keep their meaning; new ones can be added. The messages are for people and can change.

| Code | Severity | Meaning |
|------|----------|---------|
| `setting_invalid` | error | A setting in the environment ToolMesh does not start with, or a certificate file it cannot use |
| `setting_ignored` | warning | A setting, or an `authz.yaml`, that has no effect as it stands, or a rule for a tool that a setting switches off |
| `setting_deprecated` | warning | A setting that has a new name |
| `setting_doubtful` | warning | A setting ToolMesh uses and that is most likely a mistake, such as `TOOLMESH_ISSUER` with the placeholder from `.env.example`, or a `TOOLMESH_AUTHZ_PRESET` that covers no configured caller |
| `file_missing` | warning | `backends.yaml` or the directory of the policies does not exist, or the file of the instructions or the directory of the skills that a setting names |
| `file_unreadable` | error | A file or directory exists and cannot be read |
| `yaml_invalid` | error | The file is not valid YAML, or a value is of the wrong kind, such as a text instead of a list |
| `key_unknown` | error, warning | A key ToolMesh does not know. An error in `backends.yaml`, `authz.yaml` and SSH command files, which it then refuses; a warning in the other files, where it ignores the key |
| `entry_invalid` | error | An entry that breaks a rule of its file, or instructions or a skill that ToolMesh cannot use |
| `entry_doubtful` | warning | An entry or a policy that ToolMesh loads, but not as it is written, or that cannot work: a setting replaced by its default, a private key that is none, a program that is not found, instructions longer than Claude Code shows, a directory of a skill without `SKILL.md`, an `authz.yaml` that lets no caller call a tool, a second YAML document that is ignored |
| `name_duplicate` | error | Two backends or units have the same name |
| `backend_refused` | error | ToolMesh does not load the backend or the unit |
| `spec_invalid` | error | A DADL, an SSH command file or a TypeScript tool definition cannot be used |
| `credential_store` | error, warning | The credential store or the store for credentials of users cannot be used, or it does not say whether a credential is set (warning) |
| `credential_not_set` | warning | A credential a backend reads has no value |
| `login_not_set` | warning | Neither a password nor an API key is configured, so nobody can sign in |
| `policy_invalid` | error | A policy that does not compile; ToolMesh starts with it and refuses every call it runs for |
| `backend_unknown` | error | A rule names a backend that does not exist |
| `tool_unknown` | error, warning | A rule names a tool that does not exist. A warning in policies, `include_tools`, `expose_tools` and `hint_required_for` |
| `access_unknown` | warning | No tool the rule can cover has the access classification |
| `user_unknown` | error | A rule names a user that is neither in `users.yaml` nor in `apikeys.yaml`. `TOOLMESH_AUTH_USER` counts where the login of the environment does: with `TOOLMESH_AUTH_PASSWORD` and no `users.yaml`, or `TOOLMESH_API_KEY` and no `apikeys.yaml` |
| `group_unknown` | warning | No configured caller has the role, the plan or the company |
| `not_checked` | info | What the check cannot tell, with the reason |

**Credentials.** The report does not show the values of the configured credentials, nor the user, password, query and fragment of an address: `(hidden)` stands in their place. A credential can also stand where it does not belong, for example where the name of its variable should be. The check cannot tell that it is one, so where a message quotes a file or a setting, it hides everything that does not read like a name: `CREDENTIAL_GITHUB_TOKEN` stays, `tok_8sK2xq7V` does not. File, line and message still say where to look.

Some things the report shows as they are written: the names of backends, tools, users, kits, files and hosts, and every name in a rule or a policy that does not exist, because that name is the finding. A password in the wrong place shows too when it reads like a name, as one of letters only or of words and a year does, and when it is shorter than six characters. So read the report before you pass it on, or use `toolmesh doctor` for a request for help.

## Diagnostics (`toolmesh doctor`)

`toolmesh doctor` prints a report about an installation, for yourself or for a request for help:

```bash
docker compose exec toolmesh /toolmesh doctor

# When ToolMesh does not start: a container of its own, same settings
docker compose run --rm toolmesh doctor
```

It reads the configuration with the loaders the server uses and changes nothing. The report is written to the terminal and sent nowhere.

| Part | What it says |
|------|--------------|
| Head | Version, commit and platform; whether there is a [newer release](#new-releases); whether the server answers on this machine and its health; TLS, authorization mode, credential store, telemetry with the install source, credentials of users, number of units |
| Per backend | Transport and DADL file name; whether the entry loads, and if not, what the loader says; each credential and whether it is set, by its variable when it is and by its setting when it is not; whether the host answers, or for a stdio backend whether the program is there; what the health check says when it fails; when a call last succeeded and last failed |
| Latest failures | Time, class and backend of the ten latest failed calls |
| Link | A request for help on GitHub with the version filled in |

**What it leaves out.** Values of credentials, host names, URLs, paths and error texts. An error text can quote a setting or an address, so the report names the setting, the line or the class of the failure instead, and the server's log has the text. It does name your backends and the variables of their credentials: read it before you pass it on. A credential that is not set appears as its setting, such as `auth.credential in github.dadl` or `api_key_env in backends.yaml`, and not as the name that stands there: when somebody has written the key itself where the name of its variable belongs, that name is the key. For a REST backend, the start log names the variable that is missing.

**What it does on the network.** It sends one `HEAD` request without credentials to the base URL of each REST backend and the URL of each MCP server, and opens a TCP connection to each SSH host. Any answer counts as "host answers", also 401 or 404. It does not log in anywhere, starts no stdio backend, and so does not find out whether a credential is right; the latest failures tell that. `-offline` leaves these requests out. It also asks GitHub for the [latest release](#new-releases), unless `TOOLMESH_UPDATE_CHECK` is `false`; `-offline` leaves that out too. With `CREDENTIAL_STORE=command` it runs the credential command once, as a start does.

The exit code is 0 whatever the report says, and 2 for a wrong argument.

**Classes of failures.** The report, the [telemetry](#telemetry) and the setup help use the same seven words:

| Class | Meaning |
|-------|---------|
| `auth` | The API did not accept the credentials (401), a login or a token request failed, or a credential is not set. As long as a credential is not set and no call of the backend has succeeded since the start, every refusal of the API (4xx) except 408 and 429 counts here |
| `permission` | The API knows the account and refuses the call (403) |
| `schema` | The arguments were refused, by ToolMesh or by the API (400, 422), or the DADL has a defect |
| `timeout` | A deadline passed before the answer came (408 included) |
| `connection` | No answer: the name did not resolve, or the TCP or TLS connection failed |
| `target` | The API, the MCP server or the command answered with another failure, such as 404, 409, 429 or 5xx |
| `policy` | ToolMesh refused the call: authorization, a gate policy, or a hint the agent has to read first |

A failure that fits none of them is listed as `other`.

**The record.** For the last lines of the report, ToolMesh keeps `diagnostics.json` in the data directory: per backend the time of the last successful and the last failed call, and time, backend and class of the 50 latest failures. No parameters, users or texts. It is never sent. You can delete it at any time while ToolMesh is stopped.

**Setup help.** ToolMesh points to the report and to a prefilled request for help on GitHub in three places: in one line of the start log; when a call fails with `auth`, `permission` or `connection` on a backend that has no successful call on record, in the log and at the end of the answer to the caller, at most once an hour per backend (after an upgrade from a version without the record, from the second such failure on); and in the log 24 hours after a start when no tool call is on record yet. The link carries the version and the class of the failure and nothing else. Opening it publishes nothing; you write and send the request yourself.

## Telemetry

ToolMesh sends usage statistics to `tmc.dunkel.cloud` once every 24 hours, the first time a few minutes after the first start. Restarts keep this schedule.

| Variable | Default | Description |
|----------|---------|-------------|
| `DO_NOT_SEND_ANONYMOUS_STATISTICS` | *(empty)* | `yes` turns the telemetry off. No site ID is created then |
| `TOOLMESH_INSTALL_SOURCE` | *(empty)* | Which instructions the installation was set up with. The instructions name the word, such as `readme`. At most 32 characters `a-z`, `0-9` and hyphen; any other value is not sent, and the start log says so without repeating it |

A report has one entry per loaded DADL with exactly these fields:

| Field | Content |
|-------|---------|
| `site_id` | A random UUIDv7, which includes its creation time, created on the first start with telemetry on and kept in `toolmesh.json` in the data directory. It links the reports of one installation; nothing in it is derived from the host, the configuration or you |
| `dadl_hash` | SHA-256 of the DADL file. No name, no URL |
| `call_count` | Successful calls since the last report |
| `error_count` | Failed calls since the last report |
| `error_classes` | How many of the failed calls fell into each [class](#diagnostics-toolmesh-doctor), such as `{"auth": 3, "timeout": 1}`. Classes without a failure are left out, and a failure that fits none is in `error_count` only |
| `version` | Version of ToolMesh |
| `mcp_server_count` | Number of configured MCP server backends; left out when there are none |
| `install_source` | `TOOLMESH_INSTALL_SOURCE`; left out when it is empty |

Not sent: users, keys, parameters, URLs, host names, names of backends or tools, error texts, status codes, and the content of requests and answers. The receiving endpoint sees the sender's IP address, as with any HTTP request. A redirect is not followed, so a report goes nowhere else.

To discard the site ID, stop ToolMesh and remove `site_id` from `toolmesh.json`; the next start creates a new one.

## New Releases

ToolMesh asks GitHub for its latest release, the first time one to five minutes after a start and then every 24 hours. When that release is newer than the version that runs, you see it in three places:

- In the log, one `WARN` line per check, `a newer release of ToolMesh is available`, with both versions and the address of the release notes.
- In the report of [`toolmesh doctor`](#diagnostics-toolmesh-doctor), under `latest release`. The report asks GitHub itself.
- In the metric [`toolmesh_update_available`](metrics.md#toolmesh_update_available-gauge), for an alert.

ToolMesh does not update itself. `/health` and the answers to clients do not mention the release: `/health` needs no login, and an outdated version is nothing to tell a stranger. The metrics need no login either, so keep [their listener](metrics.md#endpoint) off public interfaces.

| Variable | Default | Description |
|----------|---------|-------------|
| `TOOLMESH_UPDATE_CHECK` | `true` | `false` turns the check off. A value that is no boolean fails startup |

The check is one `GET` request to `https://api.github.com/repos/DunkelCloud/ToolMesh/releases/latest`. It carries no credentials and nothing about the installation, not even the version that runs; GitHub sees the sender's IP address, as with any HTTP request. A redirect is followed only on that host. The check is separate from the [telemetry](#telemetry), so `DO_NOT_SEND_ANONYMOUS_STATISTICS=yes` leaves it on.

A check without a usable answer, for example because the network does not let the request out, changes nothing else: ToolMesh writes an `INFO` line and tries again a day later.

Only a release has a version to compare. The image `dev` and other builds from between two releases send no request and say so in one `INFO` line after the start.

## Docker Compose Databases

These variables are used by `docker-compose.yml` and do not affect the ToolMesh binary itself. The `OPENFGA_DB_*` and `MYSQL_*` variables matter only for the optional OpenFGA services of [external mode](#external-mode).

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENFGA_DB_USER` | `openfga` | OpenFGA MySQL user |
| `OPENFGA_DB_PASSWORD` | `openfga` | OpenFGA MySQL password |
| `OPENFGA_DB_NAME` | `openfga` | OpenFGA MySQL database name |
| `MYSQL_ROOT_PASSWORD` | `rootpassword` | MySQL root password |
