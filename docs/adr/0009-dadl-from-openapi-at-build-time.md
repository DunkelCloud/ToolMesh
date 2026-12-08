---
status: accepted
date: 2026-12-08
---

# DADL from OpenAPI at Build Time

## Context and Problem Statement

A DADL file is written by a model or a person: they read an API's
documentation and describe the endpoints an agent needs. For small and
medium APIs that works well, and the file stays short enough to review.

Large APIs do not fit that way of working. Cloudflare's OpenAPI document
has about 4,000 operations in 30 MB, far beyond what a model can read in one
go. The hand-written `cloudflare.dadl` describes 284 of them. A missing
endpoint shows up when an agent needs it, and each gap is closed by hand.

At the same time the document already holds what a DADL needs: paths,
methods, parameters, body schemas, response shapes, and, in Cloudflare's
case, names from the SDK generator and markers for deprecated and beta
operations.

How can ToolMesh cover an API of that size without giving up what makes a
DADL useful: one file that can be read, reviewed and diffed, with a risk
class (`access`) on every tool for authorization and policies?

## Decision Drivers

- Coverage of large APIs without handwork per endpoint.
- Reviewability: what ToolMesh runs is a file in git, and a change of the
  API becomes a diff of that file.
- Runtime unchanged: no 30 MB document to load, cache and version at
  startup, no tool set that changes without review.
- Determinism: the same document and settings always give the same bytes.
- Governance: every tool has `access`; tool names stay stable, because
  authorization rules, policies and scripts refer to them.
- Tools a model can call right: readable names, descriptions that say what
  a tool does, parameters the runtime actually sends.
- Reusable for other APIs that publish OpenAPI.

## Considered Options

1. Keep writing DADL by hand (or by a model), closing gaps as they appear.
2. A converter, `openapi2dadl`, that turns the OpenAPI document into an
   ordinary DADL file at build time.
3. ToolMesh derives the tools from the document at load time
   (`openapi_source`), the DADL only adds auth and overrides.

## Decision Outcome

Chosen option: **2, a build-time converter**. Its output is an ordinary
DADL: ToolMesh loads it like any other file, nothing in the runtime
changes, and a regeneration is reviewed as a diff.

### What the converter does

The converter reads an OpenAPI 3.x document (JSON or YAML) and a
**profile**, a YAML file per API. The profile holds what the document
cannot say:

- the head of the DADL, copied as written: `spec`, credits, source, and the
  backend without its tools (auth, defaults, setup);
- **filters**: operations marked `deprecated`, operations whose extensions
  carry given values (`x-fern-availability: beta`, `x-forge-hidden: true`),
  and paths matching a glob;
- the **scope**: rules by SDK group or path glob, optionally limited to
  methods, plus exclusions; without a scope every operation the filters
  leave is converted;
- where SDK names are (`x-fern-sdk-group-name`, `x-fern-sdk-method-name`);
- the name of the response envelope's result property (`result`);
- **pagination rules**: which query parameters mark which paging scheme.

The rules of the conversion:

- **Names.** A tool is named `verb_group` from the SDK names
  (`list` + `dns.records` → `list_dns_records`). An operation without SDK
  names gets a path name: the verb from the method (for a GET, `list` when
  it answers with an array, `get` when with one object), then the scope
  (`/accounts/{account_id}` → `account`), then the literal path segments
  (`get_account_dns_settings`). Names are computed over **all** operations
  of the document, the filtered ones included, so that a name does not
  depend on the scope: the pilot and a full build name every tool alike.
  Where several operations claim one name, a single strongest claim keeps
  it: a kept operation beats a filtered one, an SDK name beats a path
  name, an operation that has not moved beats one that has. The first
  rule makes names depend on the filters: a generally available operation
  keeps its name against a deprecated one that claims the same, and keeps
  it when the deprecated one disappears from the document; with the
  deprecated one kept, both would move. Every other claimant moves to its path name, and from there to
  the path name plus six hex digits of a SHA-256 over method and path
  (placeholder names left out, so `{id}` → `{record_id}` upstream keeps the
  name). The rule depends on the set of operations, not on their order.
- **Parameters.** Path-level and operation parameters are merged. Path
  parameters are required. A header the backend or the HTTP client sets
  (`Authorization`, `Content-Type`, the auth header, default headers, …) is
  not a parameter; cookie parameters are left out. A query array the API
  wants comma-joined (`explode: false`) becomes a string, because ToolMesh
  sends arrays as repeated pairs. **No `default:` is copied**: ToolMesh
  sends a declared default whenever the caller leaves the parameter out,
  so a server-side default in the document would turn into a value that a
  `PATCH` writes back.
- **Request bodies.** Only JSON objects: each top-level property becomes an
  `in: body` parameter. `allOf` parts are merged; for `oneOf`/`anyOf` the
  properties of all variants are offered and none is required. Read-only
  properties are left out. Where a path, query or header parameter has the
  same name as a body property, the body property is dropped; if it was
  required, the operation is not converted.
- **Types.** ToolMesh checks every argument against one declared type
  before it sends it. A property that takes several types is narrowed to
  one: string before object before array; the report lists each one, since
  its other forms cannot be sent.
- **Responses.** A JSON answer with the envelope keeps the backend's
  default `result_path`. JSON without it gets `result_path: "$"`, and so
  does a list whose pagination rule says `keep_envelope`: ToolMesh hands
  out one page per call, so the caller needs the page metadata next to the
  result (Cloudflare's `result_info`: the next cursor, the page count).
  Text answers get an empty response block. Binary answers, streams and non-JSON request
  bodies (multipart, octet-stream) are not converted.
- **Pagination.** The first rule whose query parameters an operation has
  decides; an operation that pages like the backend default inherits it,
  one that does not page gets `pagination: none`.
- **Descriptions.** The summary and the first paragraph of the
  description, without Markdown and HTML, at most 400 characters. The
  allowed values of required parameters are added after it (at most 300
  characters more), because ToolMesh shows a model only the type of a
  parameter.
- **`access`** comes from the method for now (`GET` read, `POST`/`PUT`/
  `PATCH` write, `DELETE` dangerous). This is deliberately coarse; see
  *Not decided here*.
- **Checks.** Before a tool is written, the converter checks what would
  make the parser refuse the file or the tool fail on every call: a method
  DADL allows, a plain path (no scheme, query, fragment or dot segment,
  balanced braces, a valid URL path), placeholders ToolMesh substitutes,
  parameter names without control characters, header names that are HTTP
  tokens. An operation that fails is left out and reported instead of
  failing the run. Operations with their own `servers` that differ from
  the backend's `base_url` are left out. The whole file is then loaded
  with ToolMesh's own parser; a file it rejects, or one with keys it does
  not know, is never written. The file must also be exactly what was
  generated: one YAML document, the profile's backend name and
  `base_url`, the generated tools and nothing else. Text from the
  document (title, version) reaches only the head comment, reduced to one
  line without control characters or line separators.
- **Report.** Each run writes a coverage report: operations in the
  document, dropped by each filter, out of scope, not expressible (with the
  reason), generated; name sources and collisions; access, pagination and
  response kinds; narrowed types, dropped parameters, read-only
  properties; counts of chosen extensions on the generated tools. It
  replaces the hand-kept `coverage` block, which the converter writes from
  the same numbers.

The output starts with a comment that names the document and its SHA-256
and carries the license notice the profile gives (Cloudflare's document is
BSD-licensed; descriptions and names are derived from it).

### Where the converter lives

In this repository, as `cmd/openapi2dadl` with the logic in
`internal/openapi2dadl`, next to `cmd/lint-dadl`. The DADL specification,
its JSON schema and the parser are here, and the converter checks its
output with that parser: a file it writes loads in the ToolMesh version it
was built with. A job elsewhere (in the DADL registry) installs it with
`go install github.com/DunkelCloud/ToolMesh/cmd/openapi2dadl@<ref>`; that
needs a Go toolchain of the version `go.mod` names.

The profiles and generated files of published APIs belong to the registry,
next to the hand-written files. The Cloudflare profile, its output and its
report sit in `cmd/openapi2dadl/examples/cloudflare` as the reference
example.

### Merging with a hand-written DADL

Decided here, built in a later change. For Cloudflare the generated file is
the base, and the hand-written `cloudflare.dadl` is laid over it:

- **Whole tools, not fields.** A hand-written tool replaces every generated
  tool for the same endpoint, and keeps its own name. A tool mixed from
  written and generated fields would be a combination nobody reviewed as a
  whole.
- **Matched by endpoint, not by name**: method plus path with placeholder
  names ignored (`{tail_id}` and `{id}` match). Hand-written and generated
  names differ for most tools.
- Composites and hand-written tools without a counterpart in the document
  stay.
- The merge report lists, per replaced tool, parameters the document has
  and the hand-written tool lacks, so that a written tool does not silently
  fall behind the API.

### Beta endpoints

Not in the default build. Whoever needs them generates a second file from
a profile that keeps **only** the beta operations (`filters.only`, for
Cloudflare `x-fern-availability: [beta]` and `x-stability: [beta]`), as a
backend of its own (for example `cloudflare-beta`). Authorization then treats it like any
other backend, without a new mechanism. The price: when an operation
becomes generally available, its tool moves to the main backend and its
prefixed name changes.

### Pilot

The pilot converts the generally available operations of the areas the
hand-written `cloudflare.dadl` covers best: zones and zone settings, DNS
(records, settings, DNSSEC, zone transfers), Email Routing, Email Sending,
email authentication, Workers, and account lookup (`GET` only). That gives
198 tools, a size close to today's file, so the two can be compared tool
by tool, and the effect on tool discovery stays small. Without the scope
the same profile gives 2,673 tools.

In Cloudflare's document every operation under
`/{account_or_zone}/{account_or_zone_id}/…` also exists as
`/accounts/{account_id}/…` and, where it applies, `/zones/{zone_id}/…`. The
profile drops the combined form: a caller of the explicit tools does not
have to know that the first segment takes `accounts` or `zones`.

### Why not the others

- **By hand** keeps the file small and every line curated, but coverage
  stays a single-digit share of a large API, and nothing shows the gaps
  before an agent hits one.
- **At load time** keeps the DADL short, but puts a large document into
  every start of ToolMesh, makes the tool set change whenever the provider
  changes the document, without a review, and moves naming and risk
  classification into the runtime, where they are hard to review.

### Consequences

- Good: large APIs can be covered from their own description; drift
  becomes a diff; the same converter serves any API with an OpenAPI
  document; the runtime does not change.
- Good: the report makes visible what is left out and why.
- Bad: a new tool with its own upkeep (naming, filters, merge).
- Bad: generated files get large. The full Cloudflare build is about 2 MB;
  the registry accepts at most 500 KB per file today, so publishing more
  than a scoped file needs a split or a higher limit.
- Bad: names are stable against reordering and against the scope, not
  against every upstream change or a change of the filters. A new
  operation that claims an existing name as strongly as its holder moves
  both.
- Bad: a backend whose users store their own credentials
  (`user_credentials`) reserves the parameter name `account`; a generated
  tool with such a parameter cannot be loaded there. The report lists
  them; Cloudflare's `create_zones` has one.
- Bad: `access` from the method is too coarse for production use: a
  `POST /…/search` is a read, a `POST` that cannot be undone is dangerous.
- Bad: properties that take several types can only be sent in one form.
- Neutral: the per-tool pagination object is written as the specification
  defines it, but ToolMesh honors only `pagination: none` per tool today;
  with `behavior: expose` that makes no difference.

### Confirmation

- Tests convert a fixture document with the cases above and compare DADL
  and report byte for byte; the same document in YAML with reordered paths
  gives the same bytes.
- The generated fixture loads in ToolMesh's parser and its tools run
  through the REST adapter against a test server: request line, query,
  headers, JSON body without defaults, unwrapped results, visible cursor.
- The Cloudflare example meets the registry's rules (date, path
  parameters required, `access` and description on every tool, coverage
  keys, size), and with the pinned document at hand
  (`OPENAPI2DADL_CLOUDFLARE_SPEC`) a test checks that it is up to date.

### Not decided here

- A versioned rule for `access` from more signals than the method
  (Cloudflare's `x-forge-require-confirmation`, read-only `POST` paths,
  permission and token paths); the report already counts the signals.
- A name lock (endpoint → name, checked in next to the profile) that keeps
  names fixed across regenerations even when new operations claim them.
- The regeneration job and its cadence.
- Defaults from the backend configuration (`account_id`), which DADL v0.2
  cannot express.
- How thousands of tools in one backend affect discovery and policies.
