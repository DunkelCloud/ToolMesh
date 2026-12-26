# Releasing ToolMesh

The version is not stored in a file. `make build` derives it from
`git describe --tags` and injects it into `internal/version` via `-ldflags`;
the Docker workflow passes the tag name as `VERSION`. A release is therefore a
tag on `main` plus the artifacts that hang off it.

## Steps

1. Update `CHANGELOG.md`: rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`, add
   a fresh, empty `[Unreleased]` above it, and check `git log vPREV..main`
   against the section — every commit with user-visible effect needs an entry.
   A change that rejects something the previous release accepted gets a
   **Behavior change** note at the top of the section.
2. Open a pull request with the CHANGELOG change (`main` is protected; direct
   pushes are rejected) and squash-merge it once CI is green.
3. Tag the resulting commit on `main` and push the tag:
   `git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`.
4. The tag push triggers two workflows:
   - `.github/workflows/docker.yml` publishes `ghcr.io/dunkelcloud/toolmesh`
     with the tags `X.Y.Z`, `X.Y`, and `latest` (no `v` prefix —
     `docker/metadata-action` strips it) in its job `build`. Its job `sign`
     then signs the image and attests its build provenance (see
     [Image signatures](#image-signatures)).
   - `.github/workflows/mcp-registry.yml` waits for that image and then
     publishes version `X.Y.Z` to the MCP registry (below).

   Check both runs under *Actions*, and verify the image with
   `docker pull ghcr.io/dunkelcloud/toolmesh:X.Y.Z` and the two commands in
   the README section
   [Verifying the image](../README.md#verifying-the-image) before announcing
   it. If `build` succeeded and `sign` failed, the image is published but
   its signature, its attestation or both are missing: re-run the failed
   job, not the whole run (see
   [When the signing job failed](#when-the-signing-job-failed)).
5. Create the GitHub release for the tag: title `vX.Y.Z — <user-visible
   focus>`, body from the CHANGELOG section, behavior and breaking changes
   first, and the image tags that actually exist. Running installations look
   at the latest GitHub release once a day and tell their operators about it
   ([New Releases](configuration.md#new-releases)), so it comes last, when the
   image can be pulled. Its tag has to have the form `vX.Y.Z`. Mark a release
   candidate as a prerelease, which the check does not see, and only the
   highest version as the latest release: GitHub does that for every new one
   unless told otherwise, also for a fix of an older line.

## Image signatures

For every push to `main` (image `dev`) and every `v*` tag, the Docker
workflow signs the pushed image index keyless with cosign and creates a SLSA
build provenance attestation with `actions/attest`. Both use the workflow's
OIDC token, so there is no signing key to keep. The certificate names the
workflow file and the ref, `refs/tags/vX.Y.Z` or `refs/heads/main`, which is
what the commands in the README check. PR images are not signed.

Signing and attesting run in a job of their own, `sign`, after the job
`build` has pushed the image; `build` passes it the image name and the
digest of the pushed index. Both steps write an entry to Sigstore's public
transparency log and fail when the log refuses it. The job therefore tries
`cosign sign` up to five times, with pauses of 30 to 120 seconds, and the
attestation a second time after two minutes.

### When the signing job failed

The image and its tags are published and stay as they are; the signature,
the attestation or both are missing. Look at
[status.sigstore.dev](https://status.sigstore.dev) first: while an incident
lasts there, another attempt fails the same way. Then open the run under
*Actions* and choose *Re-run jobs* → *Re-run failed jobs*, or run
`gh run rerun <run-id> --failed`. That runs `sign` alone, with the image
name and the digest of the earlier `build`, and for the same ref, so the
certificate is the one the commands in the README expect. An image that
already carries the signature is not signed again; the job then only adds
the attestation.

Do not choose *Re-run all jobs*: that builds again, and the tags `X.Y.Z`,
`X.Y` and `latest` move to a new digest. GitHub offers a re-run for 30 days
after the run started.

The attestation is stored on GitHub and, like the signature, as an OCI
referrer of the image digest. ghcr.io has no referrers API, so each referrer
is an untagged package version, listed in an index tagged
`sha256-<digest>`. The platform manifests of the multi-arch image are
untagged package versions as well. Never delete untagged versions or
`sha256-*` tags of the package, by hand or in a cleanup job: that breaks
pulls and verification of released images. The cleanup job in the Docker
workflow deletes only the version tagged `pr-<number>` of a closed PR.

## MCP registry

ToolMesh is listed as `io.github.DunkelCloud/toolmesh` in the
[official MCP registry](https://registry.modelcontextprotocol.io). The listing
is [`server.json`](../server.json) in the repository root; its `version` must
equal the release version without the `v` prefix, and the entry with
`isLatest: true` is the one clients see. The file carries no secrets — the
registry publishes it verbatim. The committed `version` is only the last
published one; the workflow overwrites it from the tag.

The listing describes ToolMesh as software its operator runs. It has one
package of type `oci`, the image `ghcr.io/dunkelcloud/toolmesh:X.Y.Z`, with
the `docker run` arguments of a first start (the MCP port published on
`127.0.0.1:8123`, an API key the operator chooses in `TOOLMESH_API_KEY`, and
`TOOLMESH_ISSUER` set to that address) and the endpoint that start answers
on, `http://localhost:8123/mcp`. Such an instance has no backends yet; the
website the listing links to describes the setup with Docker Compose.

The listing has no `remotes` entry. The registry reserves `remotes` for
endpoints that are publicly reachable at the listed URL, and directories
built from the registry present such an entry as a service hosted by the
publisher and probe its URL. Up to v0.7.0 the listing had a remote with a
placeholder host, and such directories showed ToolMesh as hosted, with an
endpoint that does not answer.

An OCI package has no version field: the tag in `identifier` is the version,
and the workflow writes it together with `version`. The registry accepts the
image only as a package of the server whose name it carries in the label
`io.modelcontextprotocol.server.name`. It pulls the image anonymously on
publish and compares the label with `name` in `server.json`. The `Dockerfile`
sets the label; change the two together.

### Automated publish on tag push

`.github/workflows/mcp-registry.yml` runs on every `v*` tag push and

1. derives the version from the tag (`v0.4.1` → `0.4.1`) and refuses anything
   that is not a release version;
2. polls the public manifest endpoint of `ghcr.io/dunkelcloud/toolmesh` until
   the image with that version exists (up to 15 minutes) — the Docker workflow
   runs in parallel on the same push, and the registry must never advertise a
   version whose image does not exist;
3. installs a pinned `mcp-publisher` (version and SHA-256 sit together at the
   top of the job), writes the version into `server.json` (the field `version`
   and the tag of the image in `packages`), validates it, authenticates with
   `mcp-publisher login github-oidc`, and publishes;
4. reads the entry back from the registry API and fails if the version is not
   listed (listed but not `isLatest` only warns).

Authentication is GitHub Actions OIDC: the registry grants publish rights for
`io.github.<repository_owner>/*` to any workflow of a repository under that
owner, so the job needs `id-token: write` and nothing else — no stored token
and no personal account. That matters: the registry maps a personal GitHub
login to an organization namespace only if the user is an org owner *and* the
org-membership lookup made with the registry's GitHub App returns the org. On
2026-09-24 that lookup did not return `DunkelCloud` for the owner account, so
a local publish under `io.github.DunkelCloud/*` was refused with 403.

If the tag-triggered run failed, or a version has to be published later, run
the same workflow by hand: *Actions* → *MCP Registry* → *Run workflow* on
`main`, with the version (without `v`) as input. The image for that version
must already exist on ghcr.io and carry the label
`io.modelcontextprotocol.server.name`; the images of v0.7.0 and older do not,
so those versions cannot be published again with the present `server.json`.

### Manual publish (fallback)

Only works for an account that the registry maps to the organization
namespace (see above). From the repository root:

```bash
mcp-publisher login github                # device flow; registry tokens are short-lived
jq --arg v X.Y.Z '.version = $v | .packages[0].identifier = "ghcr.io/dunkelcloud/toolmesh:\($v)"' server.json > server.json.tmp && mv server.json.tmp server.json
mcp-publisher validate
mcp-publisher publish
curl -s "https://registry.modelcontextprotocol.io/v0/servers/io.github.DunkelCloud%2Ftoolmesh/versions" \
  | jq '.servers[] | {version: .server.version, meta: ._meta["io.modelcontextprotocol.registry/official"]}'
```

The token files `mcp-publisher` leaves behind (`.mcpregistry_*`) are
git-ignored; do not commit them.
