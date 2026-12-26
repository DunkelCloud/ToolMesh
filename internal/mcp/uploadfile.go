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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/urlredact"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// toolUploadFile is the built-in tool that fetches a URL server-side and
// stores the content in the file broker (DADL spec §6.2.3). The bytes never
// pass through the model context — the caller only handles the returned
// tm-blob:// handle.
const toolUploadFile = "upload_file"

// Parameter names of the upload_file built-in.
const (
	argNameURL      = "url"
	argNameTTL      = "ttl"
	argNameFilename = "filename"
)

// uploadFetchTimeout bounds a single server-side fetch for upload_file.
const uploadFetchTimeout = 60 * time.Second

// SetBlobStore enables the upload_file and create_upload_url built-in tools.
// The fetch client of upload_file is SSRF-safe and public-only: private,
// loopback, and link-local destinations are rejected at dial time. Callers
// that hold a file themselves send it through an upload URL or POST
// /files/upload instead. Call it before the handler serves requests.
func (h *Handler) SetBlobStore(store *blob.Store, limits blob.UploadLimits) {
	h.blobStore = store
	h.uploadLimits = limits
	h.uploadFetchClient = &http.Client{
		Timeout:   uploadFetchTimeout,
		Transport: backend.SSRFSafeTransport(uploadFetchTimeout, false, false),
	}
	// Reachable from execute_code too, for clients that keep the tool list
	// they read before this server offered the tool.
	if store != nil && h.codeRunner != nil && h.codeRunner.metaTools != nil {
		for _, name := range FileToolNames() {
			h.codeRunner.metaTools[name] = func(ctx context.Context, params map[string]any) *backend.ToolResult {
				res, err := h.callFileTool(ctx, name, params)
				if err != nil {
					failure := toolerr.From(err)
					return backend.RefusalResult(failure.Code, failure.TraceID, name+": "+failure.Message)
				}
				return res
			}
		}
	}
}

// accessFileTools is the access classification of the file broker's tools:
// they store a file, and upload_file requests a URL of the caller's choice.
const accessFileTools = "write"

// FileToolNames returns the names of the tools that put files into the file
// broker. They go through authorization, gate policies and audit like the
// tools of a backend, so grants and policies may name them.
func FileToolNames() []string { return []string{toolUploadFile, toolCreateUploadURL} }

// fileTool returns the file broker's tool with this name, nil when there is
// none or when this server has no file broker.
func (h *Handler) fileTool(name string) *executor.BuiltinTool {
	if h.blobStore == nil {
		return nil
	}
	switch name {
	case toolUploadFile:
		return &executor.BuiltinTool{Name: name, Access: accessFileTools, Run: h.handleUploadFile, Audit: auditUploadFile}
	case toolCreateUploadURL:
		return &executor.BuiltinTool{Name: name, Access: accessFileTools, Run: func(ctx context.Context, params map[string]any) (*backend.ToolResult, error) {
			return h.handleCreateUploadURL(ctx, params), nil
		}}
	}
	return nil
}

// fileTools describes the file broker's tools this server offers.
func (h *Handler) fileTools() []backend.ToolDescriptor {
	var out []backend.ToolDescriptor
	for _, name := range FileToolNames() {
		if tool := h.fileTool(name); tool != nil {
			out = append(out, tool.Descriptor())
		}
	}
	return out
}

// callFileTool runs a call of one of the file broker's tools through the
// pipeline of the executor.
func (h *Handler) callFileTool(ctx context.Context, name string, params map[string]any) (*backend.ToolResult, error) {
	tool := h.fileTool(name)
	if tool == nil {
		return discoverErrorResult(name + ": file broker is not configured on this server"), nil
	}
	if h.executor == nil {
		return nil, fmt.Errorf("%s: this server executes no tools", name)
	}
	return h.executor.ExecuteBuiltin(ctx, tool, params)
}

// The audit metadata of a call of upload_file: the host of the URL, and the
// hosts that redirects led to from there, also one that a policy refused.
const (
	metaURLHost       = "url_host"
	metaRedirectHosts = "redirect_hosts"
)

// notAURL stands in an audit entry for a url argument that is none.
const notAURL = "(not a URL)"

// auditUploadFile returns what the audit entry of upload_file shows: the URL
// without userinfo, query and fragment, which often hold a credential, such
// as the signature of a presigned URL, and its host.
func auditUploadFile(params map[string]any) (shown map[string]any, metadata map[string]string) {
	given, ok := params[argNameURL]
	if !ok {
		return params, nil
	}
	shown = maps.Clone(params)
	raw, _ := given.(string)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// What it is may still hold a credential.
		shown[argNameURL] = notAURL
		return shown, nil
	}
	short := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath, Opaque: u.Opaque}
	shown[argNameURL] = short.String()
	if u.RawQuery != "" {
		shown[argNameURL] = short.String() + "?" + redactedMark
	}
	return shown, map[string]string{metaURLHost: u.Host}
}

// handleUploadFile implements the upload_file built-in: fetch the given URL
// server-side, store the body as a blob, and return the handle plus download
// URL as JSON text content. It runs behind the checks of callFileTool.
func (h *Handler) handleUploadFile(ctx context.Context, params map[string]any) (*backend.ToolResult, error) {
	if h.blobStore == nil {
		return uploadFileError("file broker is not configured on this server"), nil
	}

	rawURL, _ := params[argNameURL].(string)
	if rawURL == "" {
		return uploadFileError(`parameter "url" is required`), nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) {
		return uploadFileError(fmt.Sprintf("invalid url %q: only http(s) URLs can be fetched; for local or private sources POST the file to /files/upload directly", rawURL)), nil
	}

	ttl, err := h.blobTTL(params)
	if err != nil {
		return uploadFileError(err.Error()), nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return uploadFileError(fmt.Sprintf("create fetch request: %s", err)), nil
	}
	redirects := &uploadRedirects{h: h, ctx: ctx, params: params}
	client := *h.uploadFetchClient
	client.CheckRedirect = redirects.check
	resp, err := client.Do(req)
	if err != nil && redirects.refused != nil {
		refused := toolerr.From(redirects.refused)
		return redirects.audited(backend.RefusalResult(refused.Code, toolerr.TraceID(ctx),
			fmt.Sprintf("%s: the redirect to %s is refused: %s", toolUploadFile, redirects.hosts[len(redirects.hosts)-1], refused.Message))), nil
	}
	if err != nil {
		return redirects.audited(uploadFileError(fmt.Sprintf("fetch %s: %s", rawURL, err))), nil
	}
	defer func() { _ = resp.Body.Close() }()
	return redirects.audited(h.storeFetched(ctx, resp, u, params, ttl)), nil
}

// uploadRedirects checks the redirects of one fetch of upload_file: the
// policies decide about the URL each of them leads to, as they did about the
// one the caller gave.
type uploadRedirects struct {
	h       *Handler
	ctx     context.Context
	params  map[string]any
	hosts   []string // where the redirects led
	refused error    // why the last one is not followed
}

// check is the CheckRedirect of the fetch.
func (r *uploadRedirects) check(req *http.Request, via []*http.Request) error {
	if len(via) >= maxUploadRedirects {
		return fmt.Errorf("stopped after %d redirects", maxUploadRedirects)
	}
	r.hosts = append(r.hosts, req.URL.Host)
	if r.h.executor == nil {
		return nil
	}
	params := maps.Clone(r.params)
	params[argNameURL] = req.URL.String()
	r.refused = r.h.executor.CheckBuiltin(r.ctx, r.h.fileTool(toolUploadFile), params)
	return r.refused
}

// audited adds the hosts of the redirects to what the audit entry records.
func (r *uploadRedirects) audited(result *backend.ToolResult) *backend.ToolResult {
	if len(r.hosts) == 0 {
		return result
	}
	if result.Metadata == nil {
		result.Metadata = make(map[string]any)
	}
	result.Metadata[executor.MetadataKeyAudit] = map[string]string{metaRedirectHosts: strings.Join(r.hosts, ",")}
	return result
}

// maxUploadRedirects is how many redirects a fetch follows.
const maxUploadRedirects = 10

// storeFetched stores the file that resp brings for u and returns the result
// of upload_file.
func (h *Handler) storeFetched(ctx context.Context, resp *http.Response, u *url.URL, params map[string]any, ttl time.Duration) *backend.ToolResult {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Do not echo the upstream body — for a caller-controlled URL that
		// would be an SSRF read channel. The status code is enough.
		return uploadFileError(fmt.Sprintf("fetch %s returned HTTP %d", u, resp.StatusCode))
	}
	if resp.ContentLength > h.uploadLimits.MaxBytes {
		return uploadFileError(fmt.Sprintf("file is %d bytes, exceeding the %d byte limit", resp.ContentLength, h.uploadLimits.MaxBytes))
	}
	owner := blobOwner(ctx)
	if resp.ContentLength > 0 {
		if err := h.blobStore.CheckQuota(owner, resp.ContentLength); err != nil {
			return uploadFileError(err.Error())
		}
	}

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	filename, _ := params[argNameFilename].(string)
	if filename == "" {
		filename = uploadFetchFilename(resp, u)
	}

	// Stream at most MaxBytes+1 into the store; one extra byte distinguishes
	// "exactly at the limit" from "over it" for chunked responses without a
	// Content-Length header.
	id, size, err := h.blobStore.PutOwned(io.LimitReader(resp.Body, h.uploadLimits.MaxBytes+1), contentType, filename, owner, ttl)
	if errors.Is(err, blob.ErrQuotaExceeded) {
		return uploadFileError(err.Error())
	}
	if err != nil {
		return uploadFileError(fmt.Sprintf("store fetched file: %s", err))
	}
	if size > h.uploadLimits.MaxBytes {
		_ = h.blobStore.Delete(id)
		return uploadFileError(fmt.Sprintf("file exceeds the %d byte limit", h.uploadLimits.MaxBytes))
	}
	info, err := h.blobStore.Stat(id)
	if err != nil {
		return uploadFileError(fmt.Sprintf("stat stored blob: %s", err))
	}

	payload, err := json.Marshal(blob.UploadResult{
		FileID:      id,
		Handle:      blob.Handle(id),
		URL:         h.blobStore.URL(id),
		Expires:     info.ExpiresAt,
		Size:        size,
		ContentType: contentType,
	})
	if err != nil {
		return uploadFileError(fmt.Sprintf("encode result: %s", err))
	}

	h.logger.InfoContext(ctx, "upload_file stored blob",
		"blob_id", blob.LogID(id),
		"source", urlredact.Origin(u.String()),
		"size_bytes", size,
		"content_type", contentType,
	)

	return &backend.ToolResult{
		Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: string(payload),
		}},
	}
}

// blobOwner names the user a blob stored during the request counts against
// in the file broker quota, or "" when the request carries no user.
func blobOwner(ctx context.Context) string {
	if uc := userctx.FromContext(ctx); uc != nil {
		return uc.UserID
	}
	return ""
}

// uploadFetchFilename derives a filename from the response headers or the URL
// path, falling back to a content-type-based generated name.
func uploadFetchFilename(resp *http.Response, u *url.URL) string {
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			if fn, ok := params["filename"]; ok && fn != "" {
				return path.Base(fn)
			}
		}
	}
	if base := path.Base(u.Path); base != "" && base != "/" && base != "." {
		return base
	}
	exts, _ := mime.ExtensionsByType(resp.Header.Get("Content-Type"))
	if len(exts) > 0 {
		return "download" + exts[0]
	}
	return "download.bin"
}

func uploadFileError(msg string) *backend.ToolResult {
	return &backend.ToolResult{
		IsError: true,
		Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: "upload_file: " + msg,
		}},
	}
}

// uploadFileToolDefinition is the MCP tool definition advertised when the
// blob store is configured.
func uploadFileToolDefinition() ToolDefinition {
	return ToolDefinition{
		Name:        toolUploadFile,
		Description: "Store a file in the ToolMesh file broker by URL and get back a tm-blob:// handle. ToolMesh fetches the URL server-side — the file content never enters the conversation. Use the returned handle in any tool parameter: bare in file_url parameters, or with an explicit format fragment in string parameters — #base64 (raw Base64) and #dataurl (data: URL, e.g. for vision/image inputs) for content in the request body, #url (HTTP download URL) anywhere. Fetches are public-only; from private networks POST the file to /files/upload instead.",
		InputSchema: map[string]any{
			contentKeyType: jsonTypeObject,
			schemaKeyProperties: map[string]any{
				argNameURL: map[string]any{
					contentKeyType:       jsonTypeString,
					schemaKeyDescription: "HTTP(S) URL of the file to fetch and store.",
				},
				argNameTTL: map[string]any{
					contentKeyType:       jsonTypeString,
					schemaKeyDescription: "How long to keep the blob, as a Go duration (e.g. \"24h\"). Default 1h, capped by the server.",
				},
				argNameFilename: map[string]any{
					contentKeyType:       jsonTypeString,
					schemaKeyDescription: "Filename to record for downstream multipart uploads. Derived from the URL or response headers when omitted.",
				},
			},
			schemaKeyRequired: []string{argNameURL},
		},
		// Stores a new file, fetched from a URL on the web, and takes
		// quota; it overwrites nothing.
		Annotations: &backend.ToolAnnotations{ReadOnlyHint: new(false), DestructiveHint: new(false), OpenWorldHint: new(true)},
	}
}
