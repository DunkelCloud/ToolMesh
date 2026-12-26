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
	"log/slog"
	"maps"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/composite"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/toolindex"
	"github.com/DunkelCloud/ToolMesh/internal/tsdef"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/dop251/goja"
)

// Names of the in-sandbox discovery helpers exposed on the toolmesh object.
// Installed only when no backend tool has claimed the same sanitized name.
const (
	sandboxDiscoverFn = "discover"
	sandboxDescribeFn = "describe"
)

// toolRefPattern finds the members a script reads from the toolmesh object:
// toolmesh.name, toolmesh?.name and toolmesh["name"] with a literal name.
// It is a search in the text, not a parse: a name in a comment or a string
// counts as well, and a name the script computes is not found.
var toolRefPattern = regexp.MustCompile(
	`\btoolmesh\s*\??\.\s*([A-Za-z_$][A-Za-z0-9_$]*)` +
		`|\btoolmesh\s*(?:\?\.)?\s*\[\s*(?:"([^"\\]+)"|'([^'\\]+)'|` + "`([^`\\\\$]+)`" + `)\s*\]`)

// maxCodeCalls is the maximum number of toolmesh.* calls allowed per execution.
const maxCodeCalls = 50

// maxCodeLookups bounds the calls of toolmesh.discover and
// toolmesh.describe of one run. They reach no backend and do not count as
// tool calls, but the server does their work.
const maxCodeLookups = 100

// maxLookupArgBytes bounds the arguments of such a call, as JSON: a query of
// maxDiscoverQueryBytes fits in with every byte escaped.
const maxLookupArgBytes = 8 * maxDiscoverQueryBytes

// codeTimeout is the default maximum duration for a single execute_code
// invocation. It can be overridden per deployment via SetTimeout (wired to
// TOOLMESH_CODE_TIMEOUT) so an orchestration of several slow backend calls
// (committees, batch evals) is not capped below the backends' own timeouts.
const codeTimeout = 120 * time.Second

// codeSlotWait is how long a run waits for a free slot when the concurrency
// limit (SetMaxConcurrent) is reached before it is refused.
const codeSlotWait = 10 * time.Second

// Keys of per-call entries in the wire-format result array. A successful
// call is echoed in full as {tool, result} only when the script does not
// return a value (or include_results is set); otherwise it is compacted to
// {tool, status, resultBytes} — see compactCallResults.
const (
	resultKeyResult = "result"
	resultKeyReturn = "return"
	resultKeyStatus = "status"
	resultKeyBytes  = "resultBytes"
	resultStatusOK  = "ok"
	// resultKeyParams carries the arguments a failed call was made with,
	// secrets redacted, so a script with several calls shows which one
	// failed with what. Successful entries do not carry it: the script
	// chose those arguments and got what it asked for.
	resultKeyParams = "params"
	// resultKeyNotice carries gateway-level notes about the call: a
	// backend's first-use hint, and where to get help with the setup of a
	// backend that has not worked yet. It sits beside the result rather than
	// inside it — the script consumes the result as data, so a note folded
	// into it would corrupt the value the script sees.
	resultKeyNotice = "notice"
	// resultKeyToolError carries the structured form of a failed call: the
	// fields of the ToolError the script caught, or would have caught with
	// on_error "throw". It stands beside what a failed entry has always
	// carried (the error text or the result), so nothing a reader of the
	// response relies on changes shape.
	resultKeyToolError = "toolError"
)

// How a failed tool call reaches the script (on_error). The server has a
// default (TOOLMESH_CODE_ON_ERROR), and one run can choose the other with the
// on_error argument of execute_code.
const (
	// OnErrorThrow rejects the call with a ToolError, as a composite's
	// api.* call does. The script decides with try/catch whether it goes on.
	OnErrorThrow = config.CodeOnErrorThrow
	// OnErrorReturn resolves the call to a value, as execute_code did before
	// the ToolError existed: undefined for arguments that could not be
	// coerced, an {error, tool} object for a call without a result, and the
	// first text block of an error result (parsed when it is JSON). A script
	// that does not check carries on without the data.
	OnErrorReturn = config.CodeOnErrorReturn
)

// ValidOnError reports whether mode names a way a failed call reaches the
// script.
func ValidOnError(mode string) bool {
	return mode == OnErrorThrow || mode == OnErrorReturn
}

// CodeRunner executes JavaScript code in a sandboxed goja runtime,
// resolving toolmesh.* calls to real tool executions via the executor.
type CodeRunner struct {
	// view is the tool set a new run starts from; see currentView.
	view atomic.Pointer[toolView]
	// toolSource is the backend the tool set comes from when it can change
	// at runtime: a run that starts after its version moved lists the tools
	// again. Set by NewHandler through followToolSet; nil keeps the tool
	// set given to NewCodeRunner.
	toolSource versionedToolSource
	// refreshMu lets one run list the tools after a change while concurrent
	// runs wait for its result instead of each listing them again.
	refreshMu sync.Mutex
	// reportedShadowed are the tools of the current tool set that lost
	// their sandbox name to another tool and have been logged, so that a
	// pair is logged once while it lasts, not at every change of the tool
	// set. Guarded by refreshMu.
	reportedShadowed map[nameCollision]struct{}

	executor *executor.Executor
	coercer  *tsdef.Coercer
	logger   *slog.Logger
	timeout  time.Duration // wall-clock budget for one Execute; 0 → codeTimeout
	// slots bounds the runs in progress; nil means no bound. Each run is a
	// process of its own with a memory limit (see scriptproc), so this bound
	// times that limit is the memory parallel scripts may take.
	slots chan struct{}
	// slotWait overrides codeSlotWait; 0 uses the default.
	slotWait time.Duration
	// perUserMax is how many slots one user may hold at once: half of
	// them, rounded up, so one caller cannot starve every other user for
	// the run timeout. perUser counts the slots each user holds.
	perUserMax int
	perUserMu  sync.Mutex
	perUser    map[string]int
	// answering counts, of these, the slots of runs that have ended and
	// whose answer is still on its way to the client: the server holds it
	// in memory until then. slotFreed is closed, and replaced, when a slot
	// becomes free. perUserMu guards both.
	answering map[string]int
	slotFreed chan struct{}
	// hints delivers a backend's first-use hint alongside the call that
	// triggered it. Set by NewHandler to the handler's own notifier so both
	// surfaces share one ledger; nil is valid and emits nothing.
	hints *hintNotifier
	// metaTools are built-in tools the script may call as toolmesh.<name>,
	// by name, such as tell_me_my_rights and request_grant. They are reached
	// from inside execute_code too because a client may list tools once and
	// keep that list: a meta-tool that is listed only under some
	// configuration would stay out of its reach. A backend tool with the same
	// sanitized name takes precedence. Set by NewHandler.
	metaTools map[string]metaTool
	// onError is how a failed tool call reaches a script that does not say
	// so itself: OnErrorThrow or OnErrorReturn; "" is OnErrorThrow.
	onError string
	// metrics counts how scripts end and, for a script that runs to
	// completion with on_error "return", which of its tool calls failed:
	// the script got an error value instead of an exception and may have
	// carried on without the data. Set by NewHandler; nil records nothing.
	metrics *metrics.Registry
	// backends names the backend that owns a tool: for the metrics' backend
	// label and to decide which of two tools keeps a shared sandbox name
	// (see sandboxNames). nil labels every tool "unknown".
	backends backend.BackendNameResolver
}

// versionedToolSource is a tool listing whose version tells when to list
// again, such as the composite backend that a hot reload of backends.yaml
// swaps.
type versionedToolSource interface {
	ListTools(ctx context.Context) ([]backend.ToolDescriptor, error)
	backend.ToolSetVersioner
}

// toolView is the tool set one execute_code run sees: the sandbox names and
// the descriptors behind toolmesh.discover() and toolmesh.describe(). A view
// never changes once built, so a running script keeps the tool set it
// started with while the next script gets the one a hot reload brought.
type toolView struct {
	version         uint64            // tool source version the tools were listed at
	nameMap         map[string]string // sanitized JS name → canonical tool name
	descBySanitized map[string]backend.ToolDescriptor
	index           *toolindex.Index // BM25 index for toolmesh.discover()
}

// newToolView builds the view of a name table, listed at the given version.
// Name map, descriptors and index come from the same table, so discover()
// and describe() show exactly the tools a sandbox name reaches.
func newToolView(version uint64, names *sandboxNames) *toolView {
	docs := make([]toolindex.Doc, 0, len(names.tools))
	for _, t := range names.tools {
		// Unranked tools stay callable and describable, but discover()
		// never ranks them (see backend.ToolDescriptor.Unranked).
		if t.Unranked {
			continue
		}
		docs = append(docs, descriptorDoc(t, sanitizeName(t.Name)))
	}

	return &toolView{
		version:         version,
		nameMap:         names.nameMap,
		descBySanitized: names.descs,
		index:           toolindex.Build(docs),
	}
}

// metaTool runs a built-in tool with the caller's context.
type metaTool func(ctx context.Context, params map[string]any) *backend.ToolResult

// failedCall is the backend and reason of a tool call that failed inside a
// script, the labels of the swallowed-error counter.
type failedCall struct {
	backend string
	reason  string
}

// SetTimeout overrides the wall-clock budget for a single execute_code run.
// A non-positive duration restores the built-in default (codeTimeout).
func (r *CodeRunner) SetTimeout(d time.Duration) {
	if d <= 0 {
		r.timeout = 0
		return
	}
	r.timeout = d
}

// SetOnError sets how a failed tool call reaches a script that does not
// choose with on_error: OnErrorThrow (the default) or OnErrorReturn. Call it
// before the runner handles requests.
func (r *CodeRunner) SetOnError(mode string) error {
	if !ValidOnError(mode) {
		return fmt.Errorf("invalid on_error mode %q: must be %q or %q", mode, OnErrorThrow, OnErrorReturn)
	}
	r.onError = mode
	return nil
}

// OnError returns how a failed tool call reaches a script that does not
// choose with on_error.
func (r *CodeRunner) OnError() string {
	if r.onError == "" {
		return OnErrorThrow
	}
	return r.onError
}

// SetMaxConcurrent bounds the execute_code runs in progress at once. One
// user may hold at most half of the slots, rounded up; a run beyond that
// share is refused at once. A run that finds every slot taken waits up to
// codeSlotWait for one and is then refused with an error result. So does one
// beyond the share when the answer of another run of the user is still being
// sent: a run keeps its slot until its answer is out. n <= 0 removes both
// bounds. Call it before the runner handles requests.
func (r *CodeRunner) SetMaxConcurrent(n int) {
	if n <= 0 {
		r.slots = nil
		r.perUserMax = 0
		return
	}
	r.slots = make(chan struct{}, n)
	r.perUserMax = (n + 1) / 2
	r.perUser = make(map[string]int)
	r.answering = make(map[string]int)
	r.slotFreed = make(chan struct{})
}

// runSlot is the slot of a run. The zero value is that of a run without a
// limit.
type runSlot struct {
	r    *CodeRunner
	user string
}

// ended notes that the run has ended and its answer remains to be sent.
func (s runSlot) ended() {
	if s.r == nil {
		return
	}
	s.r.perUserMu.Lock()
	s.r.answering[s.user]++
	s.r.perUserMu.Unlock()
}

// free gives back the slot of a run that has ended.
func (s runSlot) free() {
	if s.r == nil {
		return
	}
	<-s.r.slots
	s.r.leaveShare(s.user, true)
}

// leaveShare takes a slot out of the share of user, answering when its run
// had one.
func (r *CodeRunner) leaveShare(user string, answering bool) {
	r.perUserMu.Lock()
	defer r.perUserMu.Unlock()
	if answering {
		r.answering[user]--
		if r.answering[user] <= 0 {
			delete(r.answering, user)
		}
	}
	r.perUser[user]--
	if r.perUser[user] <= 0 {
		delete(r.perUser, user)
	}
	close(r.slotFreed)
	r.slotFreed = make(chan struct{})
}

// joinShare takes a slot out of the share of user. When the share is used up
// but the answer of one of its runs is on its way, freed tells when to ask
// again.
func (r *CodeRunner) joinShare(user string) (freed <-chan struct{}, err error) {
	r.perUserMu.Lock()
	defer r.perUserMu.Unlock()
	switch {
	case r.perUser[user] < r.perUserMax:
		r.perUser[user]++
		return nil, nil
	case r.answering[user] > 0:
		return r.slotFreed, nil
	}
	return nil, fmt.Errorf("execute_code: %d of your runs are already in progress, the share one user may hold on this server; try again when one has finished", r.perUserMax)
}

// acquireSlot takes a run slot for the user of ctx.
func (r *CodeRunner) acquireSlot(ctx context.Context) (runSlot, error) {
	slots := r.slots
	if slots == nil {
		return runSlot{}, nil
	}
	user := ""
	if uc := userctx.FromContext(ctx); uc != nil {
		user = uc.UserID
	}
	wait := r.slotWait
	if wait <= 0 {
		wait = codeSlotWait
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	canceled := func() error { return fmt.Errorf("execute_code: no free run slot: %w", ctx.Err()) }

	for {
		freed, err := r.joinShare(user)
		if err != nil {
			return runSlot{}, err
		}
		if freed == nil {
			break
		}
		select {
		case <-freed:
		case <-ctx.Done():
			return runSlot{}, canceled()
		case <-timer.C:
			return runSlot{}, fmt.Errorf("execute_code: %d of your runs are in progress or have an answer you have not taken yet, the share one user may hold on this server; read the answers and try again", r.perUserMax)
		}
	}

	select {
	case slots <- struct{}{}:
		return runSlot{r, user}, nil
	case <-ctx.Done():
		r.leaveShare(user, false)
		return runSlot{}, canceled()
	case <-timer.C:
		r.leaveShare(user, false)
		return runSlot{}, fmt.Errorf("execute_code: %d runs are already in progress, the limit of this server; try again shortly", cap(slots))
	}
}

// NewCodeRunner creates a CodeRunner over the given tools and executor. The
// sandbox names come from the tools (see sandboxNames); resolver names the
// backend that owns a tool and may be nil. The descriptors back the
// in-sandbox toolmesh.discover()/describe() helpers; the BM25 index over
// them is built here, once per tool set. The tool set stays fixed unless
// followToolSet ties the runner to a changing source.
func NewCodeRunner(tools []backend.ToolDescriptor, resolver backend.BackendNameResolver, exec *executor.Executor, coercer *tsdef.Coercer, logger *slog.Logger) *CodeRunner {
	r := &CodeRunner{
		executor: exec,
		coercer:  coercer,
		logger:   logger,
		backends: resolver,
	}
	names := newSandboxNames(tools, resolver)
	r.view.Store(newToolView(0, names))
	r.reportShadowed(context.Background(), names.shadowed)
	return r
}

// msgShadowedTool is the warning for a tool that lost its sandbox name to
// another tool.
const msgShadowedTool = "tool is not reachable from execute_code: another tool has its sandbox name"

// reportShadowed logs each tool that lost its sandbox name to another tool,
// once while the pair lasts: a pair that was logged for the previous tool
// set is not logged again. A backend chooses its tool names and their
// number, so one tool set logs at most backend.MaxLoggedToolNames pairs,
// and a name goes into the log cut to the length of a tool name in MCP.
// The caller holds refreshMu or is the only one with access to r.
func (r *CodeRunner) reportShadowed(ctx context.Context, shadowed []nameCollision) {
	reported := make(map[nameCollision]struct{}, len(shadowed))
	var fresh []nameCollision
	for _, c := range shadowed {
		reported[c] = struct{}{}
		if _, done := r.reportedShadowed[c]; !done {
			fresh = append(fresh, c)
		}
	}
	r.reportedShadowed = reported
	for i, c := range fresh {
		if i == backend.MaxLoggedToolNames {
			r.logger.WarnContext(ctx, "more tools are not reachable from execute_code: other tools have their sandbox names",
				"more", len(fresh)-i,
			)
			break
		}
		fix := "rename one of the two backends to make both tools reachable"
		if c.keptBackend != "" && c.keptBackend == c.shadowedBackend {
			fix = "both tools belong to one backend; only renaming one of them there makes both reachable"
		}
		r.logger.WarnContext(ctx, msgShadowedTool,
			"sandboxName", backend.LoggedToolName(c.name),
			logKeyTool, backend.LoggedToolName(c.shadowed),
			argNameBackend, c.shadowedBackend,
			"keptBy", backend.LoggedToolName(c.kept),
			"keptByBackend", c.keptBackend,
			"fix", fix,
		)
	}
}

// followToolSet makes the runner pick up changes of src's tool set, such as
// a hot reload of backends.yaml. version is src's version read before the
// listing given to NewCodeRunner, so a change that landed in between is
// picked up by the first run.
func (r *CodeRunner) followToolSet(src versionedToolSource, version uint64) {
	v := *r.view.Load()
	v.version = version
	r.view.Store(&v)
	r.toolSource = src
}

// currentView returns the tool set a new run starts from. While the tool
// source's version stands still, that is the cached view; after a change,
// the first run lists the tools again and caches the result for the runs
// after it. Should that listing fail, the run keeps the previous view and
// the next run tries again.
func (r *CodeRunner) currentView(ctx context.Context) *toolView {
	v := r.view.Load()
	if r.toolSource == nil {
		return v
	}
	// Versions only grow, and a view's tools are at least as new as its
	// version (see backend.ToolSetVersioner), so a view at or past the
	// current version is fresh.
	version := r.toolSource.ToolSetVersion()
	if v.version >= version {
		return v
	}

	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	if v = r.view.Load(); v.version >= version {
		return v // a concurrent run listed the tools meanwhile
	}
	tools, err := r.toolSource.ListTools(ctx)
	if err != nil {
		r.logger.WarnContext(ctx, "execute_code: listing tools failed, keeping the previous tool set", outcomeError, err)
		return v
	}
	names := newSandboxNames(tools, r.backends)
	next := newToolView(version, names)
	r.view.Store(next)
	r.reportShadowed(ctx, names.shadowed)
	r.initSwallowedErrors(tools)
	r.logger.InfoContext(ctx, "execute_code tool set changed",
		"nameMapSize", len(next.nameMap), "toolCount", len(tools))
	return next
}

// ExecuteOptions controls how Execute shapes the wire-format response.
type ExecuteOptions struct {
	// IncludeResults keeps the full result of every tool call in the
	// response even when the script returns a value. Without it, an
	// explicit return value compacts successful call entries to
	// {tool, status, resultBytes}.
	IncludeResults bool
	// Proofs are the hint proofs the caller passes with the run
	// (backend.HintProof): they show that the caller has received the hints
	// of the backends whose tools the script calls. They hold for this run
	// only and are no part of the script, which therefore cannot present a
	// proof on its own.
	Proofs []string
	// OnError chooses how a failed tool call reaches the script in this run:
	// OnErrorThrow or OnErrorReturn. Empty takes the runner's default.
	OnError string
}

// Execute runs code with default options — see ExecuteWithOptions.
func (r *CodeRunner) Execute(ctx context.Context, code string) (*backend.ToolResult, error) {
	return r.ExecuteWithOptions(ctx, code, ExecuteOptions{})
}

// ExecuteWithOptions runs JavaScript code in a sandboxed goja runtime.
// toolmesh.* calls are intercepted and dispatched to the executor.
// Returns a ToolResult listing each tool call in order, followed by the
// script's return value when it produced one. With a return value present,
// successful call entries are compacted unless opts.IncludeResults is set —
// the return value is the caller's projection of the data, so the full echo
// would transport the same payload twice.
func (r *CodeRunner) ExecuteWithOptions(ctx context.Context, code string, opts ExecuteOptions) (*backend.ToolResult, error) {
	// outcome is how the script ended, for the metrics. Every return before
	// the script has run to completion counts as an error.
	outcome := metrics.ScriptOutcomeError
	defer func() { r.metrics.RecordCodeScript(outcome) }()

	// How a failed call reaches this script: the run's own choice, else the
	// server's default.
	onError := opts.OnError
	if onError == "" {
		onError = r.OnError()
	}
	if !ValidOnError(onError) {
		return &backend.ToolResult{
			IsError: true,
			Content: []any{map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: fmt.Sprintf("execute_code: on_error must be %q or %q, not %q", OnErrorThrow, OnErrorReturn, onError),
			}},
		}, nil
	}

	// The tool set this run sees, taken once, before the script is
	// checked: a hot reload while the script runs reaches the next script,
	// not this one.
	view := r.currentView(ctx)

	slot, err := r.acquireSlot(ctx)
	if err != nil {
		r.logger.WarnContext(ctx, "execute_code refused", outcomeError, err)
		return textResult(err.Error()), nil
	}
	defer func() {
		slot.ended()
		answerOf(ctx).whenSent(slot.free)
	}()

	// The script runs in a process of its own (see scriptproc), which ends
	// when the script passes a limit of the run; this server answers its
	// toolmesh.* calls. The process parses and checks the script first, and
	// the run's scan step decides whether it runs.
	run := &codeRun{
		r:      r,
		code:   code,
		view:   view,
		opts:   opts,
		throws: onError == OnErrorThrow,
		failed: map[failedCall]struct{}{},
	}
	proc, err := scriptproc.Start(ctx, jobCode, run.job())
	if err != nil {
		outcome = failedOutcome(ctx)
		if ctx.Err() != nil {
			// The caller's time ran out while the process started: the
			// run ends as any run at the end of its time.
			return nil, stoppedFor(fmt.Errorf("execute_code: %w", ctx.Err()))
		}
		r.logger.ErrorContext(ctx, "execute_code: the script process did not start", outcomeError, err)
		return nil, fmt.Errorf("execute_code: %w", err)
	}
	defer proc.Close()

	// The run's time begins once its process runs.
	timeout := r.timeout
	if timeout <= 0 {
		timeout = codeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run.ctx = ctx
	raw, runErr := proc.Serve(ctx, run.host())

	// fail ends a run that did not complete with err, or with its stop if it
	// had one. goja may have called the function that stopped the run itself,
	// as an iterator or as the toString of the value the script threw, and
	// gone on to another error before the interrupt took effect; the stop is
	// what the caller has to act on.
	fail := func(err error) (*backend.ToolResult, error) {
		outcome = failedOutcome(ctx)
		if stop := run.stoppedRun(); stop != nil {
			err = stop
		}
		return r.errorResult(run.results, nil, run.console), err
	}

	if runErr != nil {
		return r.processEnded(ctx, run, runErr, fail)
	}
	var end codeEnd
	if err := json.Unmarshal(raw, &end); err != nil {
		return fail(fmt.Errorf("execute_code: read how the script ended: %w", err))
	}
	run.console += end.Console
	if end.Refused {
		if run.refusal == nil {
			return fail(errors.New("execute_code: the script was not run"))
		}
		return run.refusal, nil
	}
	if end.Error != "" {
		return fail(errors.New(cutText(end.Error, maxScriptErrorBytes)))
	}
	if len(end.Return) > maxRunResultBytes {
		// Its process does not hand over such a value (see runCodeScript).
		return fail(errors.New("execute_code: the return value is too long"))
	}
	if err := run.stoppedRun(); err != nil {
		return fail(err)
	}

	// The script let a failed call's ToolError pass. Say what that means
	// for the run, since a script written for failures as values stops here
	// for the first time.
	if end.Uncaught != nil {
		outcome = failedOutcome(ctx)
		return r.toolErrorEnd(run.results, run.console, view, opts, uncaughtToolErrorNote, *end.Uncaught, nil)
	}

	var retVal any
	if len(end.Return) > 0 {
		if retVal, err = scriptproc.DecodeValue(end.Return); err != nil {
			return fail(fmt.Errorf("execute_code: read the return value: %w", err))
		}
	}

	// The script ran to its end, but a failed call ended in a promise whose
	// rejection nothing handles: the script neither saw the failure nor got
	// the data. Its result is not what it looks like, so the run counts as
	// failed. What the script returned is listed all the same.
	if end.Unawaited != nil {
		return r.toolErrorEnd(run.results, run.console, view, opts, unawaitedToolErrorNote, *end.Unawaited, retVal)
	}

	// The script ran to completion. With on_error "return" each failed tool
	// call it saw was handed to it as a value, not thrown, so the script may
	// have carried on without the data; count them, once per backend and
	// reason. A failure that was thrown is not among them: the script had
	// to catch it to get here.
	outcome = metrics.ScriptOutcomeOK
	for f := range run.failed {
		r.metrics.RecordSwallowedError(f.backend, f.reason)
	}

	// If we have tool call results, return them in the standard format.
	// Include the JS return value if present. An explicit return value is
	// the script's own projection of the data it fetched — echoing every
	// full tool result next to it would transport the same payload twice
	// and defeat Code Mode's token economy, so successful call entries are
	// compacted to {tool, status, resultBytes} unless the caller asked for
	// the full echo via include_results.
	results := run.results
	if len(results) > 0 {
		if retVal != nil && !opts.IncludeResults {
			results = compactCallResults(results)
		}
		return r.buildResult(results, retVal, run.console), nil
	}

	// No tool calls — if the code returned a value, return it
	if retVal != nil {
		retJSON, err := json.Marshal(retVal)
		if err != nil {
			return nil, fmt.Errorf("execute_code: marshal return value: %w", err)
		}
		return &backend.ToolResult{
			Content: []any{map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: string(retJSON),
			}},
		}, nil
	}

	// No tool calls, no return value
	return textResult("no tool calls found in code"), nil
}

// processEnded is the outcome of a run whose process ended before the
// script did: it passed the memory limit, ran out of stack in a built-in
// function, handed over a value too large, or did not stop at the end of its
// time. A script whose parse ran out of stack is refused as one that does
// not parse.
func (r *CodeRunner) processEnded(ctx context.Context, run *codeRun, runErr error, fail func(error) (*backend.ToolResult, error)) (*backend.ToolResult, error) {
	var exit *scriptproc.ExitError
	if !errors.As(runErr, &exit) {
		r.logger.ErrorContext(ctx, "execute_code: the script process failed", outcomeError, runErr)
		return fail(fmt.Errorf("execute_code: %w", runErr))
	}
	if errors.Is(exit, scriptproc.ErrStopped) && ctx.Err() != nil {
		// The script ran on in a built-in function past the end of its
		// time; the run ends as any run at the end of its time.
		return fail(stoppedFor(fmt.Errorf("execute_code: %w", ctx.Err())))
	}
	r.logger.WarnContext(ctx, "execute_code: the script process ended before the script",
		"reason", exit.Reason.Error(),
		"exitStatus", exit.Status,
		"detail", firstLines(exit.Detail(), 3),
	)
	if !run.scanned && errors.Is(exit, scriptproc.ErrNesting) {
		return textResult("execute_code: the script does not parse: it is nested too deeply"), nil
	}
	return fail(fmt.Errorf("execute_code: %w", exit))
}

// firstLines returns the first n lines of text.
func firstLines(text string, n int) string {
	lines := strings.SplitN(text, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// errCallLimit interrupts a script that makes more tool calls than a run
// may make.
var errCallLimit = fmt.Errorf("exceeded maximum %d tool calls", maxCodeCalls)

// errLookupLimit is the same for calls of discover and describe.
var errLookupLimit = fmt.Errorf("exceeded maximum %d calls of toolmesh.discover and toolmesh.describe", maxCodeLookups)

// maxScriptErrorBytes bounds the text of the error a script ends with, which
// goes to the caller and into the audit trail.
const maxScriptErrorBytes = 16 << 10

// thrownError is a ToolError a run threw: the error object the script got
// and the failure as text.
type thrownError struct {
	obj  *goja.Object
	text string
}

// What a caller is told when a run ends on a ToolError. Each note takes the
// sentence about the listing (see toolErrorEnd) and is followed by the
// failure itself.
const (
	// uncaughtToolErrorNote: the script let the failure pass.
	uncaughtToolErrorNote = "uncaught ToolError. A failed tool call throws, and the script did not catch this failure, so the script ended on it. %s. " +
		"To go on after a failure, catch it per call: try { ... } catch (e) { ... }, where e.code and e.message tell what failed."
	// unawaitedToolErrorNote: the failure was thrown where the script never
	// looked.
	unawaitedToolErrorNote = "unawaited ToolError. A failed tool call ended in a promise whose rejection nothing handled when the script ended " +
		"(a call that was not awaited, or a promise the script made from it and dropped), " +
		"so the script ended without that failure and without the data of the call. %s. " +
		"Await every call (for...of with await, or await Promise.all(...)), and catch the failure of a call the script should survive."
)

// toolErrorEnd is the outcome of a run that ends on a ToolError: the calls
// that were made, and the error for the caller. The caller will run the
// script again, changed, so the results of read calls shrink to their size
// unless it asked for all results: what was read is read again, while the
// answer of a call that may have changed something cannot be had twice.
// The error says what happened, what the listing holds and how to write
// the script; the failure comes last, because a backend chose its text.
// returned is what the script returned when it ran to its end, nil
// otherwise; it is listed after the calls.
func (r *CodeRunner) toolErrorEnd(results []any, console int, view *toolView, opts ExecuteOptions, note, failure string, returned any) (*backend.ToolResult, error) {
	listed := "Every call listed in this result was made, the failed one included"
	if !opts.IncludeResults {
		results = compactReadResults(results, view.isReadTool)
		listed += "; read calls are listed by the size of their result only"
	}
	return r.errorResult(results, returned, console),
		fmt.Errorf("execute_code: "+note+" The failure: %s", listed, failure)
}

// rejectionOf reports whether val is a promise rejected with one of the
// thrown errors, that is, whether the script ended on a ToolError it did
// not catch or threw on, and returns that failure as text.
func rejectionOf(val goja.Value, thrown []thrownError) (string, bool) {
	// A script can end the wrapper early and leave any value, and exporting
	// an object that is no promise runs its getters.
	promise, ok := composite.PromiseOf(val)
	if !ok || promise.State() != goja.PromiseStateRejected {
		return "", false
	}
	return thrownText(promise, thrown)
}

// unawaitedOf reports whether one of the promises nothing handles is
// rejected with one of the thrown errors, and returns that failure as
// text: the one that was thrown first.
func unawaitedOf(unhandled map[*goja.Promise]struct{}, thrown []thrownError) (string, bool) {
	at := len(thrown)
	for promise := range unhandled {
		reason, ok := promise.Result().(*goja.Object)
		if !ok {
			continue
		}
		for i := range thrown[:at] {
			if thrown[i].obj == reason {
				at = i
				break
			}
		}
	}
	if at == len(thrown) {
		return "", false
	}
	return thrown[at].text, true
}

// thrownText returns the text of the thrown error a promise is rejected
// with.
func thrownText(promise *goja.Promise, thrown []thrownError) (string, bool) {
	reason, ok := promise.Result().(*goja.Object)
	if !ok {
		return "", false
	}
	for _, t := range thrown {
		if t.obj == reason {
			return t.text, true
		}
	}
	return "", false
}

// errorResultObject returns the content of an error result when its first
// text block is a JSON object or array, such as the exit code and the
// output of a command that failed, and nil otherwise. A failed call throws
// it as the property result of the ToolError: what the call resolves to
// with on_error "return", for the results a script reads fields of.
func errorResultObject(result *backend.ToolResult) any {
	if result == nil {
		return nil
	}
	for _, item := range result.Content {
		m, ok := item.(map[string]any)
		if !ok || m[contentKeyType] != contentKeyText {
			continue
		}
		text, ok := m[contentKeyText].(string)
		if !ok {
			continue
		}
		var parsed any
		if err := json.Unmarshal([]byte(text), &parsed); err != nil {
			return nil
		}
		switch parsed.(type) {
		case map[string]any, []any:
			return parsed
		}
		return nil
	}
	return nil
}

// toolError completes the failure of a call to the tool cn that a script
// made as toolmesh.<sn>: it names the tool and its backend, and the message
// says which call failed.
func (r *CodeRunner) toolError(sn, cn string, te *toolerr.Error) *toolerr.Error {
	te.Tool = cn
	if r.backends != nil {
		if name, ok := r.backends.ResolveBackendName(cn); ok {
			te.Backend = name
		}
	}
	te.Message = sandboxCallFailed(sn, te.Message)
	return te
}

// sandboxCallFailed is the message of a failed call a script made as
// toolmesh.<name>.
func sandboxCallFailed(name, text string) string {
	return "toolmesh." + name + " failed: " + text
}

// namedTools returns the backend tools of the view a script names as
// members of the toolmesh object, in the order of their first mention.
func (v *toolView) namedTools(code string) []string {
	var tools []string
	seen := make(map[string]bool)
	for _, m := range toolRefPattern.FindAllStringSubmatch(code, -1) {
		for _, name := range m[1:] {
			if name == "" {
				continue
			}
			if canonical, ok := v.nameMap[name]; ok && !seen[canonical] {
				seen[canonical] = true
				tools = append(tools, canonical)
			}
		}
	}
	return tools
}

// hintStop is what a run is interrupted with when one of its calls was
// refused for want of a hint proof: the text the caller gets.
type hintStop struct {
	text string
}

// interruptedRun is the error a run ends with when it was interrupted: the
// text of a hint stop, or the reason the run was interrupted for, such as
// the end of its time.
func interruptedRun(interrupt *goja.InterruptedError) error {
	return stoppedFor(interrupt.Value())
}

// stoppedFor is the error of a run that was stopped for reason: the text of
// a hint stop, or the reason itself, such as the end of the run's time or
// more calls than a run may make.
func stoppedFor(reason any) error {
	if stop, ok := reason.(*hintStop); ok {
		return errors.New(stop.text)
	}
	return fmt.Errorf("execute_code: interrupted: %s", reason)
}

// hintRefused reports whether a result is the refusal of a call that lacked
// a current hint proof, and for which backend.
func hintRefused(result *backend.ToolResult) (string, bool) {
	if result == nil || !result.IsError {
		return "", false
	}
	name, ok := result.Metadata[backend.MetadataKeyHintRequired].(string)
	return name, ok && name != ""
}

// hintStopText is the error a script ends with when one of its calls was
// refused for want of a hint proof: the refusal itself, then what became of
// the calls before it, so that the next run does not repeat a write. cut
// says that the results of read calls were reduced to their size.
func hintStopText(result *backend.ToolResult, ran int, cut bool) string {
	var refusal string
	for _, block := range result.Content {
		if m, ok := block.(map[string]any); ok {
			if text, ok := m[contentKeyText].(string); ok {
				refusal = text
				break
			}
		}
	}
	if ran == 0 {
		return refusal + "\n\nThe script stopped at this call. None of its calls was executed."
	}
	listed := "are listed in this result"
	if cut {
		listed += ", read calls by the size of their result only"
	}
	return refusal + fmt.Sprintf("\n\nThe script stopped at this call. The %d call(s) before it were executed and %s; leave them out of the next run unless they are meant to run again.", ran, listed)
}

// isReadTool reports whether a tool of the view is classified as reading
// only, by its canonical name.
func (v *toolView) isReadTool(toolName string) bool {
	d, ok := v.descBySanitized[sanitizeName(toolName)]
	return ok && d.Access == accessClassRead
}

// visibleMatches runs a BM25 search over the view's tools and keeps the
// descriptors the calling user may execute or get through a kit, preserving
// rank order. The notes name the kits of the latter.
func (r *CodeRunner) visibleMatches(ctx context.Context, view *toolView, query string) ([]backend.ToolDescriptor, grantNotes) {
	results := view.index.Search(ctx, query, 0)
	descs := make([]backend.ToolDescriptor, 0, len(results))
	for _, res := range results {
		if d, ok := view.descBySanitized[res.Doc.Name]; ok {
			descs = append(descs, d)
		}
	}

	uc := userctx.FromContext(ctx)
	if r.executor == nil || uc == nil {
		return descs, nil
	}
	return visibleTools(ctx, r.executor, uc, descs)
}

// visibleTool reports whether the calling user may see the tool and, when
// it may only get it through a kit, which kits cover it.
func (r *CodeRunner) visibleTool(ctx context.Context, d backend.ToolDescriptor) (visible bool, kits []string) {
	uc := userctx.FromContext(ctx)
	if r.executor == nil || uc == nil {
		return true, nil
	}
	shown, notes := visibleTools(ctx, r.executor, uc, []backend.ToolDescriptor{d})
	return len(shown) == 1, notes[d.Name]
}

// backendLabel names the backend that owns a tool for the metrics, resolved
// the way the call is routed rather than by splitting the name.
func (r *CodeRunner) backendLabel(toolName string) string {
	if r.backends != nil {
		if name, ok := r.backends.ResolveBackendName(toolName); ok {
			return name
		}
	}
	return metricsBackendUnknown
}

// initSwallowedErrors creates the swallowed-error series of every backend a
// script can call at zero, the built-in tools included.
func (r *CodeRunner) initSwallowedErrors(tools []backend.ToolDescriptor) {
	if r.metrics == nil {
		return
	}
	seen := make(map[string]struct{}, len(tools))
	names := make([]string, 0, len(tools)+1)
	add := func(name string) {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	for _, t := range tools {
		add(r.backendLabel(t.Name))
	}
	if len(r.metaTools) > 0 {
		add(metricsBackendBuiltin)
	}
	r.metrics.InitSwallowedErrors(names)
}

// failedOutcome classifies a script that did not run to completion: a timeout
// when its wall-clock budget ran out, an error otherwise (a canceled request
// included).
func failedOutcome(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return metrics.ScriptOutcomeTimeout
	}
	return metrics.ScriptOutcomeError
}

// errorResult is the buildResult variant used in error paths: it surfaces
// partial results when at least one tool call ran before the error, and
// returns nil otherwise. Returning nil tells the handler to emit only the
// real error message instead of also surfacing buildResult's misleading
// "no tool calls found in code" placeholder. The placeholder is appropriate
// when the success path lands on an empty results slice (i.e. the code had
// no toolmesh.* calls at all), but in an error path the actual error is
// the message the caller needs to see.
func (r *CodeRunner) errorResult(results []any, returned any, console int) *backend.ToolResult {
	if len(results) == 0 && returned == nil {
		return nil
	}
	return r.buildResult(results, returned, console)
}

// maxRunResultBytes bounds what one execute_code run answers: the return
// value of the script and the calls it lists.
const maxRunResultBytes = 10 << 20

// buildResult marshals collected tool call results into the standard JSON
// format, followed by the return value unless it is nil. What does not fit
// in maxRunResultBytes is listed by its size.
func (r *CodeRunner) buildResult(results []any, returned any, console int) *backend.ToolResult {
	failed := func(text string) *backend.ToolResult {
		return &backend.ToolResult{
			IsError: true,
			Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: text}},
		}
	}
	var last json.RawMessage
	if returned != nil {
		var err error
		if last, err = json.Marshal(map[string]any{resultKeyReturn: returned}); err != nil {
			return failed(fmt.Sprintf("marshal results: %s", err))
		}
	} else if len(results) == 0 {
		return failed("no tool calls found in code")
	}

	entries, room := make([]json.RawMessage, 0, len(results)+1), maxRunResultBytes-len(last)
	for _, entry := range results {
		raw, err := entryWithin(entry, room)
		if err != nil {
			return failed(fmt.Sprintf("marshal results: %s", err))
		}
		room -= len(raw)
		entries = append(entries, raw)
	}
	if last != nil {
		entries = append(entries, last)
	}
	resultJSON, err := json.Marshal(entries)
	if err != nil {
		return failed(fmt.Sprintf("marshal results: %s", err))
	}

	if r.logger.Enabled(context.Background(), slog.LevelDebug) {
		r.logger.Debug("execute_code complete",
			"resultJSON", redactUploadURLs(string(resultJSON)),
			"consoleLines", console,
		)
	}

	return &backend.ToolResult{
		Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: string(resultJSON),
		}},
	}
}

// leftOutResult stands in the entry of a call for a result the run did not
// keep (see codeRun.list).
type leftOutResult struct {
	size   int
	failed bool
}

// callResult returns the size of the result in the entry of a call and
// whether it is one of a failed call; ok is false for an entry without one.
func callResult(entry any) (size int, failed, ok bool) {
	m, _ := entry.(map[string]any)
	switch result := m[resultKeyResult].(type) {
	case *backend.ToolResult:
		if result != nil {
			return contentBytes(result), result.IsError, true
		}
	case leftOutResult:
		return result.size, result.failed, true
	}
	return 0, false, false
}

// entryWithin is the JSON of the entry of a call. One that takes more than
// room has the size of the result in its place, and the arguments of a failed
// call only if they fit then. What is left is short: the name of the tool,
// texts of ToolMesh, and an error text no longer than a ToolError has it.
func entryWithin(entry any, room int) (json.RawMessage, error) {
	size, failed, ok := callResult(entry)
	m, isMap := entry.(map[string]any)
	if _, leftOut := m[resultKeyResult].(leftOutResult); !isMap || !leftOut && size <= room {
		if raw, err := json.Marshal(entry); err != nil || !isMap || len(raw) <= room {
			return raw, err
		}
	}
	short := maps.Clone(m)
	if ok {
		delete(short, resultKeyResult)
		short[resultKeyBytes] = size
		if !failed {
			short[resultKeyStatus] = resultStatusOK
		}
		addNotice(short, fmt.Sprintf("The result is left out: this run answers more than %d MB. Return only what you need of it.", maxRunResultBytes>>20))
	}
	raw, err := json.Marshal(short)
	if err != nil || len(raw) <= room || short[resultKeyParams] == nil {
		return raw, err
	}
	delete(short, resultKeyParams)
	addNotice(short, fmt.Sprintf("The arguments are left out: this run answers more than %d MB.", maxRunResultBytes>>20))
	return json.Marshal(short)
}

// compactCallResults replaces each successful full-result entry with a
// compact {tool, status, resultBytes} summary, where resultBytes measures
// the content payload the entry carried before compaction. Entries holding
// an error — dispatch failures ({tool, error}) and tool-level failures
// (result with IsError) — are kept in full so the caller retains the
// diagnostic message without having to re-run side-effectful calls.
func compactCallResults(results []any) []any {
	compacted := make([]any, len(results))
	for i, entry := range results {
		m, ok := entry.(map[string]any)
		if !ok {
			compacted[i] = entry
			continue
		}
		size, failed, ok := callResult(m)
		if !ok || failed {
			compacted[i] = entry
			continue
		}
		compacted[i] = compactEntry(m, size)
	}
	return compacted
}

// compactEntry is the {tool, status, resultBytes} summary of a successful
// call entry whose result has size bytes.
func compactEntry(m map[string]any, size int) map[string]any {
	compact := map[string]any{
		logKeyTool:      m[logKeyTool],
		resultKeyStatus: resultStatusOK,
		resultKeyBytes:  size,
	}
	// Carry the notice through compaction — it is the one part of the
	// entry the caller cannot recover by re-reading the returned data.
	if notice, ok := m[resultKeyNotice]; ok {
		compact[resultKeyNotice] = notice
	}
	return compact
}

// accessClassRead is the access classification of tools that only read.
const accessClassRead = "read"

// compactReadResults is compactCallResults for the successful calls of read
// tools only. Every other entry is kept in full: failed calls for their
// message, and calls that may have changed something for their answer,
// which the caller cannot get a second time without repeating the change.
func compactReadResults(results []any, isRead func(toolName string) bool) []any {
	compacted := make([]any, len(results))
	for i, entry := range results {
		compacted[i] = entry
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		size, failed, ok := callResult(m)
		if !ok || failed {
			continue
		}
		if name, _ := m[logKeyTool].(string); isRead(name) {
			compacted[i] = compactEntry(m, size)
		}
	}
	return compacted
}

// listedBytes is the size of the texts of a result as JSON strings, and of its
// other content as contentBytes has it.
func listedBytes(tr *backend.ToolResult) int {
	total := contentBytes(tr)
	for _, item := range tr.Content {
		m, _ := item.(map[string]any)
		if text, ok := m[contentKeyText].(string); ok && m[contentKeyType] == contentKeyText {
			total += escapedBytes(text)
		}
	}
	return total
}

// escapedBytes is how much longer json.Marshal makes text.
func escapedBytes(text string) int {
	more := 0
	for i := 0; i < len(text); {
		c, size := utf8.DecodeRuneInString(text[i:])
		i += size
		switch {
		case c == '"', c == '\\', c == '\n', c == '\r', c == '\t', c == '\b', c == '\f':
			more++
		case c < ' ', c == '<', c == '>', c == '&', c == '\u2028', c == '\u2029':
			more += len(`\u0000`) - size
		case c == utf8.RuneError:
			more += len("\ufffd") - size // for a byte that is no UTF-8
		}
	}
	return more
}

// contentBytes measures the serialized size of a result's content blocks:
// text blocks count their text length, other blocks their JSON encoding.
func contentBytes(tr *backend.ToolResult) int {
	total := 0
	for _, item := range tr.Content {
		if m, ok := item.(map[string]any); ok {
			if text, ok := m[contentKeyText].(string); ok && m[contentKeyType] == contentKeyText {
				total += len(text)
				continue
			}
		}
		if b, err := json.Marshal(item); err == nil {
			total += len(b)
		}
	}
	return total
}
