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

// Package metrics exposes ToolMesh runtime counters and latency histograms in
// Prometheus text format. The package owns its own [prometheus.Registry] so
// metric registration cannot collide with other libraries that touch the
// global default registry.
//
// All Registry methods are safe to call on a nil receiver, so callers may
// keep an optional *Registry field without nil-checking at every call site.
package metrics

import (
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// AnyTool is the placeholder used in the "tool" label when per-tool labeling
// is disabled via Options.LabelTool=false. Choosing a sentinel value (rather
// than dropping the label) keeps PromQL queries that group by tool valid in
// either configuration.
const AnyTool = "*"

// UnlistedTool is the "tool" label of a call whose tool name no backend
// lists. The caller chooses that name, and a series is never removed: a
// label of its own for each would let a caller fill the memory of the
// process and the metrics endpoint.
const UnlistedTool = "unlisted"

// Values of the "outcome" label on toolmesh_codemode_scripts_total: how an
// execute_code script ended.
const (
	// ScriptOutcomeOK means the script ran to completion without throwing.
	ScriptOutcomeOK = "ok"
	// ScriptOutcomeError means the script did not run to completion: the
	// static analysis rejected it, it threw an uncaught exception, it
	// exceeded the tool-call budget, or the request was canceled.
	ScriptOutcomeError = "error"
	// ScriptOutcomeTimeout means the script ran out of its wall-clock budget.
	ScriptOutcomeTimeout = "timeout"
)

// Values of the "reason" label on toolmesh_codemode_swallowed_errors_total:
// how a tool call inside an execute_code script failed.
const (
	// SwallowedDispatch means the call produced no result at all, such as a
	// backend request that failed on the network or timed out; the script
	// got an {error, tool} object.
	SwallowedDispatch = "dispatch"
	// SwallowedCoercion means the arguments could not be converted to the
	// tool's declared types; the call did not run and returned undefined.
	// Only tools with a TypeScript definition in the tools directory are
	// coerced, so DADL and MCP backend tools never report it.
	SwallowedCoercion = "coercion"
	// SwallowedToolError means the call returned an error result: the backend
	// reported an error, or authorization or a gate policy refused the call.
	SwallowedToolError = "tool_error"
)

// Values of the labels on toolmesh_mcp_requests_total that are not a method
// or a protocol revision themselves.
const (
	// MCPMethodNotification is the method label of a JSON-RPC notification,
	// whatever it notifies of.
	MCPMethodNotification = "notification"
	// MCPMethodOther is the method label of a request for a method the
	// endpoint does not know.
	MCPMethodOther = "other"
	// MCPProtocolUnspecified is the protocol label of a request of the
	// handshake generation that names no revision, as every initialize does.
	MCPProtocolUnspecified = "unspecified"
	// MCPProtocolRefused is the protocol label of a request that was turned
	// away over its revision or its routing headers.
	MCPProtocolRefused = "refused"
)

// restLatencyBuckets are histogram buckets tuned to typical REST backend
// latencies — finer-grained at the low end where most ToolMesh calls land,
// with a 30 s ceiling that matches the default executor timeout.
var restLatencyBuckets = []float64{0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0}

// Options configures a Registry at construction time.
type Options struct {
	// LabelTool controls whether the "tool" label on tool-call metrics carries
	// the actual tool name (true) or the [AnyTool] placeholder (false). Disable
	// for deployments with many tools where per-tool cardinality is too high.
	LabelTool bool
}

// Registry owns a Prometheus registry and the metric vectors ToolMesh exposes.
type Registry struct {
	reg              *prometheus.Registry
	logins           *prometheus.CounterVec
	toolCalls        *prometheus.CounterVec
	toolCallDuration *prometheus.HistogramVec
	codeScripts      *prometheus.CounterVec
	swallowedErrors  *prometheus.CounterVec
	healthUp         *prometheus.GaugeVec
	healthDegraded   *prometheus.GaugeVec
	authExpiry       *prometheus.GaugeVec
	mcpRequests      *prometheus.CounterVec
	auditFailures    prometheus.Counter
	updateAvailable  *prometheus.GaugeVec
	labelTool        bool
}

// metricsNamespace is the Prometheus namespace prefix for all ToolMesh metrics.
const metricsNamespace = "toolmesh"

// labelBackend is the name of the label that carries the backend name.
const labelBackend = "backend"

// labelResult is the name of the label that carries the result of an event.
const labelResult = "result"

// New constructs a Registry with all ToolMesh metrics pre-registered.
func New(opts Options) *Registry {
	reg := prometheus.NewRegistry()

	logins := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "logins_total",
		Help:      "Authentication events. method=password|oauth_code|oauth_refresh|oauth_bearer|api_key|anonymous, result=success|failure.",
	}, []string{"method", labelResult})

	toolCalls := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "tool_calls_total",
		Help:      "Tool invocations after authentication. result=success|error|denied (denied = blocked by OpenFGA or output gate).",
	}, []string{labelBackend, "tool", labelResult})

	toolCallDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Name:      "tool_call_duration_seconds",
		Help:      "End-to-end tool-call latency, from handler entry to result return.",
		Buckets:   restLatencyBuckets,
	}, []string{labelBackend, "tool"})

	codeScripts := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "codemode_scripts_total",
		Help:      "execute_code scripts by how they ended. outcome=ok|error|timeout (error = rejected by the static analysis, uncaught exception, tool-call budget exceeded or request canceled).",
	}, []string{"outcome"})

	swallowedErrors := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "codemode_swallowed_errors_total",
		Help:      "execute_code scripts that ran to their end although a tool call in them failed and reached them as a value (on_error return), counted once per script, backend and reason. reason=dispatch|coercion|tool_error.",
	}, []string{labelBackend, "reason"})

	healthUp := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "backend_health_up",
		Help:      "1 when the latest health check of a backend (DADL spec 4.6) passed, 0 when it failed. Only backends whose DADL declares a check.",
	}, []string{labelBackend})

	healthDegraded := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "backend_health_degraded",
		Help:      "1 while a backend counts as degraded: its health check failed at least degrade_after times in a row.",
	}, []string{labelBackend})

	authExpiry := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "backend_auth_expiry_timestamp_seconds",
		Help:      "Unix time at which a backend credential expires, from the health check response or backends.yaml auth_expires_at. Absent when unknown.",
	}, []string{labelBackend})

	mcpRequests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "mcp_requests_total",
		Help:      "Authenticated requests of the MCP endpoint by method and by the protocol revision they were served in. protocol is a revision such as 2026-07-28, unspecified (no revision named, as on initialize) or refused (turned away over the revision or the routing headers).",
	}, []string{"method", "protocol"})

	auditFailures := prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Name:      "audit_write_failures_total",
		Help:      "Audit entries a store could not record. The calls were answered all the same; the log names each entry.",
	})

	// A vector without labels: unlike a plain gauge it has no series until it
	// is set, so an unknown state does not read as "up to date".
	updateAvailable := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "update_available",
		Help:      "1 when a newer release of ToolMesh is available, 0 when not, from the latest check that got an answer. Absent before the first one, when TOOLMESH_UPDATE_CHECK is off and in a build that is no release.",
	}, nil)

	reg.MustRegister(auditFailures, logins, toolCalls, toolCallDuration, codeScripts, swallowedErrors, healthUp, healthDegraded, authExpiry, mcpRequests, updateAvailable)

	// Pre-initialize all login label combinations to zero so a fresh scrape
	// returns informative output (HELP/TYPE plus zero counters) before the
	// first authentication event. The set of (method, result) values is
	// closed and small enough that this does not bloat cardinality.
	for _, method := range []string{"password", "oauth_code", "oauth_refresh", "oauth_bearer", "api_key", "anonymous"} {
		for _, result := range []string{"success", "failure"} {
			logins.WithLabelValues(method, result)
		}
	}
	for _, outcome := range []string{ScriptOutcomeOK, ScriptOutcomeError, ScriptOutcomeTimeout} {
		codeScripts.WithLabelValues(outcome)
	}

	return &Registry{
		reg:              reg,
		logins:           logins,
		toolCalls:        toolCalls,
		toolCallDuration: toolCallDuration,
		codeScripts:      codeScripts,
		swallowedErrors:  swallowedErrors,
		healthUp:         healthUp,
		healthDegraded:   healthDegraded,
		authExpiry:       authExpiry,
		mcpRequests:      mcpRequests,
		auditFailures:    auditFailures,
		updateAvailable:  updateAvailable,
		labelTool:        opts.LabelTool,
	}
}

// RecordLogin increments the logins counter for the given method and result.
// Callers should pass one of: "password", "oauth_code", "oauth_refresh",
// "oauth_bearer", "api_key", "anonymous" for method, and "success" or
// "failure" for result.
//
// Safe to call on a nil receiver.
func (r *Registry) RecordLogin(method, result string) {
	if r == nil {
		return
	}
	r.logins.WithLabelValues(method, result).Inc()
}

// RecordToolCall records a single tool invocation: it increments the call
// counter and observes the duration on the latency histogram. The tool label
// is replaced with [AnyTool] if per-tool labeling is disabled.
//
// Safe to call on a nil receiver.
func (r *Registry) RecordToolCall(backendName, toolName, result string, duration time.Duration) {
	if r == nil {
		return
	}
	tool := toolName
	if !r.labelTool {
		tool = AnyTool
	}
	r.toolCalls.WithLabelValues(backendName, tool, result).Inc()
	r.toolCallDuration.WithLabelValues(backendName, tool).Observe(duration.Seconds())
}

// RecordMCPRequest counts one authenticated request of the MCP endpoint.
// method is a method of the endpoint, [MCPMethodNotification] or
// [MCPMethodOther]; protocol is the revision the request was served in,
// [MCPProtocolUnspecified] or [MCPProtocolRefused]. Callers pass values from
// a closed set only, never a value the client chose.
//
// Safe to call on a nil receiver.
func (r *Registry) RecordMCPRequest(method, protocol string) {
	if r == nil {
		return
	}
	r.mcpRequests.WithLabelValues(method, protocol).Inc()
}

// RecordAuditFailure counts an audit entry that could not be recorded.
//
// Safe to call on a nil receiver.
func (r *Registry) RecordAuditFailure() {
	if r == nil {
		return
	}
	r.auditFailures.Inc()
}

// RecordCodeScript counts one execute_code script by how it ended: one of
// [ScriptOutcomeOK], [ScriptOutcomeError] or [ScriptOutcomeTimeout].
//
// Safe to call on a nil receiver.
func (r *Registry) RecordCodeScript(outcome string) {
	if r == nil {
		return
	}
	r.codeScripts.WithLabelValues(outcome).Inc()
}

// RecordSwallowedError counts an execute_code script that ran to completion
// although a tool call of the given backend failed for the given reason
// ([SwallowedDispatch], [SwallowedCoercion] or [SwallowedToolError]). Callers
// record each (backend, reason) pair at most once per script.
//
// Safe to call on a nil receiver.
func (r *Registry) RecordSwallowedError(backendName, reason string) {
	if r == nil {
		return
	}
	r.swallowedErrors.WithLabelValues(backendName, reason).Inc()
}

// InitSwallowedErrors creates the swallowed-error series of every given
// backend at zero, so the counter shows up before the first failure and
// increase() over a range sees that first failure. Creating a series twice
// is a no-op, so callers may pass the backend list again after a reload.
//
// Safe to call on a nil receiver.
func (r *Registry) InitSwallowedErrors(backendNames []string) {
	if r == nil {
		return
	}
	for _, name := range backendNames {
		for _, reason := range []string{SwallowedDispatch, SwallowedCoercion, SwallowedToolError} {
			r.swallowedErrors.WithLabelValues(name, reason)
		}
	}
}

// SetBackendHealth records the latest health check of a backend: whether it
// passed, and whether the backend counts as degraded.
//
// Safe to call on a nil receiver.
func (r *Registry) SetBackendHealth(backendName string, up, degraded bool) {
	if r == nil {
		return
	}
	r.healthUp.WithLabelValues(backendName).Set(boolGauge(up))
	r.healthDegraded.WithLabelValues(backendName).Set(boolGauge(degraded))
}

// SetBackendAuthExpiry records when a backend credential expires. A zero
// time removes the series: the expiry is unknown.
//
// Safe to call on a nil receiver.
func (r *Registry) SetBackendAuthExpiry(backendName string, expires time.Time) {
	if r == nil {
		return
	}
	if expires.IsZero() {
		r.authExpiry.DeleteLabelValues(backendName)
		return
	}
	r.authExpiry.WithLabelValues(backendName).Set(float64(expires.Unix()))
}

// SetUpdateAvailable records whether a newer release of ToolMesh is available.
//
// Safe to call on a nil receiver.
func (r *Registry) SetUpdateAvailable(available bool) {
	if r == nil {
		return
	}
	r.updateAvailable.WithLabelValues().Set(boolGauge(available))
}

// DeleteBackendHealth removes the health series of a backend that is no
// longer monitored, so a removed backend does not linger as failing.
//
// Safe to call on a nil receiver.
func (r *Registry) DeleteBackendHealth(backendName string) {
	if r == nil {
		return
	}
	r.healthUp.DeleteLabelValues(backendName)
	r.healthDegraded.DeleteLabelValues(backendName)
	r.authExpiry.DeleteLabelValues(backendName)
}

// CredentialStoreRuns is implemented by a credential store that fetches its
// values by running something, such as the command store.
type CredentialStoreRuns interface {
	// RunCounts returns the number of successful and failed runs so far.
	RunCounts() (successes, failures uint64)
	// LastSuccess returns the time of the last successful run, zero before it.
	LastSuccess() time.Time
}

// WatchCredentialStore exports the runs of a credential store, read at each
// scrape: toolmesh_credential_store_runs_total{result="success|failure"} and
// toolmesh_credential_store_last_success_timestamp_seconds. Reading the
// store's own counters means runs before this call, such as the first run at
// startup, are counted too. Call it at most once.
//
// Safe to call on a nil receiver.
func (r *Registry) WatchCredentialStore(store CredentialStoreRuns) error {
	if r == nil || store == nil {
		return nil
	}
	const runsHelp = "Runs of the credential store's command by result. result=success|failure (a failure keeps the previous credentials)."
	runs := func(result string, pick func(successes, failures uint64) uint64) prometheus.Collector {
		return prometheus.NewCounterFunc(prometheus.CounterOpts{
			Namespace:   metricsNamespace,
			Name:        "credential_store_runs_total",
			Help:        runsHelp,
			ConstLabels: prometheus.Labels{labelResult: result},
		}, func() float64 {
			return float64(pick(store.RunCounts()))
		})
	}
	lastSuccess := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "credential_store_last_success_timestamp_seconds",
		Help:      "Unix time of the credential store's last successful run, 0 before it.",
	}, func() float64 {
		t := store.LastSuccess()
		if t.IsZero() {
			return 0
		}
		return float64(t.UnixNano()) / float64(time.Second)
	})
	for _, c := range []prometheus.Collector{
		runs("success", func(s, _ uint64) uint64 { return s }),
		runs("failure", func(_, f uint64) uint64 { return f }),
		lastSuccess,
	} {
		if err := r.reg.Register(c); err != nil {
			return fmt.Errorf("register credential store metrics: %w", err)
		}
	}
	return nil
}

// boolGauge maps a bool to a gauge value.
func boolGauge(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Handler returns an http.Handler that serves the metrics in Prometheus text
// format on whatever path it is mounted at (usually "/metrics").
//
// Returns a 404 handler if r is nil.
//
// HandlerOpts.Registry is intentionally left unset so promhttp's own
// instrumentation (promhttp_metric_handler_requests_total etc.) is registered
// against the global default registry rather than ours, keeping our scrape
// output focused on toolmesh_* series.
func (r *Registry) Handler() http.Handler {
	if r == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "metrics disabled", http.StatusNotFound)
		})
	}
	return promhttp.HandlerFor(r.reg, promhttp.HandlerOpts{})
}

// PrometheusRegistry exposes the underlying [prometheus.Registry], primarily
// for tests that need to gather metrics directly with [testutil.ToFloat64].
func (r *Registry) PrometheusRegistry() *prometheus.Registry {
	if r == nil {
		return nil
	}
	return r.reg
}
