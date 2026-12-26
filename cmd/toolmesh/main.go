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

// Command toolmesh starts the ToolMesh MCP server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/debuglog"
	"github.com/DunkelCloud/ToolMesh/internal/diagnostics"
	"github.com/DunkelCloud/ToolMesh/internal/enroll"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
	"github.com/DunkelCloud/ToolMesh/internal/health"
	"github.com/DunkelCloud/ToolMesh/internal/mcp"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/telemetry"
	"github.com/DunkelCloud/ToolMesh/internal/tsdef"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
	"github.com/DunkelCloud/ToolMesh/internal/updatecheck"
	"github.com/DunkelCloud/ToolMesh/internal/version"
	"github.com/redis/go-redis/v9"
)

func main() {
	// A process this binary started to run a script in does that and
	// nothing else: no configuration, no logging, no listener.
	scriptproc.RunWorkerIfAsked()

	// "toolmesh proof" lists, exports and checks the evidence of signed
	// approvals. It needs no configuration and starts no server.
	if len(os.Args) > 1 && os.Args[1] == "proof" {
		os.Exit(runProof(os.Args[2:], os.Stdout, os.Stderr))
	}
	// "toolmesh doctor" describes this installation for a request for help.
	// It looks at the configuration the server uses and starts none. What
	// is logged on the way, such as the messages of a credential command,
	// must not end up between the lines somebody copies from a terminal.
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		os.Exit(runDoctor(os.Args[2:], os.Stdout, os.Stderr))
	}
	// "toolmesh check" checks the configuration a server would start with.
	// It writes nothing and connects no backend; as for doctor, only its
	// report goes to the terminal.
	if len(os.Args) > 1 && os.Args[1] == "check" {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		os.Exit(runCheck(os.Args[2:], os.Stdout, os.Stderr))
	}

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	// Whether ToolMesh ran on the data directory before, decided before
	// anything below writes to it. The embedded authorization engine uses it
	// to tell an upgraded installation from a fresh one.
	priorState := ranBefore(cfg.DataDir)

	// Setup logger
	var logLevel slog.Level
	switch cfg.LogLevel {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		logLevel = slog.LevelInfo
	}

	var baseHandler slog.Handler
	opts := &slog.HandlerOptions{Level: logLevel}
	if cfg.LogFormat == "json" {
		baseHandler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		baseHandler = slog.NewTextHandler(os.Stdout, opts)
	}
	// Wrap with ContextHandler so *Context log calls automatically
	// include trace_id from the request context.
	handler := mcp.NewContextHandler(baseHandler)
	logger := slog.New(handler)
	slog.SetDefault(logger)

	logger.Info("starting ToolMesh",
		"version", version.Version,
		"commit", version.Commit,
		"buildDate", version.BuildDate,
		"port", cfg.Port,
		"transport", cfg.Transport,
	)

	// Scripts (execute_code, composite and unit tools) run in processes of
	// their own, each with this memory limit.
	if err := scriptproc.SetMemoryLimit(int64(cfg.CodeMemoryLimit) << 20); err != nil {
		logger.Error("invalid memory limit of a script run", "error", err)
		os.Exit(1)
	}
	// Whether this server can start its script processes, known now rather
	// than at the first script. Without them every script fails; tools
	// called directly still work, so the server goes on.
	if err := scriptproc.SelfTest(context.Background()); err != nil {
		logger.Error("script processes cannot be started: execute_code, composite and unit tools will fail", "error", errors.Unwrap(err))
	}

	// Apply a soft heap limit to the server process if configured. A soft
	// limit makes the GC reclaim and throttle before the container's memory
	// limit; pair it with a container memory limit (docker-compose
	// mem_limit / GOMEMLIMIT) so an overshoot terminates only a restartable
	// container.
	if v := os.Getenv(softMemoryLimitEnv); v != "" {
		if n, ok := parseSoftMemoryLimit(v); ok {
			debug.SetMemoryLimit(n)
			logger.Info("soft memory limit set", "bytes", n)
		} else {
			logger.Warn("ignoring invalid "+softMemoryLimitEnv, "value", v)
		}
	}

	// Per-backend debug file logging
	debugBackends := cfg.DebugBackendsList()
	var debugFile *os.File
	var debugSet map[string]bool

	if len(debugBackends) > 0 && cfg.DebugFile != "" {
		var dfErr error
		debugFile, dfErr = debuglog.OpenDebugFile(cfg.DebugFile)
		if dfErr != nil {
			logger.Error("failed to open debug file, continuing without debug logging",
				"path", cfg.DebugFile, "error", dfErr)
		} else {
			defer func() { _ = debugFile.Close() }()
			debugSet = make(map[string]bool, len(debugBackends))
			for _, name := range debugBackends {
				debugSet[name] = true
			}
			logger.Info("debug file logging enabled",
				"file", cfg.DebugFile,
				"backends", debugBackends,
			)

			// Write startup banner to debug file
			dfLogger := slog.New(slog.NewJSONHandler(debugFile, &slog.HandlerOptions{Level: slog.LevelDebug}))
			dfLogger.Info("starting ToolMesh",
				"version", version.Version,
				"commit", version.Commit,
				"buildDate", version.BuildDate,
				"port", cfg.Port,
				"transport", cfg.Transport,
				"debugBackends", debugBackends,
			)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initialize credential store via registry. A store that fetches its
	// values (command) runs its first fetch here; when that fails, ToolMesh
	// does not start and the restart policy tries again.
	credStore, applied, err := openCredentialStore(cfg)
	if err != nil {
		logger.Error("failed to create credential store", "type", cfg.CredentialStore, "error", err)
		os.Exit(1) //nolint:gocritic // intentional in main
	}
	logger.Info("credential store initialized", "type", cfg.CredentialStore)
	if len(applied) > 0 {
		logger.Info("settings taken from the credential store", "names", applied)
	}
	if r, ok := credStore.(credentials.Refresher); ok {
		go r.Run(ctx)
	}

	// Credentials that users store for themselves (user_credentials in
	// backends.yaml) live in a store of their own, encrypted with the
	// operator's key. Without the key the store and the credentials page
	// are off, and a backend that declares user credentials is refused.
	users, err := newUserCredentialSetup(cfg, logger)
	if err != nil {
		logger.Error("failed to open the user credential store", "error", err)
		os.Exit(1)
	}

	// Load TypeScript tool definitions (canonical source)
	toolDefs, err := tsdef.LoadDir(cfg.ToolsDir)
	if err != nil {
		logger.Error("failed to load tool definitions", "dir", cfg.ToolsDir, "error", err)
		os.Exit(1)
	}
	rawTS, _ := tsdef.LoadRawTS(cfg.ToolsDir)

	// Create echo backend — use TS definitions if available, else fallback
	echoBackend := newEchoBackend(toolDefs)
	if len(toolDefs) > 0 {
		logger.Info("loaded tool definitions from TypeScript", "count", len(toolDefs), "dir", cfg.ToolsDir)
	} else {
		logger.Info("using fallback tool definitions (no .ts files found)")
	}

	// Create type coercer for LLM tolerance
	coercer := tsdef.NewCoercer(toolDefs, logger)

	// Initialize the file broker's blob store, which also holds binary API
	// responses. Nil when the broker is switched off.
	blobStore, err := newBlobStore(cfg, logger)
	if err != nil {
		logger.Error("failed to create blob store", "error", err)
		os.Exit(1)
	}

	// Remember how the latest calls ended, for toolmesh doctor and for the
	// pointer to help with the setup of a backend that never worked.
	calls := diagnostics.NewRecorder(cfg.DataDir, telemetry.HasState(cfg.DataDir), logger)

	// Initialize telemetry collector
	tc := telemetry.New(cfg.DataDir, version.Version, logger)

	// Initialize Prometheus metrics registry (nil when disabled — all record
	// calls are no-ops on a nil receiver). Created before the backends so the
	// health monitor and the executor can record per-backend metrics.
	var metricsReg *metrics.Registry
	if cfg.MetricsEnabled {
		metricsReg = metrics.New(metrics.Options{LabelTool: cfg.MetricsLabelTool})
	}
	if runs, ok := credStore.(metrics.CredentialStoreRuns); ok {
		if err := metricsReg.WatchCredentialStore(runs); err != nil {
			logger.Error("failed to export credential store metrics", "error", err)
		}
	}

	// Build backends from backends.yaml (MCP + REST via DADL)
	bldCfg := &buildBackendsConfig{
		cfg:         cfg,
		credStore:   credStore,
		blobStore:   blobStore,
		tc:          tc,
		logger:      logger,
		baseHandler: baseHandler,
		debugFile:   debugFile,
		debugSet:    debugSet,
		owners:      dadl.NewCredentialOwners(),
		users:       users,
	}
	res, err := buildBackends(ctx, bldCfg)
	if err != nil {
		logger.Error("failed to build backends", "error", err)
		os.Exit(1)
	}
	logBackendsNotLoaded(logger, res.notLoaded)

	// Health checks declared by the DADLs (spec §4.6): each runs once now,
	// in the background, and is polled where backends.yaml asks for it.
	healthMonitor := health.NewMonitor(logger, metricsReg)
	defer healthMonitor.Stop()
	healthMonitor.Replace(ctx, res.healthTargets)

	// Compose all backends: built-in echo + external MCP + REST
	compositeBackend := backend.NewCompositeBackend(res.named)
	compositeBackend.SetLogger(logger)
	compositeBackend.AddNamed(echoBackendName, echoBackend)
	for _, p := range res.passthroughs {
		compositeBackend.AddPassthrough(p)
	}
	// The backends that take credentials from their users, for the
	// credentials page; replaced on every reload.
	userBackends := &userBackendRegistry{}
	userBackends.set(res.named)
	warnUnusedUserValues(ctx, users, userBackends, logger)
	tc.SetMCPServerCount(res.mcpAdapter.BackendCount())

	// Load unit-backends. Each unit appears in the composite under its own
	// name and is indistinguishable from any other backend for authz,
	// audit and gate purposes. Failed units are logged and skipped.
	units, unitAdapters := loadUnits(ctx, cfg.UnitsDir, cfg.DADLDir, credStore, bldCfg.owners, blobStore, compositeBackend, logger)
	defer func() {
		for _, a := range unitAdapters {
			a.Close()
		}
	}()

	// Watch backends.yaml for changes and hot-reload. The reloader keeps
	// the echo backend and the units, which backends.yaml does not describe.
	// It owns the MCP adapter: each reload closes the one it replaces, and
	// close ends the one in use at shutdown.
	reloader := &backendsReloader{
		build:        func(ctx context.Context) (*backendsResult, error) { return buildBackends(ctx, bldCfg) },
		composite:    compositeBackend,
		echo:         echoBackend,
		units:        units,
		userBackends: userBackends,
		health:       healthMonitor,
		applied: func(ctx context.Context, res *backendsResult) {
			warnUnusedUserValues(ctx, users, userBackends, logger)
			tc.SetMCPServerCount(res.mcpAdapter.BackendCount())
		},
		adapter: res.mcpAdapter,
	}
	defer reloader.close()
	go watchBackendsConfig(ctx, cfg.BackendsConfigPath, 5*time.Second, func() {
		logger.Info("backends.yaml changed, reloading backends")
		notLoaded, reloadErr := reloader.reload(ctx)
		logBackendsReload(logger, notLoaded, len(units), reloadErr)
	})

	// One bound for every bcrypt comparison in the process: password logins
	// and API keys that are only known by their bcrypt hash share it.
	compareLimiter := auth.NewCompareLimiter(cfg.BcryptMaxConcurrent)
	logger.Info("bcrypt comparisons bounded", "maxConcurrent", compareLimiter.Capacity())

	// Load user identity configs. Each file is read once and its store built
	// from those bytes; the reloader started below compares with them.
	usersFile, userStore, err := loadUsersFile(cfg.UsersConfigPath, compareLimiter)
	if err != nil {
		logger.Error("failed to load users config", "error", err)
		os.Exit(1)
	}
	if userStore != nil {
		logger.Info("loaded users config", "path", cfg.UsersConfigPath, "users", userStore.Count())
		logUsersLoaded(logger, cfg.UsersConfigPath, userStore)
	}

	keysFile, apiKeyStore, err := loadAPIKeysFile(cfg.APIKeysConfigPath, compareLimiter)
	if err != nil {
		logger.Error("failed to load apikeys config", "error", err)
		os.Exit(1)
	}
	if apiKeyStore != nil {
		keys := apiKeyStore.Summary()
		logger.Info("loaded apikeys config", "path", cfg.APIKeysConfigPath, "sha256", keys.Indexed, "bcryptOnly", keys.BcryptOnly)
		logAPIKeysLoaded(logger, cfg.APIKeysConfigPath, apiKeyStore)
	}

	// Initialize authorization (TOOLMESH_AUTHZ_MODE). The disabled case
	// (authorizer == nil) is reported by the consolidated security-posture
	// summary emitted just before the server starts listening.
	// The default preset and the approver check go by the users.yaml and
	// apikeys.yaml just loaded, not by a second read of the files, which may
	// have changed in between: the reloader compares with what was loaded.
	authzEngine, err := setupAuthzInForce(ctx, cfg, priorState, func() (bool, map[string]string) {
		return userStore != nil || apiKeyStore != nil, apiKeyStore.SHA256Sums()
	}, logger)
	if err != nil {
		logger.Error("failed to initialize authorization", "mode", cfg.AuthzMode, "error", err)
		os.Exit(1)
	}
	defer authzEngine.close()
	if authzEngine.embedded != nil {
		startAuthzConfigWatch(ctx, authzEngine.applier, 5*time.Second)
	}

	// Initialize gate pipeline via registry
	gateNames := strings.Split(cfg.GateEvaluators, ",")
	evaluators := make([]gate.Evaluator, 0, len(gateNames))
	for _, name := range gateNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		evConfig := map[string]string{"policies_dir": cfg.PoliciesDir}
		ev, err := gate.NewEvaluator(name, evConfig)
		if err != nil {
			logger.Error("failed to create gate evaluator", "name", name, "error", err)
			os.Exit(1)
		}
		evaluators = append(evaluators, ev)
		logger.Info("gate evaluator initialized", "name", name)
	}
	gatePipeline := gate.NewPipeline(evaluators)

	// Cross-check loaded policies against the registered tool names: a
	// policy that branches on a tool name that does not exist is a silent
	// no-op (see PR #72). Runs in the background because listing tools may
	// call upstream MCP servers; findings are warnings only.
	go warnUnknownPolicyToolRefs(ctx, compositeBackend, gatePipeline, logger)

	// Initialize audit store
	auditStore, err := audit.New(cfg.AuditStore, map[string]string{
		"data_dir":       cfg.DataDir,
		"retention_days": strconv.Itoa(cfg.AuditRetentionDays),
	})
	if err != nil {
		logger.Error("failed to create audit store", "type", cfg.AuditStore, "error", err)
		os.Exit(1)
	}
	auditStore = audit.CountFailures(auditStore, metricsReg.RecordAuditFailure)
	logger.Info("audit store initialized", "type", cfg.AuditStore)
	if authzEngine.authorizer == nil {
		recordAuthzDisabled(ctx, auditStore, cfg, logger)
	}

	// Initialize executor
	execTimeout := time.Duration(cfg.ExecTimeout) * time.Second
	exec := executor.New(authzEngine.authorizer, credStore, compositeBackend, gatePipeline, auditStore, execTimeout, logger, tc, metricsReg)
	if cfg.AuditPolicySnapshots {
		exec.RecordPolicySnapshots()
	}

	exec.SetCallWatcher(calls)

	// Authorize composite child api.* calls with the same authz + pre-gate as a
	// direct tool call. Wired here because the guard (the executor) is built
	// after the backends.
	compositeBackend.SetChildGuard(exec)

	// Initialize token store for auth state.
	// The file-based store always runs for persistence across restarts.
	// When Redis is available, a hybrid store writes to both and reads
	// from Redis with file-based fallback.
	fileStore, err := auth.NewFileTokenStore(cfg.DataDir)
	if err != nil {
		logger.Error("failed to create file token store", "error", err)
		os.Exit(1) //nolint:gocritic // intentional in main
	}
	go fileStore.Cleanup(ctx)
	logger.Info("file-based token store initialized", "dataDir", cfg.DataDir)

	var tokenStore auth.TokenStore = fileStore
	var rateLimiter *auth.DCRRateLimiter
	// The client of the Redis to share limits through: one that answers, or
	// one that REDIS_URL names. While it does not answer, each limiter
	// counts in process memory.
	var redisClient *redis.Client
	redisReached := false

	if cfg.RedisURL != "" && cfg.RedisURL != "none" {
		redisOpts, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			logger.Warn(redisURLUnusable, "error", redisURLError(err))
		} else {
			rdb := redis.NewClient(redisOpts)
			defer func() { _ = rdb.Close() }()

			hybrid := auth.NewHybridTokenStore(auth.NewRedisTokenStore(rdb), fileStore)
			tokenStore = hybrid
			if err := rdb.Ping(ctx).Err(); err != nil {
				logger.Warn("Redis not reachable, using the file-based token store until it is", "error", err)
				hybrid.AwaitPrimary(cfg.RedisNamed())
			} else {
				logger.Info("Redis connected, using hybrid token store")
				redisReached = true
				hybrid.WarmUp(ctx)
			}
			go hybrid.Run(ctx, func(ctx context.Context) error { return rdb.Ping(ctx).Err() })
			if redisReached || cfg.RedisNamed() {
				redisClient = rdb
				rateLimiter = auth.NewDCRRateLimiter(rdb)
			}
		}
	}
	if rateLimiter == nil {
		rateLimiter = auth.NewLocalDCRRateLimiter()
		logger.Info("dynamic client registration (/register) is rate-limited per process: no Redis to share the limit across replicas")
	}

	callerClasses, err := config.LoadCallerClasses(cfg.CallerClassesConfigPath)
	if err != nil {
		logger.Error("failed to load caller-classes config", "error", err)
		os.Exit(1)
	}
	if callerClasses != nil {
		logger.Info("loaded caller-classes config", "path", cfg.CallerClassesConfigPath)
	}

	// X-Forwarded-For is honored only from these networks (client address
	// for the login throttle, registration limit and logs).
	auth.SetTrustedProxies(cfg.TrustedProxies)
	if cfg.TrustedProxies == nil {
		logger.Info("X-Forwarded-For honored from loopback only (default); a reverse proxy elsewhere needs TOOLMESH_TRUSTED_PROXIES")
	} else {
		proxies := make([]string, 0, len(cfg.TrustedProxies))
		for _, p := range cfg.TrustedProxies {
			proxies = append(proxies, p.String())
		}
		logger.Info("X-Forwarded-For honored from configured proxies", "trusted_proxies", proxies)
	}

	// Initialize MCP handler and server
	mcpHandler := mcp.NewHandler(exec, compositeBackend, coercer, rawTS, metricsReg, logger, cfg.DebugTools)
	mcpHandler.SetCodeTimeout(time.Duration(cfg.CodeTimeout) * time.Second)
	mcpHandler.SetCodeMaxConcurrent(cfg.CodeMaxConcurrent)
	if err := mcpHandler.SetCodeOnError(cfg.CodeOnError); err != nil {
		logger.Error("failed to apply TOOLMESH_CODE_ON_ERROR", "error", err)
		os.Exit(1)
	}
	if cfg.CodeOnError == config.CodeOnErrorReturn {
		logger.Info("execute_code hands a failed tool call to the script as a value (TOOLMESH_CODE_ON_ERROR=return); a script that does not check its results carries on without the data")
	}
	if err := mcpHandler.SetAccessAnnotations(cfg.AccessAnnotations); err != nil {
		logger.Error("failed to apply TOOLMESH_ACCESS_ANNOTATIONS", "error", err)
		os.Exit(1)
	}
	if len(cfg.AccessAnnotations) > 0 {
		logger.Info("tools under expose_tools get the hints set per access class in TOOLMESH_ACCESS_ANNOTATIONS", "access_annotations", cfg.AccessAnnotations)
	}
	uploadLimits := blob.DefaultUploadLimits()
	uploadLimits.MaxBytes = cfg.FileBrokerMaxFileBytes
	mcpHandler.SetBlobStore(blobStore, uploadLimits)
	mcpServer := mcp.NewServer(mcpHandler, cfg, logger, tokenStore, userStore, apiKeyStore, rateLimiter, callerClasses, metricsReg)
	mcpServer.SetBlobStore(blobStore, uploadLimits)
	mcpServer.SetHealthReporter(healthMonitor)

	// From here on the authorization policy follows the users.yaml and
	// apikeys.yaml the server has in force, not the files on disk: a file
	// that was removed keeps its store in force until the next start.
	if authzEngine.applier != nil {
		authzEngine.applier.setInForce(func() (bool, map[string]string) {
			keys := mcpServer.APIKeyStore()
			return mcpServer.UserStore() != nil || keys != nil, keys.SHA256Sums()
		})
	}
	// An approver's key never connects as an MCP caller, also when an
	// apikeys.yaml entry known only by its bcrypt hash holds it.
	if emb := authzEngine.embedded; emb != nil {
		mcpServer.SetApproverKeyCheck(approverKeyCheck(emb))
	}

	// Changes to users.yaml and apikeys.yaml take effect without a restart.
	authReload := newAuthReloader(cfg, mcpServer, usersFile, keysFile, logger)
	authReload.limiter = compareLimiter
	authReload.authz = authzEngine.applier
	authReload.audit = auditStore
	if users != nil {
		authReload.usersApplied = func() { warnOrphanedAccounts(users, mcpServer, logger) }
	}
	go authReload.run(ctx, authReloadInterval)

	// What the operator tells the models: the instructions and the skills.
	go startGuidance(guidanceSource(cfg), mcpServer, logger).run(ctx, guidanceReloadInterval)

	// Kit grants (embedded authorization only, where kits exist): requests
	// and grants live in Redis when there is one, so that they survive a
	// restart and are shared between instances, otherwise in process memory.
	var grantService *grants.Service
	if authzEngine.embedded != nil {
		grantStore, grantStoreName := newGrantStore(ctx, cfg, redisClient, redisReached, logger)
		// Refused signatures on the approval page are counted like failed
		// logins, in a namespace of their own and shared through Redis.
		var approvalThrottle *auth.LoginThrottle
		if redisClient != nil {
			approvalThrottle = auth.NewLoginThrottle(grants.ApprovalThrottleConfig, redisClient, logger)
		}
		// Links to the approval page need the address approvers reach this
		// ToolMesh at; the placeholder issuer is no such address.
		publicURL := ""
		if !cfg.IssuerIsPlaceholder() {
			publicURL = strings.TrimRight(cfg.Issuer, "/")
		}
		grantService = grants.New(grants.Options{
			Store:     grantStore,
			Kits:      authzEngine.embedded,
			Approvers: authzEngine.embedded,
			Audit:     auditStore,
			Logger:    logger,
			PublicURL: publicURL,
			Throttle:  approvalThrottle,
			Recorder:  startGrantAnchoring(ctx, cfg, auditStore, logger),
		})
		exec.SetKitHolder(grantService)
		mcpHandler.SetGrants(grantService)
		logger.Info("kit grants configured", "store", grantStoreName, "api", grants.PathPrefix,
			"approvalPage", grants.ApprovePathPrefix+"/", "approvalLinks", publicURL != "")
	}

	// Failed-login limits for the password login. NewServer counts in process
	// memory; with Redis the counters are shared, so the limits hold across
	// replicas and survive a restart.
	loginCounters := "process-local"
	if redisClient != nil {
		mcpServer.UseRedisLoginThrottle(redisClient)
		loginCounters = "redis"
	}
	logger.Info("login throttling configured",
		"counters", loginCounters,
		"maxFailuresPerUserIP", cfg.LoginMaxFailuresPerUserIP,
		"maxFailuresPerUser", cfg.LoginMaxFailuresPerUser,
		"maxFailuresPerIP", cfg.LoginMaxFailuresPerIP,
		"windowSeconds", cfg.LoginFailureWindow)

	// An OAuth client may name itself by the URL of its metadata document,
	// which the authorization endpoint then fetches. The log says once what
	// this instance fetches, because the fetch is something a visitor
	// causes, not the operator.
	switch {
	case !cfg.CIMDEnabled:
		logger.Info("client ID metadata documents are off, OAuth clients register at /register; TOOLMESH_CIMD_ENABLED=true accepts them")
	case len(cfg.CIMDHosts) == 0:
		logger.Info("client ID metadata documents are fetched from any public https host; TOOLMESH_CIMD_HOSTS names the hosts")
	default:
		logger.Info("client ID metadata documents are fetched from the listed hosts only", "hosts", cfg.CIMDHosts)
	}

	httpMux := http.NewServeMux()
	// SetupRoutes registers /blobs/ (GET/HEAD capability-based, DELETE
	// authenticated) and /files/upload when a blob store is configured.
	mcpServer.SetupRoutes(httpMux)
	if grantService != nil {
		// The approver API. It takes approver keys only, never the
		// credentials MCP callers connect with.
		approverAPI := grantService.Handler()
		httpMux.Handle(grants.PathPrefix, approverAPI)
		httpMux.Handle(grants.PathPrefix+"/", approverAPI)
		// The approval page. It takes no credential: approving on it takes
		// a signature by the key of an approver's address.
		httpMux.Handle(grants.ApprovePathPrefix+"/", grantService.ApprovalHandler())
	}

	// The credentials page, where users store the credentials of their own
	// accounts. It exists with the user credential store only, and is
	// served on the main listener or, when configured, on one of its own.
	var credentialsSrv *credentialsListener
	if users != nil {
		page, err := newCredentialsPage(cfg, users, userBackends, mcpServer, exec, auditStore, logger)
		if err != nil {
			logger.Error("failed to set up the credentials page", "error", err)
			os.Exit(1)
		}
		credentialsSrv, err = serveCredentialsPage(ctx, cfg, httpMux, page, logger)
		if err != nil {
			logger.Error("failed to start the listener of the credentials page", "error", err)
			os.Exit(1)
		}
		logger.Info("credentials page configured", "path", enroll.Path, "listener", credentialsSrv.describe(), "passwordLogin", mcpServer.PasswordLoginEnabled(), "link", users.enrollURL)
		if credentialsPageSharesHost(cfg) {
			logger.Warn(credentialsPageShared,
				"page", cfg.CredentialsURL, "issuer", cfg.Issuer)
		}
		warnOrphanedAccounts(users, mcpServer, logger)
	} else if cfg.CredentialsBind != "" {
		logger.Warn(credentialsBindUnused)
	}

	// Wrap with middleware: panic recovery (outermost) → security headers → request logging.
	httpHandler := mcp.PanicRecovery(logger)(mcp.SecurityHeaders(mcp.RequestLogging(logger)(httpMux)))

	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      httpHandler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
		// No client of ToolMesh comes near it: a bearer token, a cookie and
		// the headers proxies add take a few KiB.
		MaxHeaderBytes: 64 << 10,
	}
	cancelCalls := cancelRequests(srv)
	defer cancelCalls()

	// TLS on the main listener is optional. Without a certificate it speaks
	// plain http, as behind a reverse proxy that ends TLS. With one, from
	// files or from an ACME certificate authority, it serves https itself,
	// and a plain http listener can stand next to it that redirects there.
	srvTLS, err := newMainTLS(cfg, logger)
	if err != nil {
		logger.Error("failed to set up TLS for the main listener", "error", err)
		os.Exit(1)
	}
	redirectSrv, err := serveHTTPRedirect(ctx, cfg, srvTLS, logger)
	if err != nil {
		logger.Error("failed to start the http redirect listener", "error", err)
		os.Exit(1)
	}

	// Metrics endpoint runs on a separate listener so a Prometheus scraper does
	// not need to traverse the public auth-protected MCP port.
	var metricsSrv *http.Server
	if metricsReg != nil {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", metricsReg.Handler())
		metricsSrv = &http.Server{
			Addr:         cfg.MetricsBind,
			Handler:      metricsMux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
			IdleTimeout:  60 * time.Second,
		}
		go func() {
			logger.Info("ToolMesh metrics endpoint listening", "addr", metricsSrv.Addr, "path", "/metrics")
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("metrics server error", "error", err)
			}
		}()
	}

	// Start telemetry send loop (persists counters on ctx cancellation)
	go tc.Run(ctx)
	go calls.Run(ctx)
	if cfg.UpdateCheck {
		go updatecheck.New(version.Version).Run(ctx, metricsReg, logger)
	}

	// Graceful shutdown. drained is closed when the calls in flight are done
	// or their time is up.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		logger.Info("shutting down")
		cancel()

		shutdownServer(srv, cancelCalls, shutdownGrace, shutdownCancelGrace, logger)

		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutdownCancel()
		if metricsSrv != nil {
			if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
				logger.Error("metrics server shutdown error", "error", err)
			}
		}
		if err := redirectSrv.shutdown(shutdownCtx); err != nil {
			logger.Error("http redirect listener shutdown error", "error", err)
		}
	}()

	// Consolidated security-posture summary: one place that reports every
	// relaxed control (auth, authz, CORS, metrics exposure, debug tools, login
	// throttling) with a remediation hint. Logged at WARN in the production posture, or at INFO
	// when TOOLMESH_DEV=true. authConfigured says whether any credential is
	// configured; without one the MCP server rejects every request.
	authConfigured := cfg.AuthPassword != "" || cfg.APIKey != "" || userStore != nil || apiKeyStore != nil
	logSecurityPosture(cfg, authConfigured, authzEngine.openToEveryone(), res.refused, logger)
	if authConfigured && cfg.IssuerIsPlaceholder() {
		logger.Warn(issuerPlaceholder,
			"issuer", cfg.Issuer)
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", srv.Addr)
	if err != nil {
		logger.Error("http server error", "error", err)
		os.Exit(1)
	}
	logger.Info("ToolMesh MCP server listening", "addr", srv.Addr, "tls", srvTLS.mode)
	logger.Info("help with the setup: the report shows the state of this installation without secrets, the link opens a prefilled request on GitHub",
		"report", diagnostics.DoctorHint, "setupHelp", diagnostics.SetupHelpURL(""))
	if err := srvTLS.serve(ctx, srv, ln, logger); !errors.Is(err, http.ErrServerClosed) {
		logger.Error("http server error", "error", err)
		os.Exit(1)
	}

	// The page's own listener is stopped here and not next to the others:
	// ListenAndServe returns as soon as the shutdown begins, and the process
	// would end before a form in flight is done. Storing an account ends
	// with its check and its audit entry, so the listener gets the time.
	pageCtx, pageCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := credentialsSrv.shutdown(pageCtx); err != nil {
		logger.Error("credentials page listener shutdown error", "error", err)
	}
	pageCancel()
	// Calls in flight get their time as well, see shutdownServer.
	<-drained
	calls.Save()

	logger.Info("ToolMesh stopped")
}

// issuerPlaceholder is the warning about a TOOLMESH_ISSUER nobody set.
const issuerPlaceholder = "TOOLMESH_ISSUER is still the placeholder from .env.example: the OAuth metadata, the 401 challenge of /mcp and file-broker URLs name that host instead of this instance, so clients that are not given a credential up front cannot sign in. Set it to the public URL clients use"

// openCredentialStore opens the credential store the configuration names. A
// store that keeps its values outside the environment also supplies
// ToolMesh's own secrets, once at startup: cfg then has them, and applied
// lists their names.
func openCredentialStore(cfg *config.Config) (store credentials.CredentialStore, applied []string, err error) {
	store, err = credentials.New(cfg.CredentialStore, cfg.CredentialStoreConfig())
	if err != nil {
		return nil, nil, err
	}
	if src, ok := store.(credentials.KeyLookup); ok {
		applied = cfg.ApplySecrets(src.LookupKey)
	}
	return store, applied, nil
}

// softMemoryLimitEnv sets the soft heap limit of the server process.
const softMemoryLimitEnv = "TOOLMESH_MEM_LIMIT_BYTES"

// parseSoftMemoryLimit reads the value of softMemoryLimitEnv.
func parseSoftMemoryLimit(v string) (n int64, ok bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n > 0
}

// scopingNotImplemented is the warning about a DADL with a scoping strategy
// ToolMesh does not have.
const scopingNotImplemented = "scoping strategy not yet implemented, exposing all tools"

// echoBackendName is the name of the backend that is always there.
const echoBackendName = "echo"

// newEchoBackend creates the built-in backend with the tools defined in
// TypeScript, or with its own when there are none.
func newEchoBackend(toolDefs []tsdef.ToolDef) backend.ToolBackend {
	if len(toolDefs) == 0 {
		return backend.NewEchoBackend()
	}
	descs := make([]backend.ToolDescriptor, 0, len(toolDefs))
	for _, td := range toolDefs {
		descs = append(descs, td.ToToolDescriptor("builtin:echo"))
	}
	return backend.NewEchoBackendWithDefs(descs)
}

// newBlobStore creates the blob store of the file broker with the configured
// quota, or returns nil when TOOLMESH_FILE_BROKER_ENABLED=false. Without a
// store, upload_file is not offered, /files/upload and /blobs/ answer 404,
// and binary API responses are refused with an error.
func newBlobStore(cfg *config.Config, logger *slog.Logger) (*blob.Store, error) {
	if !cfg.FileBrokerEnabled {
		logger.Info("file broker disabled (TOOLMESH_FILE_BROKER_ENABLED=false): no upload_file, /files/upload or /blobs/, and binary API responses cannot be returned")
		return nil, nil
	}
	baseURL := strings.TrimRight(cfg.Issuer, "/")
	dir := filepath.Join(cfg.DataDir, "blobs")
	store, err := blob.NewStore(dir, baseURL, logger)
	if err != nil {
		return nil, err
	}
	store.SetQuota(blob.Quota{
		MaxTotalBytes:   cfg.FileBrokerMaxTotalBytes,
		MaxBytesPerUser: cfg.FileBrokerMaxBytesPerUser,
	})
	logger.Info("blob store initialized", "dir", dir, "base_url", baseURL,
		"maxTotalBytes", cfg.FileBrokerMaxTotalBytes,
		"maxBytesPerUser", cfg.FileBrokerMaxBytesPerUser,
		"maxFileBytes", cfg.FileBrokerMaxFileBytes)
	return store, nil
}

// buildBackendsConfig holds the dependencies needed by buildBackends.
// Grouped into a struct to keep the signature manageable and reusable
// from both startup and the hot-reload callback.
type buildBackendsConfig struct {
	cfg         *config.Config
	credStore   credentials.CredentialStore
	blobStore   *blob.Store
	tc          *telemetry.Collector
	logger      *slog.Logger
	baseHandler slog.Handler
	debugFile   *os.File
	debugSet    map[string]bool
	// owners divides the credential names among all configured entries;
	// buildBackends updates it from the configuration on every (re)load,
	// and every REST backend, units included, is bound with it.
	owners *dadl.CredentialOwners
	// users is the store for credentials of users and the address of the
	// credentials page; nil when TOOLMESH_USER_CREDENTIALS_KEY is not set.
	users *userCredentialSetup
}

// backendsResult holds the output of buildBackends — the named backend map,
// passthrough backends, the MCPAdapter (for lifecycle management), and the
// backends whose declared health check the monitor watches.
type backendsResult struct {
	named         map[string]backend.ToolBackend
	passthroughs  []backend.ToolBackend
	mcpAdapter    *backend.MCPAdapter
	healthTargets []health.Target
	// refused names the REST backends not loaded because of the
	// credential and host binding.
	refused []string
	// notLoaded names, in the order of backends.yaml, every entry the
	// build left out, the refused ones included (see notLoadedEntries).
	notLoaded []string
}

// buildBackends creates all MCP, REST and SSH backends from backends.yaml,
// DADL files and command files. This function is called at startup and on hot-reload. It returns the
// named map and passthroughs ready for CompositeBackend.Swap().
func buildBackends(ctx context.Context, bc *buildBackendsConfig) (*backendsResult, error) {
	// Initialize MCPAdapter (external MCP backends)
	mcpLogger := bc.logger
	if bc.debugFile != nil && bc.debugSet != nil {
		filtered := debuglog.NewFilteredTeeHandler(bc.baseHandler, bc.debugFile, bc.debugSet)
		mcpLogger = slog.New(mcp.NewContextHandler(filtered))
	}
	// Read backends.yaml once for the whole build: the MCP adapter, the
	// division of the credential names and the REST and SSH loaders all
	// work from this reading. The MCP connects below take seconds, and a
	// file read again after them may be a later version saved meanwhile;
	// the build would then mix two versions, or, when the later one does
	// not load, come out without its REST and SSH backends. A version saved
	// during the build is loaded by the next one.
	backendsCfg, err := backend.ReadBackendConfig(bc.cfg.BackendsConfigPath, mcpLogger)
	if err != nil {
		return nil, fmt.Errorf("create MCP adapter: %w", err)
	}
	mcpAdapter := backend.NewMCPAdapterFromEntries(backendsCfg.Backends, bc.credStore, mcpLogger)

	if err := mcpAdapter.Connect(ctx); err != nil {
		bc.logger.Error("failed to connect MCP backends", "error", err)
	}

	// Divide the credential names among the entries as configured now, so
	// an entry added by this reload takes its names away from an entry with
	// a shorter namespace, also in backends loaded before.
	//
	// This runs before the new adapters exist and before Swap, so until the
	// swap the running adapters decide with the new division. That is safe
	// both ways: an added entry only takes names away (fail closed), and a
	// removed entry gives names back only to the entry the new
	// configuration gives them to anyway, while the removed entry's own
	// adapter, still running, owns nothing any more. If the rebuild fails,
	// the running adapters keep the division of the file as written now.
	bc.owners.Set(credentialOwnerNames(backendsCfg, bc.cfg.UnitsDir))

	// Build named REST backends from DADL files
	named := make(map[string]backend.ToolBackend)
	healthTargets, refused := loadRESTBackendsInto(named, backendsCfg, bc.cfg.DADLDir, bc.blobStore, bc.credStore, bc.owners, bc.tc, bc.logger, bc.baseHandler, bc.debugFile, bc.debugSet, bc.users)

	// Build named SSH backends from command files
	healthTargets = append(healthTargets, loadSSHBackendsInto(named, backendsCfg, filepath.Dir(bc.cfg.BackendsConfigPath), bc.credStore, bc.logger, bc.baseHandler, bc.debugFile, bc.debugSet)...)

	return &backendsResult{
		named:         named,
		passthroughs:  []backend.ToolBackend{mcpAdapter},
		mcpAdapter:    mcpAdapter,
		healthTargets: healthTargets,
		refused:       refused,
		notLoaded:     notLoadedEntries(backendsCfg, named, mcpAdapter),
	}, nil
}

// watchBackendsConfig polls the backends config file for changes and calls
// reload when a modification is detected. Uses stat-based polling to avoid
// adding an fsnotify dependency. The initial mtime is captured on first tick
// so startup does not trigger a spurious reload.
func watchBackendsConfig(ctx context.Context, path string, interval time.Duration, reload func()) {
	var lastMod time.Time
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			mod := info.ModTime()
			if !mod.Equal(lastMod) {
				if !lastMod.IsZero() {
					reload()
				}
				lastMod = mod
			}
		}
	}
}

// warnUnknownPolicyToolRefs lists all registered tools and lets the gate
// pipeline warn about policy tool-name literals that match none of them — a
// policy branching on a nonexistent tool is a silent no-op. Failures only
// log: the check is a startup diagnostic and must never block serving.
func warnUnknownPolicyToolRefs(ctx context.Context, be backend.ToolBackend, pipeline *gate.Pipeline, logger *slog.Logger) {
	tools, err := be.ListTools(ctx)
	if err != nil {
		logger.Warn("policy tool-name check skipped: listing tools failed", "error", err)
		return
	}
	names := mcp.FileToolNames()
	for _, t := range tools {
		names = append(names, t.Name)
	}
	pipeline.WarnUnknownToolRefs(names)
}

// backendLogger returns a tee logger for debug-listed backends,
// or the global logger for all others.
func backendLogger(name string, globalLogger *slog.Logger, stdoutHandler slog.Handler, debugFile *os.File, debugSet map[string]bool) *slog.Logger {
	if debugSet[name] && debugFile != nil {
		tee := debuglog.NewTeeHandler(stdoutHandler, debugFile)
		return slog.New(mcp.NewContextHandler(tee))
	}
	return globalLogger
}

// baseURLNotValidated is logged for every REST backend whose entry does not
// set allow_private_url: false.
const baseURLNotValidated = "SSRF base_url validation skipped (allow_private_url)"

// loadRESTBackendsInto takes the transport: rest entries of the backends
// config cfg, parses their DADL files, and populates the named map. It
// returns the backends whose DADL declares a health check (spec §4.6) and
// whose monitoring the operator has not turned off.
//
// users is the store for credentials of users; nil when that store is off,
// and a backend that declares user_credentials is then not loaded.
func loadRESTBackendsInto(named map[string]backend.ToolBackend, cfg *backend.BackendConfig, dadlDir string, blobStore *blob.Store, creds credentials.CredentialStore, owners *dadl.CredentialOwners, tc *telemetry.Collector, logger *slog.Logger, stdoutHandler slog.Handler, debugFile *os.File, debugSet map[string]bool, users *userCredentialSetup) (healthTargets []health.Target, refused []string) {
	return loadRESTEntriesInto(named, cfg, dadlDir, fetchSpecManifest(logger), blobStore, creds, owners, tc, logger, stdoutHandler, debugFile, debugSet, users)
}

// fetchSpecManifest fetches the list of the DADL spec versions, for the
// warnings about a DADL written for a newer one: best effort, and nil when it
// is not reached within 5s or when nobody would see the warnings.
func fetchSpecManifest(logger *slog.Logger) *dadl.SpecManifest {
	if !logger.Enabled(context.Background(), slog.LevelWarn) {
		logger.Debug("DADL spec manifest not fetched")
		return nil
	}
	m, err := dadl.FetchSpecManifest(context.Background())
	if err != nil {
		logger.Debug("could not fetch DADL spec manifest", "error", err)
		return nil
	}
	logger.Debug("DADL spec manifest fetched", "latest", m.Latest, "supported", len(m.Supported))
	return m
}

// loadRESTEntriesInto is loadRESTBackendsInto with the list of the DADL spec
// versions given, nil for none. It sends no request.
func loadRESTEntriesInto(named map[string]backend.ToolBackend, cfg *backend.BackendConfig, dadlDir string, specManifest *dadl.SpecManifest, blobStore *blob.Store, creds credentials.CredentialStore, owners *dadl.CredentialOwners, tc *telemetry.Collector, logger *slog.Logger, stdoutHandler slog.Handler, debugFile *os.File, debugSet map[string]bool, users *userCredentialSetup) (healthTargets []health.Target, refused []string) {
	// Callers without units (tests) pass nil: the entries of this file then
	// divide the credential names among themselves.
	if owners == nil {
		owners = dadl.NewCredentialOwners(backendEntryNames(cfg)...)
	}

	// refused names the backends not loaded because their DADL breaks the
	// credential or host binding, or their entry has no name.

	for _, entry := range cfg.Backends {
		// MCP entries are wired by the MCPAdapter, which applies
		// include_tools/expose_tools itself after upstream tool discovery,
		// SSH entries by loadSSHBackendsInto.
		if entry.Transport != backend.TransportREST {
			if entry.HealthCheck != nil && entry.Transport != backend.TransportSSH {
				logger.Warn("health_check applies to transport: rest and ssh backends only, ignoring", "name", entry.Name, "transport", entry.Transport)
			}
			continue
		}
		if entry.DADL == "" {
			logger.Error("REST backend missing dadl path", "name", entry.Name)
			continue
		}
		// The entry name sets the credential namespace, so it must come from
		// the operator, not from the DADL.
		if entry.Name == "" {
			logger.Error("REST backend refused: the entry has no name, which sets the backend's credential namespace; add name: to the backends.yaml entry",
				"dadl", entry.DADL)
			refused = append(refused, "(unnamed: "+entry.DADL+")")
			continue
		}

		// Resolve relative DADL paths against TOOLMESH_DADL_DIR
		dadlPath := entry.DADL
		if !filepath.IsAbs(dadlPath) {
			dadlPath = filepath.Join(dadlDir, dadlPath)
		}

		spec, err := dadl.Parse(dadlPath)
		if err != nil {
			logger.Error("failed to parse DADL file", "name", entry.Name, "path", dadlPath, "error", err)
			continue
		}

		// Surface keys the runtime ignored (DADL spec §15.3 warn-and-ignore)
		for _, w := range spec.Warnings {
			logger.Warn(w, "name", entry.Name)
		}

		// Check if a newer DADL spec version is available
		if specManifest != nil {
			if warning, checkErr := dadl.CheckSpecVersion(spec.Spec, specManifest); checkErr != nil {
				logger.Debug("spec version check failed", "name", entry.Name, "error", checkErr)
			} else if warning != "" {
				logger.Warn(warning, "name", entry.Name)
			}
		}

		// Override base_url from backends.yaml if provided
		backend.WarnPlainHTTPBase(logger, entry, spec)
		if entry.URL != "" {
			spec.Backend.BaseURL = entry.URL
		}
		// A sigv4 backend signs for the region the entry sets, which goes
		// with its url.
		if err := dadl.SetSigV4Region(spec, entry.Options[dadl.OptionSigV4Region]); err != nil {
			logger.Error("failed to create REST adapter", "name", entry.Name, "error", err)
			continue
		}

		// Override backend name from backends.yaml if it differs
		if entry.Name != "" && entry.Name != spec.Backend.Name {
			spec.Backend.Name = entry.Name
		}

		// Check scoping strategy
		if spec.Backend.Scoping != nil && spec.Backend.Scoping.Strategy != "" && spec.Backend.Scoping.Strategy != "static" {
			logger.Warn(scopingNotImplemented, "strategy", spec.Backend.Scoping.Strategy)
		}

		// Resolve per-backend security options.
		// allow_private_url defaults to true — admin-configured backends are trusted.
		allowPrivate := true
		if entry.AllowPrivateURL != nil {
			allowPrivate = *entry.AllowPrivateURL
		}
		if allowPrivate {
			logger.Warn(baseURLNotValidated, "name", entry.Name)
		}
		// allow_private_file_url is independent of allow_private_url and defaults
		// to FALSE: caller-supplied file_url values must not reach internal
		// addresses unless an operator explicitly opts this backend in.
		allowPrivateFile := false
		if entry.AllowPrivateFileURL != nil {
			allowPrivateFile = *entry.AllowPrivateFileURL
		}
		if allowPrivateFile {
			logger.Warn("private file_url fetches enabled (allow_private_file_url)",
				"name", entry.Name, "allowed_hosts", entry.FileURLAllowedHosts)
		}
		if entry.TLSSkipVerify {
			logger.Warn("TLS certificate validation disabled (tls_skip_verify)", "name", entry.Name)
		}

		// Build per-backend credential store with optional env remapping.
		// This allows the same DADL to target different endpoints (prod/staging)
		// by remapping credential variable names in backends.yaml.
		backendCreds := creds
		if len(entry.Env) > 0 {
			backendCreds = credentials.NewRemappingStore(creds, entry.Env)
			logger.Info("credential env remapping active", "name", entry.Name, "mappings", len(entry.Env))
		}

		// A malformed health_check field costs that setting, not the backend.
		healthSettings, hcErr := health.ParseSettings(entry.HealthCheck)
		if hcErr != nil {
			logger.Error("invalid health_check settings, using defaults for them", "name", entry.Name, "error", hcErr)
		}

		bl := backendLogger(spec.Backend.Name, logger, stdoutHandler, debugFile, debugSet)
		adapter, err := backend.NewRESTAdapter(spec, backendCreds, bl, backend.RESTAdapterOptions{
			UserCredentials:     users.binding(entry.UserCredentials),
			AllowPrivateURL:     allowPrivate,
			AllowPrivateFileURL: allowPrivateFile,
			FileURLAllowedHosts: entry.FileURLAllowedHosts,
			TLSSkipVerify:       entry.TLSSkipVerify,
			ExposeTools:         entry.ExposeTools,
			IncludeTools:        entry.IncludeTools,
			Hint:                entry.Hint,
			HintRequiredFor:     entry.HintRequiredFor,
			AuthExpiresAt:       healthSettings.AuthExpiresAt,
			Scope: &backend.BackendScope{
				EntryName:    entry.Name,
				Credentials:  entry.Credentials,
				Env:          entry.Env,
				AllowedHosts: entry.AllowedHosts,
				Owners:       owners,
			},
		})
		var scopeErr *dadl.ScopeError
		if errors.As(err, &scopeErr) {
			logger.Error("backend refused: its DADL reaches outside the credentials or hosts allowed for it; the other backends keep running",
				scopeRefusalAttrs(entry.Name, entry.DADL, scopeErr)...,
			)
			refused = append(refused, entry.Name)
			continue
		}
		var userErr *backend.UserCredentialConfigError
		if errors.As(err, &userErr) {
			logger.Error("backend refused: its user_credentials cannot be honored, and it must not run with one credential for all callers instead; the other backends keep running",
				"name", entry.Name,
				"dadl", entry.DADL,
				"error", userErr.Err,
			)
			refused = append(refused, entry.Name)
			continue
		}
		var rotationErr *backend.RefreshTokenStoreError
		if errors.As(err, &rotationErr) {
			logger.Error("backend refused: its API replaces the refresh token with every token request, and the store the refresh token lies in cannot be written; the other backends keep running",
				"name", entry.Name,
				"dadl", entry.DADL,
				"credential", rotationErr.Credential,
				"error", rotationErr,
			)
			continue
		}
		if err != nil {
			logger.Error("failed to create REST adapter", "name", entry.Name, "error", err)
			continue
		}
		adapter.SetBlobStore(blobStore)
		if ttlStr, ok := entry.Options["blob_ttl"]; ok {
			if d, parseErr := time.ParseDuration(ttlStr); parseErr == nil {
				adapter.SetBlobTTL(d)
			} else {
				logger.Warn("invalid blob_ttl option, using default 1h", "name", entry.Name, "value", ttlStr)
			}
		}
		if timeoutStr, ok := entry.Options["timeout"]; ok {
			if d, parseErr := time.ParseDuration(timeoutStr); parseErr == nil {
				adapter.SetHTTPTimeout(d)
				logger.Info("REST backend timeout override", "name", entry.Name, "timeout", d)
			} else {
				logger.Warn("invalid timeout option, using default", "name", entry.Name, "value", timeoutStr)
			}
		}
		if timeoutStr, ok := entry.Options["streaming_timeout"]; ok {
			if d, parseErr := time.ParseDuration(timeoutStr); parseErr == nil {
				adapter.SetStreamingHTTPTimeout(d)
				logger.Info("REST backend streaming timeout override", "name", entry.Name, "streaming_timeout", d)
			} else {
				logger.Warn("invalid streaming_timeout option, using default", "name", entry.Name, "value", timeoutStr)
			}
		}
		if sizeStr, ok := entry.Options[backend.OptionMaxResponseSize]; ok {
			if limit, sizeErr := adapter.SetMaxResponseSize(sizeStr); sizeErr == nil {
				logger.Info("REST backend response size limit override", "name", entry.Name, "max_response_size", dadl.FormatByteSize(limit))
			} else {
				logger.Warn("invalid max_response_size option, using default", "name", entry.Name, "value", sizeStr, "default", dadl.FormatByteSize(limit), "error", sizeErr)
			}
		}

		named[spec.Backend.Name] = adapter
		if tc != nil {
			tc.RegisterBackend(spec.Backend.Name, spec.ContentHash)
		}
		// pollInterval stays zero for a backend that is not monitored, so the
		// load line does not claim polling where no check runs.
		var pollInterval time.Duration
		switch {
		case !adapter.HasHealthCheck():
			if entry.HealthCheck != nil {
				logger.Warn("health_check is configured but the DADL declares no health check, ignoring", "name", entry.Name)
			}
		case len(adapter.UserCredentials()) > 0:
			// A check in the background has no user and so no credentials
			// to send. Each user's own check runs when they store an
			// account, and on demand through the health tool.
			logger.Info("health check not monitored: the backend uses the credentials of its users", "name", entry.Name)
		case healthSettings.Enabled:
			healthTargets = append(healthTargets, health.Target{
				Name:    spec.Backend.Name,
				Checker: adapter,
				Policy:  healthSettings.Policy,
			})
			pollInterval = healthSettings.Policy.Interval
		}
		logger.Info("REST proxy backend loaded",
			"name", spec.Backend.Name,
			"tools", len(spec.Backend.Tools),
			"baseURL", backend.LoggableEndpoint(spec.Backend.BaseURL),
			"content_hash", spec.ContentHash,
			"health_check", adapter.HasHealthCheck() && healthSettings.Enabled && len(adapter.UserCredentials()) == 0,
			"user_credentials", len(adapter.UserCredentials()),
			"health_poll_interval", pollInterval.String(),
		)
		warnMissingCredentials(logger, entry, adapter)
	}
	return healthTargets, refused
}

// backendEntryNames returns the names of all entries of cfg, whatever their
// transport.
func backendEntryNames(cfg *backend.BackendConfig) []string {
	names := make([]string, 0, len(cfg.Backends))
	for _, e := range cfg.Backends {
		names = append(names, e.Name)
	}
	return names
}

// credentialOwnerNames returns every configured entry name that takes part
// in the division of the credential names (dadl.CredentialOwners): the
// names of all entries of the backends config cfg, whatever their
// transport, and of every unit and its sub-backend entries.
func credentialOwnerNames(cfg *backend.BackendConfig, unitsDir string) []string {
	names := backendEntryNames(cfg)
	if unitsDir != "" {
		dirs, _ := unit.ScanDir(unitsDir)
		for _, d := range dirs {
			names = append(names, unit.EntryNames(d)...)
		}
	}
	return names
}

// loadUnits scans the units directory, loads every unit it finds, and adds
// each one to the composite backend under its declared name. Returns the
// loaded units by name, which every reload of backends.yaml puts back into
// the composite, and the MCPAdapter instances owning the per-unit
// sub-backend sessions so the caller can close them on shutdown.
func loadUnits(ctx context.Context, unitsDir, dadlDir string, creds credentials.CredentialStore, owners *dadl.CredentialOwners, blobStore *blob.Store, comp *backend.CompositeBackend, logger *slog.Logger) (map[string]backend.ToolBackend, []*backend.MCPAdapter) {
	dirs, err := unit.ScanDir(unitsDir)
	if err != nil {
		logger.Error("failed to scan units dir", "dir", unitsDir, "error", err)
		return nil, nil
	}
	if len(dirs) == 0 {
		return nil, nil
	}

	// Snapshot the names already taken by REST, echo and MCP-passthrough
	// sub-backends so unit registration can detect collisions and skip
	// rather than silently overwrite. Two units with the same yaml-declared
	// name are caught by the loaded map below; collisions with non-unit
	// backends are caught by the taken set.
	taken := make(map[string]struct{})
	for _, n := range comp.BackendNames() {
		taken[n] = struct{}{}
	}
	loaded := make(map[string]string, len(dirs)) // unit name -> dir of first acceptance

	units := make(map[string]backend.ToolBackend, len(dirs))
	adapters := make([]*backend.MCPAdapter, 0, len(dirs))
	for _, d := range dirs {
		res, loadErr := unit.LoadUnit(ctx, d, dadlDir, creds, owners, blobStore, logger)
		if loadErr != nil {
			logger.Error("failed to load unit", "dir", d, "error", loadErr)
			continue
		}
		name := res.Backend.Name()
		if firstDir, dup := loaded[name]; dup {
			logger.Error("duplicate unit name, skipping",
				"name", name,
				"first_dir", firstDir,
				"duplicate_dir", d,
			)
			res.Adapter.Close()
			continue
		}
		if _, clash := taken[name]; clash {
			logger.Error("unit name collides with existing backend, skipping",
				"name", name,
				"dir", d,
			)
			res.Adapter.Close()
			continue
		}
		comp.AddNamed(name, res.Backend)
		units[name] = res.Backend
		adapters = append(adapters, res.Adapter)
		loaded[name] = d
		logger.Info("unit loaded", "name", name, "dir", d)
	}
	return units, adapters
}

// newGrantStore returns the store for kit requests and grants, and its name
// for the log. A Redis the operator named is used or waited for, never
// replaced by process memory: a grant it holds could not be revoked then.
func newGrantStore(ctx context.Context, cfg *config.Config, rdb *redis.Client, reached bool, logger *slog.Logger) (store grants.Store, name string) {
	switch {
	case reached:
		return grants.NewRedisStore(rdb), "redis"
	case cfg.RedisNamed():
		logger.Warn("kits cannot be requested, granted or revoked until Redis answers; REDIS_URL=none keeps them in process memory instead")
		return grants.AwaitRedis(ctx, rdb, logger), "redis, not reached yet"
	}
	return grants.NewMemoryStore(), "process-local"
}
