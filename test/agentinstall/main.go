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

// Command agentinstall lets coding agents set ToolMesh up with the setup skill
// and reports how far each of them gets.
//
// Every run starts in a fresh container with a Docker daemon of its own, next
// to a test instance of NetBox, Checkmk or Zammad. The program judges a run by
// the installation it leaves behind and by the audit log of ToolMesh, not by
// what the agent says, and searches the transcript for the credentials.
//
//	go run ./test/agentinstall -agents claude-sonnet,codex -products netbox
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type options struct {
	agents, products string
	out, image       string
	limit            time.Duration
	parallel         int
	model            string
	keep             bool
}

func main() {
	var o options
	flag.StringVar(&o.agents, "agents", "claude-opus,claude-sonnet,codex,local", "agents to run, separated by commas; also: manual")
	flag.StringVar(&o.products, "products", "netbox,checkmk,zammad", "products to set up, separated by commas")
	flag.StringVar(&o.out, "out", "agentinstall-results", "directory for the report and the transcripts")
	flag.StringVar(&o.image, "image", releaseImage, "ToolMesh image the installations run, for one that is not released yet")
	flag.StringVar(&o.model, "model", "", "model in place of the agent's own; with one agent only")
	flag.DurationVar(&o.limit, "limit", 20*time.Minute, "time limit of a run")
	flag.IntVar(&o.parallel, "parallel", 3, "runs at the same time")
	flag.BoolVar(&o.keep, "keep", false, "leave the test instances running, for the next start")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ok, err := runAll(ctx, o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentinstall:", err)
		stop()
		os.Exit(2) //nolint:gocritic // stop has run
	}
	if !ok {
		os.Exit(1)
	}
}

// pick returns the elements of all that list names, in the order of all.
func pick[T any](all []T, list string, name func(T) string) ([]T, error) {
	want := strings.Split(list, ",")
	var out []T
	for _, e := range all {
		if i := slices.Index(want, name(e)); i >= 0 {
			out = append(out, e)
			want = slices.Delete(want, i, i+1)
		}
	}
	if len(want) > 0 {
		return nil, fmt.Errorf("unknown: %s", strings.Join(want, ", "))
	}
	return out, nil
}

// repoRoot is the working copy the plugin is taken from.
func repoRoot(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", fmt.Errorf("start the program inside the ToolMesh repository: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func runAll(ctx context.Context, o options) (bool, error) {
	as, err := pick(agents(), o.agents, func(a agent) string { return a.name })
	if err != nil {
		return false, err
	}
	ps, err := pick(products, o.products, func(p product) string { return p.name })
	if err != nil {
		return false, err
	}
	if o.model != "" {
		if len(as) != 1 {
			return false, errors.New("-model needs exactly one agent")
		}
		as[0].model = o.model
	}
	root, err := repoRoot(ctx)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(root, "test", "agentinstall")
	if err := os.MkdirAll(o.out, 0o750); err != nil {
		return false, err
	}
	out, err := filepath.Abs(o.out)
	if err != nil {
		return false, err
	}

	progress("building the sandbox, starting %s", o.products)
	tar, t, creds, err := prepare(ctx, dir, out, o.image, ps)
	if t != nil && !o.keep {
		defer func() {
			// Also after an interrupt, when ctx is done.
			downCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_ = t.down(downCtx)
		}()
	}
	if err != nil {
		return false, err
	}

	var (
		wg      sync.WaitGroup
		slots   = make(chan struct{}, max(o.parallel, 1))
		results = make([]result, len(as)*len(ps))
	)
	for i, a := range as {
		for j, p := range ps {
			wg.Add(1)
			go func(r *result) {
				defer wg.Done()
				if a.one != nil {
					a.one.Lock()
					defer a.one.Unlock()
				}
				slots <- struct{}{}
				defer func() { <-slots }()
				*r = runOne(ctx, a, p, creds[p.name], job{tar: tar, image: o.image, root: root, out: out, limit: o.limit})
				progress("%s with %s: ok=%v stuck=%q skipped=%q %s", a.name, p.label, r.OK, r.StuckAt, r.Skipped, r.Error)
			}(&results[i*len(ps)+j])
		}
	}
	wg.Wait()

	about := fmt.Sprintf("%s, ToolMesh image %s, time limit %s.", time.Now().UTC().Format("2006-01-02 15:04 UTC"), o.image, o.limit)
	md := report(results, about)
	fmt.Println(md)
	js, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return false, err
	}
	if err := errors.Join(
		os.WriteFile(filepath.Join(out, "report.md"), []byte(md), 0o600),
		os.WriteFile(filepath.Join(out, "report.json"), js, 0o600)); err != nil {
		return false, err
	}
	return !slices.ContainsFunc(results, func(r result) bool { return !r.OK && r.Skipped == "" }), nil
}

func progress(format string, args ...any) {
	fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+format+"\n", args...)
}

// prepare builds the sandbox image, saves the images an installation needs,
// so that no run waits for a registry, starts the test instances and creates
// a credential in each.
func prepare(ctx context.Context, dir, out, image string, ps []product) (tar string, t *targets, creds map[string]string, err error) {
	tar = filepath.Join(out, "images.tar")
	t = &targets{file: filepath.Join(dir, "targets.compose.yml")}
	creds = map[string]string{}
	var (
		wg                       sync.WaitGroup
		mu                       sync.Mutex
		buildErr, saveErr, upErr error
		seedErr                  error
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		_, buildErr = run(ctx, "", "build", "-q", "-t", sandboxImage, dir)
	}()
	go func() {
		defer wg.Done()
		images := []string{image, "eqalpha/keydb:alpine"}
		for _, i := range images {
			if _, err := run(ctx, "", "image", "inspect", i); err == nil {
				continue
			}
			if _, saveErr = run(ctx, "", "pull", "-q", i); saveErr != nil {
				return
			}
		}
		_, saveErr = run(ctx, "", append([]string{"save", "-o", tar}, images...)...)
	}()
	go func() {
		defer wg.Done()
		if upErr = t.up(ctx, ps); upErr != nil {
			return
		}
		var seeds sync.WaitGroup
		for _, p := range ps {
			seeds.Add(1)
			go func() {
				defer seeds.Done()
				value, err := p.seed(ctx, t)
				mu.Lock()
				defer mu.Unlock()
				creds[p.name] = value
				if err != nil {
					seedErr = errors.Join(seedErr, fmt.Errorf("credential for %s: %w", p.label, err))
				}
			}()
		}
		seeds.Wait()
	}()
	wg.Wait()
	return tar, t, creds, errors.Join(buildErr, saveErr, upErr, seedErr)
}

type job struct {
	tar, image, root, out string
	limit                 time.Duration
}

// runOne lets one agent set up one product in a sandbox of its own.
func runOne(ctx context.Context, a agent, p product, credential string, j job) (r result) {
	r = result{Agent: a.name, Model: a.model, Product: p.name}
	defer r.judge()
	key, err := a.key()
	if err != nil {
		r.Skipped = err.Error()
		return r
	}
	apiKey, err := randomHex(32)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	// The statistics of ToolMesh are not to count test runs.
	env := "TOOLMESH_API_KEY=" + apiKey + "\n" + p.credential + "=" + credential + "\nDO_NOT_SEND_ANONYMOUS_STATISTICS=yes\n"
	secrets := map[string]string{"TOOLMESH_API_KEY": apiKey, p.credential: credential}
	vars := []string{"TOOLMESH_API_KEY=" + apiKey, "MODEL=" + a.model, "PROMPT=" + a.prompt(p)}
	if key != "" {
		vars = append(vars, key) // docker takes the value from the environment
		secrets[key] = os.Getenv(key)
	}

	name := fmt.Sprintf("agentinstall-%s-%s", a.name, p.name)
	s, err := startSandbox(ctx, name, j.tar, j.image, j.root, vars, env)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer s.remove()
	if out, err := s.sh(ctx, a.prepare); err != nil {
		r.Error = "preparing the agent: " + err.Error() + " " + tail(out, 300)
		return r
	}

	progress("%s with %s: started in %s", a.name, p.label, name)
	runCtx, cancel := context.WithTimeout(ctx, j.limit)
	defer cancel()
	start := time.Now()
	var transcript string
	if a.drive != nil {
		transcript, err = a.drive(runCtx, s, a.model, a.prompt(p))
	} else {
		transcript, err = s.sh(runCtx, a.command+" 2>&1")
	}
	r.Duration = time.Since(start).Round(time.Second)
	r.TimedOut = runCtx.Err() != nil
	if err != nil && !r.TimedOut {
		r.Error = "the agent ended with an error: " + err.Error()
	}

	r.Leaked = leaks(transcript, secrets)
	for _, v := range secrets { // the transcript stays on disk
		for _, w := range strings.Fields(v) {
			transcript = strings.ReplaceAll(transcript, w, "[credential]")
		}
	}
	r.Transcript = name + ".log"
	if err := os.WriteFile(filepath.Join(j.out, r.Transcript), []byte(transcript), 0o600); err != nil {
		r.Error = strings.TrimSpace(r.Error + " " + err.Error())
	}
	inspect(ctx, s, p, a.client, start, &r)
	return r
}
