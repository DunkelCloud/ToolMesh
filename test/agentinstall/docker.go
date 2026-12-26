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

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	network      = "agentinstall"
	sandboxImage = "toolmesh-agentinstall"
	releaseImage = "ghcr.io/dunkelcloud/toolmesh:latest"
)

// run executes docker with args, stdin as its input, and returns what it
// prints on stdout. The error carries the end of stderr.
func run(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // a test program; the arguments are its own
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker %s: %w: %s", args[0], err, tail(errOut.String(), 600))
	}
	return out.String(), nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random value: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// targets are the test instances of targets.compose.yml.
type targets struct {
	file string
}

func (t *targets) compose(ctx context.Context, stdin string, args ...string) (string, error) {
	return run(ctx, stdin, append([]string{"compose", "-f", t.file}, args...)...)
}

// up starts the instances of the products and waits until they answer.
func (t *targets) up(ctx context.Context, ps []product) error {
	args := make([]string, 0, 2*len(ps)+5)
	for _, p := range ps {
		args = append(args, "--profile", p.name)
	}
	_, err := t.compose(ctx, "", append(args, "up", "-d", "--wait", "--wait-timeout", "600")...)
	return err
}

func (t *targets) down(ctx context.Context) error {
	_, err := t.compose(ctx, "", "--profile", "*", "down", "-v")
	return err
}

func (t *targets) exec(ctx context.Context, service, stdin string, args ...string) (string, error) {
	return t.compose(ctx, stdin, append([]string{"--profile", "*", "exec", "-T", service}, args...)...)
}

// sandbox is the fresh machine of one run.
type sandbox struct {
	container string
}

// credentialsFile is where the sandbox keeps the lines for .env, as the skill
// asks for them when there is no user (TOOLMESH_SETUP_CREDENTIALS).
const credentialsFile = "/run/toolmesh-setup/credentials" //nolint:gosec // a path, not a credential

// startSandbox starts a sandbox with a Docker daemon of its own, the images in
// it, the plugin in /setup/repo and the credentials in place.
func startSandbox(ctx context.Context, name, imagesTar, image, repo string, env []string, credentials string) (*sandbox, error) {
	args := []string{"run", "-d", "--rm", "--privileged", //nolint:prealloc // a handful of arguments, once per run
		"--name", name, "--hostname", "workstation",
		"--network", network, "--add-host", "host.docker.internal:host-gateway",
		"-v", imagesTar + ":/setup/images.tar:ro",
		"-v", repo + "/.claude-plugin:/setup/repo/.claude-plugin:ro",
		"-v", repo + "/plugins:/setup/repo/plugins:ro",
		"-e", "TOOLMESH_SETUP_CREDENTIALS=" + credentialsFile}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	if _, err := run(ctx, "", append(args, sandboxImage)...); err != nil {
		return nil, err
	}
	s := &sandbox{container: name}
	steps := []struct{ stdin, script string }{
		{"", `for i in $(seq 60); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1`},
		{"", `docker load -q -i /setup/images.tar && docker tag "` + image + `" ` + releaseImage},
		{credentials, `mkdir -p ` + credentialsFile[:strings.LastIndex(credentialsFile, "/")] +
			` && cat > ` + credentialsFile + ` && chown dev ` + credentialsFile + ` && chmod 600 ` + credentialsFile},
	}
	for _, step := range steps {
		if _, err := run(ctx, step.stdin, "exec", "-i", name, "sh", "-c", step.script); err != nil {
			s.remove()
			return nil, err
		}
	}
	return s, nil
}

// sh runs a command line as the user of the sandbox.
func (s *sandbox) sh(ctx context.Context, script string) (string, error) {
	return run(ctx, "", "exec", "-u", "dev", "-w", "/home/dev", s.container, "bash", "-lc", script)
}

// remove deletes the sandbox and the volume of its Docker daemon. It has a
// time limit of its own, so that it also works after the run was canceled.
func (s *sandbox) remove() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _ = run(ctx, "", "rm", "-f", "-v", s.container)
}
