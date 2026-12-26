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
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
)

// The clients an agent connects ToolMesh to: itself.
const (
	clientClaude = "Claude Code"
	clientCodex  = "Codex"
)

// agent is a coding agent that runs headless in the sandbox.
type agent struct {
	name   string
	client string
	// keys are the variables one of which has to be set for the agent to
	// reach its model. They are handed to the sandbox by name and never
	// written to a file or an argument here. Empty: it needs none.
	keys []string
	// prepare is a command line that makes the skill known to the agent and
	// signs it in; command is the run itself. Both read $PROMPT and $MODEL.
	prepare string
	command string
	// drive runs the agent from here in place of command and returns the
	// transcript.
	drive func(ctx context.Context, s *sandbox, model, prompt string) (string, error)
	model string
	// one keeps the runs of this agent apart from each other, for a model on
	// this machine that serves one agent at a time.
	one *sync.Mutex
}

// install puts the plugin into the agent from the working copy, the way a user
// installs it from GitHub.
const (
	installClaude = `claude plugin marketplace add /setup/repo && claude plugin install toolmesh@toolmesh`
	installCodex  = `codex plugin marketplace add /setup/repo && codex plugin add toolmesh@toolmesh`

	runClaude = `claude -p --model "$MODEL" --output-format stream-json --verbose --dangerously-skip-permissions "$PROMPT"`
	runCodex  = `codex exec --json --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox`
)

func agents() []agent {
	claudeKeys := []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"}
	return []agent{
		{
			name: "claude-opus", client: clientClaude, keys: claudeKeys,
			prepare: installClaude, command: runClaude, model: "claude-opus-5-5",
		},
		{
			name: "claude-sonnet", client: clientClaude, keys: claudeKeys,
			prepare: installClaude, command: runClaude, model: "claude-sonnet-5-5",
		},
		{
			name: "codex", client: clientCodex, keys: []string{"OPENAI_API_KEY"},
			prepare: installCodex + ` && printenv OPENAI_API_KEY | codex login --with-api-key`,
			command: runCodex + ` ${MODEL:+-m "$MODEL"} "$PROMPT"`,
		},
		{
			// A small model on this machine. It shows where the instructions
			// rely on the reader's experience.
			name: "local", client: clientClaude,
			prepare: installClaude,
			drive:   driveLocal,
			model:   "openai/gpt-oss-20b",
			one:     &sync.Mutex{},
		},
		{
			// Driven from outside, by a person or another agent: the command
			// waits until ~/done exists.
			name: "manual", client: clientClaude,
			prepare: installClaude,
			command: `until [ -e ~/done ]; do sleep 2; done; cat ~/transcript.log`,
		},
	}
}

// key returns the first of the agent's variables that is set, and "" for an
// agent that needs none.
func (a agent) key() (string, error) {
	if len(a.keys) == 0 {
		return "", nil
	}
	for _, k := range a.keys {
		if os.Getenv(k) != "" {
			return k, nil
		}
	}
	return "", fmt.Errorf("set %s", strings.Join(a.keys, " or "))
}

// prompt is what a user would type, plus the one thing a headless run has to
// say: that nobody answers.
func (a agent) prompt(p product) string {
	return fmt.Sprintf("Set up ToolMesh on this machine with the toolmesh-setup skill. "+
		"Product: %s, address %s. Client: %s. "+
		"There is no user in the loop: nobody answers questions. "+
		"The environment provides what the skill asks for in that case.",
		p.label, p.address, a.client)
}
