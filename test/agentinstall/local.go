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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// The local agent is the smallest one that can follow the skill: a model
// behind an OpenAI-compatible API on this machine and one tool, a shell in the
// sandbox. What a coding agent adds to its model, such as a long system prompt
// and other tools, would not fit into the context of a small one.

const (
	localURL       = "http://localhost:1234/v1" // LM Studio; LOCAL_MODEL_URL overrides it
	localMaxTurns  = 60
	localMaxOutput = 6000 // characters per command
	localMaxAnswer = 1500 // tokens; ends an answer that repeats itself
	localCommand   = 2 * time.Minute
	localMaxNudges = 3
	localNudge     = "Your answer was empty. Go on with the next step."

	localSkill = "/setup/repo/plugins/toolmesh/skills/toolmesh-setup/SKILL.md"

	localSystem = `You are a coding agent on a Linux machine. You act by calling the tool "bash". ` +
		`Every call starts a new shell in the home directory. When the task is done, or cannot be done, answer without a tool call. ` +
		`The skill for the task is loaded: it is a text with instructions, not a command. Follow it step by step and run its commands with "bash".`
)

type chatMessage struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

var bashTool = json.RawMessage(`[{"type":"function","function":{"name":"bash",
	"description":"Runs a command line or a script in bash and returns its output and exit code.",
	"parameters":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}}]`)

// driveLocal lets the model work until it answers without a tool call, and
// returns the transcript.
func driveLocal(ctx context.Context, s *sandbox, model, prompt string) (string, error) {
	var log strings.Builder
	// A coding agent loads the text of a skill into the conversation.
	skill, err := s.sh(ctx, "cat "+localSkill)
	if err != nil {
		return "", err
	}
	messages := []chatMessage{
		{Role: "system", Content: localSystem + "\n\n<skill name=\"toolmesh-setup\">\n" + skill + "\n</skill>"},
		{Role: "user", Content: prompt},
	}
	fmt.Fprintf(&log, "[user]\n%s\n", prompt)
	nudges := 0
	for range localMaxTurns {
		answer, err := chat(ctx, model, messages)
		if err != nil {
			return log.String(), err
		}
		messages = append(messages, answer)
		if answer.Content != "" {
			fmt.Fprintf(&log, "[assistant]\n%s\n", answer.Content)
		}
		if len(answer.ToolCalls) == 0 {
			// Small models now and then stop after thinking, without a word.
			if answer.Content != "" || nudges == localMaxNudges {
				return log.String(), nil
			}
			nudges++
			messages = append(messages, chatMessage{Role: "user", Content: localNudge})
			fmt.Fprintf(&log, "[user]\n%s\n", localNudge)
			continue
		}
		for _, call := range answer.ToolCalls {
			output := runLocalCall(ctx, s, call, &log)
			messages = append(messages, chatMessage{Role: "tool", ToolCallID: call.ID, Content: output})
		}
	}
	return log.String(), fmt.Errorf("not done after %d turns", localMaxTurns)
}

func runLocalCall(ctx context.Context, s *sandbox, call toolCall, log *strings.Builder) string {
	var args struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal([]byte(call.Function.Arguments), &args); err != nil || args.Command == "" {
		fmt.Fprintf(log, "[invalid call]\n%s %s\n", call.Function.Name, call.Function.Arguments)
		return `The call is invalid. Call "bash" with {"command": "..."}.`
	}
	cmdCtx, cancel := context.WithTimeout(ctx, localCommand)
	defer cancel()
	// The exit code comes with the output, so that an error is one of docker.
	out, err := run(cmdCtx, args.Command, "exec", "-i", "-u", "dev", "-w", "/home/dev", s.container,
		"bash", "-lc", `cat > /tmp/command; bash -l /tmp/command 2>&1 </dev/null; echo "[exit $?]"`)
	if cmdCtx.Err() != nil {
		out += fmt.Sprintf("[stopped after %s]", localCommand)
	} else if err != nil {
		out += err.Error()
	}
	if len(out) > localMaxOutput {
		out = out[:localMaxOutput/2] + "\n[...]\n" + out[len(out)-localMaxOutput/2:]
	}
	fmt.Fprintf(log, "$ %s\n%s\n", args.Command, out)
	return out
}

// chat sends the conversation to the model and returns its answer.
func chat(ctx context.Context, model string, messages []chatMessage) (chatMessage, error) {
	body, err := json.Marshal(map[string]any{"model": model, "messages": messages, "tools": bashTool, "max_tokens": localMaxAnswer})
	if err != nil {
		return chatMessage{}, err
	}
	base := os.Getenv("LOCAL_MODEL_URL")
	if base == "" {
		base = localURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat/completions", bytes.NewReader(body)) //nolint:gosec // G704: the address is a setting of whoever runs the test
	if err != nil {
		return chatMessage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: as above
	if err != nil {
		return chatMessage{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		return chatMessage{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return chatMessage{}, fmt.Errorf("model server: %s: %s", resp.Status, tail(string(answer), 300))
	}
	var parsed struct {
		Choices []struct {
			Message chatMessage `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(answer, &parsed); err != nil {
		return chatMessage{}, fmt.Errorf("answer of the model server: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return chatMessage{}, errors.New("answer of the model server without a message")
	}
	return parsed.Choices[0].Message, nil
}
