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
	"fmt"
	"log/slog"
)

// commandsUsageText lists the commands.
const commandsUsageText = `Usage: toolmesh [command]

Without a command, ToolMesh starts the server.

Commands:
  init                          set up a new installation: a login and a backend
  user add|set-password|remove  change the users in users.yaml
  apikey add|remove             change the API keys in apikeys.yaml
  backend add                   enter an API in backends.yaml
  check                         look for mistakes in the configuration
  doctor                        describe the installation for a request for help
  proof list|export|verify      show the evidence of signed approvals

toolmesh <command> --help says more about one of them.
`

// commandUnknown is the exit code for a command there is none of.
const commandUnknown = 2

// runCommand runs the command name, one of commandsUsageText.
func runCommand(name string, args []string, streams commandIO) int {
	if name == "proof" {
		// It reads the evidence of signed approvals and no configuration.
		return runProof(args, streams.stdout, streams.stderr)
	}
	// The other commands look at the configuration the server uses. What is
	// logged on the way, such as the messages of a credential command, must
	// not end up between the lines somebody copies from a terminal.
	slog.SetDefault(slog.New(slog.DiscardHandler))
	switch name {
	case "doctor":
		return runDoctor(args, streams.stdout, streams.stderr)
	case "check":
		return runCheck(args, streams.stdout, streams.stderr)
	case cmdUser, cmdAPIKey, cmdBackend:
		return runAdmin(name, args, streams)
	case cmdInit:
		return runInit(args, streams)
	}
	if isHelp(name) {
		_, _ = fmt.Fprint(streams.stdout, commandsUsageText)
		return 0
	}
	// An argument that is no command used to be ignored, and the server
	// started: with a mistyped command that is not what was asked for.
	_, _ = fmt.Fprintf(streams.stderr, "toolmesh: there is no command %q\n\n%s", name, commandsUsageText)
	return commandUnknown
}
