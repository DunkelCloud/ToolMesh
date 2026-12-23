# Installation test with coding agents

This program lets coding agents set ToolMesh up with the [setup skill](../../plugins/toolmesh/skills/toolmesh-setup/SKILL.md) and reports how far each of them gets, how long it takes and where it is stuck. Run it after a change to the skill, the Compose file or one of the three DADLs, and before a release.

```bash
go run ./test/agentinstall                                          # all agents, all products
go run ./test/agentinstall -agents claude-sonnet -products netbox   # one run
```

You need Docker, 8 GB of free memory for the default of three runs at a time, and access to the models. The local model takes up to 20 GB more: run it on its own with `-agents local -parallel 1`.

| Agent | What it is | Needs |
|---|---|---|
| `claude-opus`, `claude-sonnet` | Claude Code | `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) or `ANTHROPIC_API_KEY` |
| `codex` | Codex | `OPENAI_API_KEY` |
| `local` | a small model on this machine with a shell as its only tool, to find what the instructions leave to experience | a server with an OpenAI-compatible API, by default [LM Studio](https://lmstudio.ai) on port 1234 with `openai/gpt-oss-20b` loaded and a context of at least 32,000 tokens; `LOCAL_MODEL_URL` and `-model` name another one |
| `manual` | nobody: the sandbox waits for commands from outside | nothing |

An agent whose key is not set is skipped and listed as such. The model runs cost money. `-model` runs one agent with another model.

## What a run does

1. It starts a test instance of the product ([targets.compose.yml](targets.compose.yml)) and creates a read-only credential in it. NetBox takes a few minutes for its first start; `-keep` leaves the instances running for the next time.
2. It starts a container with Git, a Docker daemon of its own and the agent, installs the plugin from your working copy and puts the credentials where the skill expects them when there is no user. ToolMesh itself comes from its `main` branch on GitHub and from the released image; `-image` takes another image.
3. The agent gets one task: set up ToolMesh for the product at its address.
4. The program looks at what is there: the files, the health of ToolMesh, the audit log and the client's configuration. What the agent says about its work does not count. A run is `ok` when a read-only call has reached the product, the client is connected and no credential is in the transcript.

The report is in `agentinstall-results/report.md` and `report.json`, with one transcript per run. Credentials found in a transcript are named in the report and replaced in the file.

The first run of a model on this skill says little about the next one: repeat a run before you draw a conclusion from it.

## Safety

The agents run without permission prompts. They are confined to a container, but it is a privileged one, because the Docker daemon inside needs that, and it reaches your network. Run the test on a machine where that is acceptable. The instances and credentials are throwaway, and the runs send no usage statistics.

## A run by hand

With `-agents manual`, the sandbox `agentinstall-manual-<product>` waits until the file `done` exists in the home directory of its user `dev`, or until the time limit. To record what you do, run commands through `rec`:

```bash
docker exec -u dev -w /home/dev agentinstall-manual-netbox rec 'git --version'
docker exec -u dev agentinstall-manual-netbox touch /home/dev/done
```
