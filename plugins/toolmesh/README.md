# ToolMesh setup plugin

A skill for coding agents. It sets up [ToolMesh](https://www.toolmesh.io), a self-hosted gateway between AI agents and the APIs they use, for NetBox, Checkmk or Zammad: it installs ToolMesh with Docker Compose, fetches the description of the product's API, makes a first read-only call and connects the client. You enter the credentials yourself; the skill tells the agent not to ask for them and not to look at them.

You need Docker with Docker Compose, Git, and an account in the product that may create a read-only credential.

Claude Code:

```bash
claude plugin marketplace add DunkelCloud/ToolMesh
claude plugin install toolmesh@toolmesh
```

Codex:

```bash
codex plugin marketplace add DunkelCloud/ToolMesh
codex plugin add toolmesh@toolmesh
```

Then ask your agent: "Set up ToolMesh for my NetBox."

Any other agent can read [SKILL.md](skills/toolmesh-setup/SKILL.md) and follow it, or keep it in the folder it reads skills from.
