---
name: toolmesh-setup
description: Installs ToolMesh with Docker Compose for NetBox, Checkmk or Zammad, up to the first successful read-only call, and connects an MCP client (Claude Code, Codex, Claude Desktop, ChatGPT and others). Use it when the user wants to set up, install or try ToolMesh, or wants an AI agent to work with their NetBox, Checkmk or Zammad through ToolMesh. The user enters all credentials; the agent never sees them.
license: Apache-2.0
---

# Set up ToolMesh

You are an AI agent that sets up ToolMesh for a user. ToolMesh is a self-hosted gateway between AI agents and the APIs they use. It keeps the credentials of these APIs, so the agent that calls them never sees them. This installation keeps that promise from the first step.

Do the steps in order. You are done when step 7 has returned `"isError":false` and step 8 has connected the client.

## Rules

1. **Never see a credential.** Do not ask for a token, password or API key in the chat, and do not print one. The user writes them into `.env`. If the user pastes one into the chat anyway, do not use it: ask them to revoke it and to put a new one into `.env`.
2. **Never print `.env` or anything made from it.** That rules out `cat`, `head`, `grep` without `-c`, `source` and your file reading tool on `.env`, and also `docker compose config`, `docker inspect`, `env` and `echo $TOOLMESH_API_KEY`, which show the same values. The commands below count lines or pass a value on without showing it.
3. **A block marked "User step" is for the user.** Show it to them, say why it is theirs, and wait until they say it is done.
4. **Run the commands as they stand.** Each one can run again without harm, and none waits for input. Do not add commands that open an editor or ask a question.
5. **Read only.** The first call reads one object. Do not create, change or delete anything in the user's system.
6. **Change nothing else on the machine.** If Docker or Git is missing, tell the user what to install and stop.

If nobody can answer you (a CI job, a headless run), read [No user in the loop](#no-user-in-the-loop) first.

## Step 1: Ask three questions

Skip what the user has already said.

1. Which product: **NetBox**, **Checkmk** or **Zammad**?
2. What address does it have? The address in the browser is enough, without a token. For Checkmk it contains the name of the site.
3. Which client will use ToolMesh: **Claude Code**, **Codex**, **Claude Desktop**, **ChatGPT**, or another one?

Build the three values that the commands below need:

| Product | `PRODUCT` | `API_URL` | `CREDENTIAL` |
|---|---|---|---|
| NetBox 4.5 or later | `netbox` | `https://HOST/api` | `CREDENTIAL_NETBOX_TOKEN` |
| Checkmk 2.4 or later | `checkmk` | `https://HOST/SITE/check_mk/api/1.0` | `CREDENTIAL_CHECKMK_AUTOMATION_SECRET` |
| Zammad | `zammad` | `https://HOST/api/v1` | `CREDENTIAL_ZAMMAD_TOKEN` |

Keep `http` or `https` and the port as they are in the address of the user: `http://netbox.example.com:8080` becomes `http://netbox.example.com:8080/api`. With `http`, the credential crosses the network unencrypted; tell the user. `API_URL` has no slash at the end.

If the product runs on this machine, do not use `localhost` in it: ToolMesh runs in a container, where `localhost` is the container. Use `host.docker.internal` with Docker Desktop, or the address of the machine in the network.

For another product, look for its file on <https://www.dadl.ai/browse/>. The steps are the same; the `setup` section of the file names the variable and the form of the URL.

## Step 2: Check the machine and the address

```bash
docker info --format 'docker {{.ServerVersion}}'; docker compose version; git --version
curl -s -m 5 http://localhost:8123/health || echo "port 8123: nothing answers"
```

- `docker info` fails: Docker is not installed, not running, or not allowed for this user. Tell the user and stop.
- Port 8123 answers with a `"status"`, such as `{"status":"ok"}`: ToolMesh already runs here. Ask the user for its directory and use it in place of `~/toolmesh` below.

Now check the address, without a credential. Set the first two lines to your values from step 1.

```bash
PRODUCT='netbox'
API_URL='https://netbox.example.com/api'

case "$PRODUCT" in netbox) path=/status/ ;; checkmk) path=/version ;; zammad) path=/users/me ;; *) path=/ ;; esac
curl -s -m 10 -o /dev/null -w "$path %{http_code} %{redirect_url}\n" "$API_URL$path"
```

| The line shows | Meaning |
|---|---|
| `200`, `401` or `403` | The address is right. Go on |
| `301`, `302`, `307` or `308` | Use the address after the code, without the path you added |
| `404` | The path is wrong. For Checkmk, the name of the site is missing or wrong |
| `000` | No answer: wrong name, firewall, or a certificate that this machine does not trust. Ask the user |

## Step 3: Get ToolMesh and describe the backend

Set the first two lines to your values.

```bash
PRODUCT='netbox'
API_URL='https://netbox.example.com/api'

[ -d ~/toolmesh/.git ] || git clone --depth 1 https://github.com/DunkelCloud/ToolMesh.git ~/toolmesh
cd ~/toolmesh
curl -fsSL -o "dadl/$PRODUCT.dadl" "https://raw.githubusercontent.com/DunkelCloud/dadl-registry/main/$PRODUCT.dadl"
[ -f config/backends.yaml ] || echo 'backends:' > config/backends.yaml
grep -q "name: $PRODUCT\$" config/backends.yaml || cat >> config/backends.yaml <<EOF
  - name: $PRODUCT
    transport: rest
    dadl: $PRODUCT.dadl
    url: "$API_URL"
EOF
cat config/backends.yaml
```

The last command shows the entry. If `url` is wrong, correct it in the file. `config/backends.yaml` holds no credentials.

## Step 4: Prepare `.env` without values

Set the first line to your value from step 1.

```bash
CREDENTIAL='CREDENTIAL_NETBOX_TOKEN'

cd ~/toolmesh
[ -f .env ] || grep -v '^TOOLMESH_API_KEY=$' .env.example > .env
chmod 600 .env
for name in TOOLMESH_INSTALL_SOURCE TOOLMESH_API_KEY "$CREDENTIAL"; do
  grep -q "^$name=" .env || printf '\n%s=\n' "$name" >> .env
done
sed -i.bak -e 's/^TOOLMESH_INSTALL_SOURCE=$/TOOLMESH_INSTALL_SOURCE=agents/' \
  -e 's/^TOOLMESH_PORT=8123$/TOOLMESH_PORT=127.0.0.1:8123/' .env && rm -f .env.bak
```

`.env` now ends with `TOOLMESH_API_KEY=` and the credential of the product, both still empty. `TOOLMESH_PORT` lets only programs on this machine reach ToolMesh, because the connection is not encrypted.

## Step 5: The user enters the credentials

> **User step.** Ask the user to create a credential in their product and to enter two values in `.env`. Tell them not to paste either value into the chat. Give them the text below, with the paragraph of their product only.

Text for the user:

> Please open the file `.env` in the folder `toolmesh` in your home directory with an editor and fill in the two empty values at its end. Write each value directly after the `=`, without spaces around it, and save the file.
>
> 1. `TOOLMESH_API_KEY=` is the key that your AI client will use for ToolMesh. Choose a new long random value without special characters, for example the output of `openssl rand -hex 32` in a terminal of your own.
> 2. The last line is the credential of your product:
>
> **NetBox** (`CREDENTIAL_NETBOX_TOKEN`): In NetBox, open *API Tokens* in your user profile and add a token. Keep version 2 and clear *Write enabled*. Enter the whole token: it starts with `nbt_` and has a period in the middle. NetBox shows it only once.
>
> **Checkmk** (`CREDENTIAL_CHECKMK_AUTOMATION_SECRET`): In Checkmk, open *Setup > Users* and add a user with an *automation secret* and the role *Normal monitoring user*. Under *Contact groups*, select the groups whose hosts the agent may see; without a group it sees none. Then activate the changes. Enter the user name, one space and the secret, such as `toolmesh SECRET`.
>
> **Zammad** (`CREDENTIAL_ZAMMAD_TOKEN`): In Zammad, open *Profile > Token Access* and create a token with the permission *ticket.agent*. Enter the token alone, without `Token token=`. Zammad shows it only once.
>
> Tell me when both are filled in.

Wait for the answer, then run this check. Without a user, the check is all of step 5. It shows whether both values are there and have the right form. Set the first line to your value.

```bash
CREDENTIAL='CREDENTIAL_NETBOX_TOKEN'

cd ~/toolmesh
case "$CREDENTIAL" in
  CREDENTIAL_NETBOX_TOKEN) form='nbt_[^. ]+\.[^ ]+' ;;
  CREDENTIAL_CHECKMK_AUTOMATION_SECRET) form='[^ ]+ [^ ]+' ;;
  *) form='[^ ]+' ;;
esac
echo "TOOLMESH_API_KEY: $(grep -cE '^TOOLMESH_API_KEY=[^ ]+$' .env)"
echo "$CREDENTIAL: $(grep -cE "^$CREDENTIAL=$form\$" .env)"
```

Both lines have to end in `1`. With `0`, the value is missing or has another form than described above. A NetBox token that does not start with `nbt_` is of version 1 or comes from a NetBox before 4.5. Tell the user which line it is and what it should look like, and wait again. Do not look at the file.

## Step 6: Start ToolMesh

```bash
cd ~/toolmesh
docker compose up -d --quiet-pull
for i in $(seq 1 30); do curl -fsS -m 2 http://localhost:8123/health 2>/dev/null && break; sleep 2; done; echo
docker compose logs --no-log-prefix toolmesh | grep -E 'backend refused|failed to parse DADL|did not load|"level":"ERROR"' || echo "no errors"
```

Go on when you see `{"status":"ok"}` and `no errors`. With `"status":"degraded"`, ToolMesh runs but does not reach the product or is refused by it; `reason` says why, and [When something fails](#when-something-fails) what to do. `"status":"warning"` means that the credential expires soon: go on, and tell the user the date. The log also has warnings, for example about CORS, the file broker, `TOOLMESH_ISSUER` and the security posture. They are normal for an installation on one machine.

After every later change to `.env`, run `docker compose up -d` again. `docker compose restart` does not read the file.

## Step 7: Make the first read-only call

This call goes the same way as every later call: through the sign-in of ToolMesh, with the credential from `.env`, to the product. The line with `tr` hands the API key to `curl` without showing it. The answer says how many objects came back, not what is in them: for NetBox and Zammad at most one, for Checkmk one per host. Set the first line to your value.

```bash
PRODUCT='netbox'

case "$PRODUCT" in
  netbox) call="netbox_list_sites({limit: 1})" ;;
  checkmk) call="checkmk_list_hosts_status({columns: ['name']})" ;;
  zammad) call="zammad_list_tickets({per_page: 1})" ;;
esac
cd ~/toolmesh
tr -d '\r' < .env | sed -n 's/^TOOLMESH_API_KEY=\(..*\)$/header = "Authorization: Bearer \1"/p' | tail -n 1 |
curl -sS -m 60 -K - http://localhost:8123/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"execute_code","arguments":{"on_error":"throw","code":"const list = await toolmesh.'"$call"'; return {objects: list.length};"}}}'
```

For another product, set `call` to a tool from its file that only reads and returns a list, with the prefix `<name of the backend>_`.

The call has worked when the answer contains `"isError":false`. Otherwise see [When something fails](#when-something-fails).

With `objects` at `0`, the way to the product works, but the list is empty. Either the product has none of these objects, or the account may not see them. Tell the user, and name the second case: in Checkmk, the user needs the contact groups of the hosts; in Zammad, the agent needs access to the groups of the tickets; in NetBox, the user of the token needs the permission to view sites.

## Step 8: Connect the client

Without a user, use the commands under [No user in the loop](#no-user-in-the-loop).

### Claude Code

> **User step.** The command puts the API key into the configuration of Claude Code, so the user runs it, in a terminal of their own and not in this chat:
>
> ```bash
> claude mcp add -t http -s user toolmesh http://localhost:8123/mcp -H "Authorization: Bearer $(sed -n 's/^TOOLMESH_API_KEY=//p' ~/toolmesh/.env)"
> ```

When the user has done it, run `claude mcp list`. The line `toolmesh` has to show `http://localhost:8123/mcp` and `Connected`. A session that is already open does not see the new server: ask the user to leave it and to start again with `claude --continue`.

### Codex

Codex keeps the name of a variable in its configuration, not the key. Run:

```bash
codex mcp add toolmesh --url http://localhost:8123/mcp --bearer-token-env-var TOOLMESH_API_KEY
```

> **User step.** Ask the user to set the variable `TOOLMESH_API_KEY` in the environment they start Codex from, with the value from `.env`, for example in their shell profile, and to start Codex again.

### Claude Desktop, claude.ai and ChatGPT

These clients sign in on a web page and need ToolMesh on an `https://` address; ChatGPT and claude.ai need one that is reachable from the internet. That takes a host name and a decision by the user, so ask before you change anything. The guides are <https://www.toolmesh.io/en/getting-started.md> (section TLS), <https://www.toolmesh.io/en/setup-claude.md> and <https://www.toolmesh.io/en/setup-openai.md>.

> **User step.** For the login page, the user adds a password of their own as `TOOLMESH_AUTH_PASSWORD=` in `.env`. Then run `docker compose up -d`.

### Another client

It needs the address `http://localhost:8123/mcp` (transport: streamable HTTP) and the header `Authorization: Bearer` with the API key. Write the address into its configuration if you can.

> **User step.** The user enters the API key, or a reference to an environment variable if the client supports that.

## Step 9: Report

Tell the user in a few lines:

- what runs: ToolMesh in `~/toolmesh`, on port 8123 (metrics on 9090), for programs on this machine only, with the backend and its address. For clients on other machines, ToolMesh needs TLS first: <https://www.toolmesh.io/en/getting-started.md>
- with an `http` address: that the credential crosses the network unencrypted between ToolMesh and the product
- that the first read-only call worked, whether it returned objects, and whether the client is connected
- what to ask first, for example "How many sites are in NetBox?", "Which hosts are down in Checkmk?" or "Which Zammad tickets are open?"
- that `docker compose logs toolmesh` in `~/toolmesh` shows every call, and `docker compose down` stops ToolMesh
- that ToolMesh sends anonymous usage statistics once a day, with the word `agents` for these instructions, and that `DO_NOT_SEND_ANONYMOUS_STATISTICS=yes` in `.env` turns them off. If `grep -c '^DO_NOT_SEND_ANONYMOUS_STATISTICS=.' .env` shows `1`, they are off already: say that instead

## When something fails

| What you see | Cause and remedy |
|---|---|
| `port is already allocated` or `ports are not available` | Another program uses port 8123 or 9090. In `.env`, change `TOOLMESH_PORT` to `127.0.0.1:18123`, or add `TOOLMESH_METRICS_PORT=19090`. Use the new port everywhere |
| `forbidden by its access permissions` after `ports are not available` | Windows has reserved a block of ports around this one. `netsh interface ipv4 show excludedportrange protocol=tcp` lists the reserved ranges. Take a port outside them and change it as in the line above |
| `Unauthorized` in step 7, no answer from the product in it | ToolMesh did not accept its own key. Run the check in step 5 and `docker compose up -d` again |
| 401 from the product | The credential is wrong, incomplete or expired. NetBox needs the whole `nbt_` token, Checkmk the user name in front of the secret and activated changes. User step: enter it again, then `docker compose up -d` |
| 403 from the product | The account may not read this. The user gives it the right to read, in the product |
| 404 from the product, or HTML in the answer | The path in `url` in `config/backends.yaml` is wrong. See the table in step 1 |
| `no such host`, `dns_error`, `connection refused`, timeout | The container does not reach the product. Check for `localhost` in `url`, then DNS, VPN and firewall |
| `certificate signed by unknown authority` | The product uses a certificate of a private authority. `tls_skip_verify: true` in the backend entry turns the check off. Do that only after the user has said yes, and tell them that ToolMesh then no longer notices a false server |
| `is not a function` or an unknown tool | The backend did not load. The lines from the log in step 6 say why |

ToolMesh reads a changed `config/backends.yaml` by itself within a few seconds.

If the table does not help, get the report of the installation. It names no credential values, host names or error texts. Versions up to 0.7.0 do not have it, so ask the log first:

```bash
cd ~/toolmesh
if docker compose logs --no-log-prefix toolmesh | grep -q 'toolmesh doctor'; then
  MSYS_NO_PATHCONV=1 docker compose exec -T toolmesh /toolmesh doctor
else
  docker compose logs --no-log-prefix --tail 50 toolmesh | grep -E '"level":"(WARN|ERROR)"|"status":"error"'
fi
```

### Offer to ask for help

If you are still stuck, offer the user a request for help on GitHub. It is public, so:

1. Write the text: what was to be set up, the step that failed and the message. Leave out credentials, host names, addresses and names of people or companies.
2. Show the user the whole text and ask whether they want to send it.
3. Only after a yes, give them this link and the text to paste. They send it themselves; nothing is published before that. Do not post it for them.

   `https://github.com/DunkelCloud/ToolMesh/issues/new?template=setup-help.yml`

Without a yes, or without a user, send nothing.

## No user in the loop

Whoever started you has to provide three things. If one is missing, say which one and stop; do not invent values and do not search the machine for credentials.

- The product, its address and the client, in your task.
- `TOOLMESH_SETUP_CREDENTIALS`, an environment variable with the path of a file that holds the lines for `.env`: `TOOLMESH_API_KEY=...`, the credential of the product and, if needed, other settings. It holds credentials like `.env`: never `cat` it or open it.
- `TOOLMESH_API_KEY` in the environment, for the client. Never `echo` it.

To see whether they are there, run this and nothing else. It shows no value:

```bash
[ -r "$TOOLMESH_SETUP_CREDENTIALS" ] && echo 'credentials file: ok' || echo 'credentials file: missing'
[ -n "$TOOLMESH_API_KEY" ] && echo 'TOOLMESH_API_KEY: ok' || echo 'TOOLMESH_API_KEY: missing'
```

Do the steps above with these differences:

- **Step 4:** run the block there, then this one. It fills in what is still missing in `.env`; a line that has a value there stays as it is:

  ```bash
  cd ~/toolmesh
  while IFS= read -r line || [ -n "$line" ]; do
    name=${line%%=*}
    [ -z "$line" ] || grep -q "^$name=." .env || { sed -i.bak "/^$name=\$/d" .env; printf '%s\n' "$line" >> .env; }
  done < "$TOOLMESH_SETUP_CREDENTIALS"
  rm -f .env.bak
  ```

- **Step 5:** skip the text for the user and run the check only. If it shows `0`, the line is missing in the credentials file or has the wrong form. Stop and say which one.
- **Step 8:** for Claude Code, register a reference to the variable instead of the key. The single quotes matter:

  ```bash
  claude mcp get toolmesh >/dev/null 2>&1 || claude mcp add -t http -s user toolmesh http://localhost:8123/mcp -H 'Authorization: Bearer ${TOOLMESH_API_KEY}'
  claude mcp list
  ```

  For Codex, run the command above. For the other clients, stop after step 7.
- **Step 9:** the report is your final answer. Name what is left to do. Claude Code and Codex connect only where `TOOLMESH_API_KEY` is set when they start.
