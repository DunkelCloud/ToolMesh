# The machine an agent sets ToolMesh up on: Debian with Git, Docker (a daemon
# of its own inside the container) and the agents. Runs privileged, because the
# inner Docker daemon needs it.
FROM docker:29-dind AS docker

FROM node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git iptables jq openssl procps ripgrep socat \
 && rm -rf /var/lib/apt/lists/*
COPY --from=docker \
     /usr/local/bin/containerd-shim-runc-v2 /usr/local/bin/ctr /usr/local/bin/dind \
     /usr/local/bin/docker /usr/local/bin/docker-init /usr/local/bin/docker-proxy \
     /usr/local/bin/dockerd /usr/local/bin/runc /usr/local/bin/
COPY --from=docker /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins

ARG CLAUDE_CODE_VERSION=latest
ARG CODEX_VERSION=latest
RUN npm install -g --no-fund --no-audit \
      "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" "@openai/codex@${CODEX_VERSION}"

# rec runs one command line as a shell would and keeps what it prints, for
# runs that are driven from outside (-agents manual).
RUN printf '#!/bin/bash\n{ echo "\\$ $1"; bash -lc "$1"; echo "[exit $?]"; } 2>&1 | tee -a /home/dev/transcript.log\n' > /usr/local/bin/rec \
 && chmod +x /usr/local/bin/rec \
 && groupadd docker && useradd -m -s /bin/bash -G docker dev

# The names of the test instances are known to the DNS server of the outer
# Docker, which only answers inside this container. The relay on the bridge of
# the inner Docker makes it answer the containers in here as well. The option
# "ndots" goes: with it, the inner Docker keeps names without a dot to itself.
RUN printf '#!/bin/sh\necho nameserver 127.0.0.11 > /etc/resolv.conf\n(until socat UDP4-LISTEN:53,bind=172.17.0.1,fork UDP4:127.0.0.11:53 2>/dev/null; do sleep 0.2; done) &\nexec dind dockerd --log-level=error --bip=172.17.0.1/24 --dns=172.17.0.1\n' > /usr/local/bin/sandbox \
 && chmod +x /usr/local/bin/sandbox

VOLUME /var/lib/docker
CMD ["sandbox"]
