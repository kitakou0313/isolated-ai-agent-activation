# Versions are pinned on purpose: after changing one, run the e2e tests.
FROM golang:1.26-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045 AS guard
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /iaa-guard ./cmd/iaa-guard

FROM scratch AS gateway
COPY --from=guard /iaa-guard /iaa-guard
COPY --from=guard /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
USER 65532:65532
ENTRYPOINT ["/iaa-guard"]

# What every agent image has in common, except for the parts that change often.
FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS agent-base
ARG CHROME=159.0.8154.112-1
ARG MCP=1.17.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl fonts-noto-cjk fonts-noto-color-emoji \
      novnc openbox tigervnc-standalone-server tigervnc-tools websockify \
 && arch=$(dpkg --print-architecture) \
 && curl -fsSL -o /tmp/chrome.deb "https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/google-chrome-stable_${CHROME}_${arch}.deb" \
 && apt-get install -y --no-install-recommends /tmp/chrome.deb \
 && apt-get purge -y curl && rm -rf /tmp/* /var/lib/apt/lists/*
RUN npm install -g "chrome-devtools-mcp@${MCP}" && rm -rf /root/.npm /tmp/*
RUN usermod -l agent -d /home/agent node && groupmod -n agent node && install -d -o agent -g agent -m 700 /home/agent
WORKDIR /home/agent
ENTRYPOINT ["iaa-entrypoint"]

FROM scratch AS agent-files
COPY --chmod=644 image/chrome-policy.json /etc/opt/chrome/policies/managed/iaa.json
COPY --chmod=644 image/instructions.md image/openbox.xml /etc/iaa/
COPY --chmod=755 image/entrypoint.sh /usr/local/bin/iaa-entrypoint
COPY --from=guard /iaa-guard /usr/local/bin/iaa-guard

# One stage per agent, named agent-<name in the config>.
FROM agent-base AS agent-codex
ARG CODEX=0.180.0
RUN npm install -g "@openai/codex@${CODEX}" && rm -rf /root/.npm /tmp/*
COPY --chmod=644 image/codex/requirements.toml /etc/codex/requirements.toml
COPY --from=agent-files / /
USER agent

FROM agent-base AS agent-claude
ARG CLAUDE=2.1.357
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE}" && rm -rf /root/.npm /tmp/*
COPY --chmod=644 image/claude/managed-mcp.json image/claude/managed-settings.json /etc/claude-code/
COPY --from=agent-files / /
USER agent
