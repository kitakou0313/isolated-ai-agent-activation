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

FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS agent
ARG CHROME=159.0.8154.112-1
ARG CODEX=0.180.0
ARG MCP=1.17.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl fonts-noto-cjk fonts-noto-color-emoji \
      novnc openbox tigervnc-standalone-server tigervnc-tools websockify \
 && arch=$(dpkg --print-architecture) \
 && curl -fsSL -o /tmp/chrome.deb "https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/google-chrome-stable_${CHROME}_${arch}.deb" \
 && apt-get install -y --no-install-recommends /tmp/chrome.deb \
 && apt-get purge -y curl && rm -rf /tmp/* /var/lib/apt/lists/*
RUN npm install -g "@openai/codex@${CODEX}" "chrome-devtools-mcp@${MCP}" && rm -rf /root/.npm /tmp/*
RUN usermod -l agent -d /home/agent node && groupmod -n agent node
COPY image/chrome-policy.json /etc/opt/chrome/policies/managed/iaa.json
COPY image/instructions.md /etc/iaa/instructions.md
COPY image/requirements.toml /etc/codex/requirements.toml
COPY image/openbox.xml /etc/iaa/openbox.xml
COPY image/entrypoint.sh /usr/local/bin/iaa-entrypoint
COPY --from=guard /iaa-guard /usr/local/bin/iaa-guard
RUN chmod 755 /usr/local/bin/iaa-entrypoint && chmod -R a+rX /etc/iaa /etc/codex /etc/opt/chrome
USER agent
WORKDIR /home/agent
ENTRYPOINT ["iaa-entrypoint"]
