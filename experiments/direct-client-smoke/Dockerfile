# Test fixture image only. No user credentials or production host mounts.
FROM golang:1.27.4-bookworm AS shell-build
RUN mkdir -p /out && GOBIN=/out go install github.com/jaenster/remote-shell-mcp/cmd/remote-shell-mcp@e2e35f639e29c9fa152ee0abf1e1bfeb6b6dd5f5 && GOBIN=/out go install github.com/jaenster/remote-shell-mcp/cmd/remote-shell-mcpd@e2e35f639e29c9fa152ee0abf1e1bfeb6b6dd5f5
FROM node:22-bookworm-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 openssh-server sudo openssl curl unzip ca-certificates procps iproute2 && rm -rf /var/lib/apt/lists/*
RUN set -eu; case "$(uname -m)" in x86_64) arch=amd64;; aarch64) arch=arm64;; *) exit 2;; esac; cd /tmp; file="rclone-v1.76.0-linux-$arch.zip"; curl -fsSLo "$file" "https://downloads.rclone.org/v1.76.0/$file"; curl -fsSLo SHA256SUMS https://downloads.rclone.org/v1.76.0/SHA256SUMS; grep -E " [*]?$file$" SHA256SUMS | sha256sum -c -; unzip -q "$file"; install -m 755 "rclone-v1.76.0-linux-$arch/rclone" /usr/local/bin/rclone; rm -rf "$file" SHA256SUMS "rclone-v1.76.0-linux-$arch"
RUN npm install --prefix /opt/rclone-mcp --no-audit --no-fund rclone-mcp@2.1.0 && npm cache clean --force
COPY --from=shell-build /out/ /usr/local/bin/
COPY qualified/experiments/storage-shell-mcp/probe.py /app/probe.py
COPY experiments/direct-client-smoke/direct_fixture.py /app/direct_fixture.py
# Reuse the exact R5 fixture setup/cleanup and protocol client. A single
# additional lane switches it from a terminating probe to a leased server.
RUN python3 -c 'from pathlib import Path;p=Path("/app/probe.py");s=p.read_text();n="        else:raise RuntimeError(\"invalid lane\")";assert s.count(n)==1;p.write_text(s.replace(n,"        elif lane==\"direct\":\n            import direct_fixture\n            direct_fixture.serve(globals())\n"+n))' && python3 -m py_compile /app/probe.py /app/direct_fixture.py
ENV RCLONE_MCP_BIN=/opt/rclone-mcp/node_modules/.bin/rclone-mcp RCLONE_MCP_VERSION=2.1.0 REMOTE_SHELL_BIN=/usr/local/bin/remote-shell-mcp REMOTE_SHELL_DAEMON=/usr/local/bin/remote-shell-mcpd
ENTRYPOINT ["python3","/app/probe.py","direct","/evidence"]
