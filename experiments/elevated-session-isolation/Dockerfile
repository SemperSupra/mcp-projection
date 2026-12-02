# Separate unprivileged controller, used only inside public synthetic CI.
FROM ubuntu:24.04
COPY remote-shell-mcp remote-shell-mcpd /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/remote-shell-mcpd"]
