FROM scratch
COPY upstream /upstream
COPY provider-meta /provider-meta
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/upstream"]
