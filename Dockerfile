FROM golang:1.27-alpine AS builder
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openpqc ./cmd/openpqc \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pqcverify ./cmd/pqcverify

FROM scratch
LABEL org.opencontainers.image.title="OpenPQC" \
      org.opencontainers.image.description="Open Post-Quantum Migration Infrastructure (CBOM, probe, policy, DSSE evidence, CI/K8s gate)" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/openpqc /openpqc
COPY --from=builder /out/pqcverify /pqcverify
COPY --from=builder /src/spec /spec
COPY --from=builder /src/policies /policies
USER 65532:65532
ENTRYPOINT ["/openpqc"]
