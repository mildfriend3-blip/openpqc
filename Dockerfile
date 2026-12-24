FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openpqc ./cmd/openpqc \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pqcverify ./cmd/pqcverify

FROM scratch
COPY --from=builder /out/openpqc /openpqc
COPY --from=builder /out/pqcverify /pqcverify
COPY --from=builder /src/spec /spec
COPY --from=builder /src/policies /policies
ENTRYPOINT ["/openpqc"]
