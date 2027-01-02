# syntax=docker/dockerfile:1

FROM golang:1.26-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    make \
    bpftool \
    libbpf-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Expects bpf/headers/vmlinux.h to be generated on the target Linux host
# (`make vmlinux`) or provided via build context before `make generate`.
RUN make generate && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ringwatch ./cmd/ringwatch

FROM gcr.io/distroless/static-debian12

WORKDIR /etc/ringwatch
COPY --from=builder /out/ringwatch /usr/local/bin/ringwatch
COPY rules/default.yaml /etc/ringwatch/rules/default.yaml

ENTRYPOINT ["/usr/local/bin/ringwatch"]
CMD ["--rules", "/etc/ringwatch/rules/default.yaml"]
