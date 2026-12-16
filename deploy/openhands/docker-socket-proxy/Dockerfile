# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY main.go proxy.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/grimsel-docker-proxy .

FROM scratch
COPY --from=builder /out/grimsel-docker-proxy /grimsel-docker-proxy

ENV UPSTREAM_DOCKER_SOCK=/var/run/docker.sock \
    LISTEN_DOCKER_SOCK=/run/grimsel-docker-proxy/docker.sock \
    LISTEN_SOCK_MODE=0666 \
    TARGET_IMAGES=grimsel-box-openhands:local \
    TARGET_LABEL_KEY=sandbox_spec_id \
    TARGET_CONTAINER_PREFIX=oh-agent-server- \
    INJECT_SECURITY_OPT=seccomp=unconfined,apparmor=unconfined \
    INJECT_UNCONFINED_SYSTEMPATHS=true \
    INJECT_STATE_TMPFS=/tmp/grimsel-box-state:rw,mode=1777,exec;/tmp/grimsel-agent-home:rw,mode=1777 \
    SCOPED_CONTAINER_ACCESS=true

HEALTHCHECK --interval=5s --timeout=3s --start-period=3s --retries=5 \
  CMD ["/grimsel-docker-proxy", "-healthcheck"]

ENTRYPOINT ["/grimsel-docker-proxy"]
