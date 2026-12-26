# syntax=docker/dockerfile:1.7
# GPU node with the installer. Build from the repository root:
#   docker build -f deploy/onboarding/docker/Dockerfile -t trueopen-gpu-node .
# It holds no keys, no model files and no inference engine; see ../README.md.
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/TrueOpen/cortex/internal/buildinfo.Version=${VERSION}" -o /out/ ./cmd/cortexd ./cmd/cortexctl

FROM ubuntu:24.04
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 python3-venv openssl stunnel4 ca-certificates mount libgomp1 libglib2.0-0 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ /opt/onboarding/bin/
COPY deploy/onboarding/ /opt/onboarding/
VOLUME /data
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["/opt/onboarding/docker/entrypoint.sh"]
