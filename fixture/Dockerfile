# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# renovate: datasource=github-tags depName=traefik/whoami
ARG APP_VERSION=v1.11.0
ARG APP_COMMIT=7e57190724ca7c0a74aa7f878b6cefe13b11994f

FROM dhi.io/golang:1.26-dev@sha256:1b67e5ba98ad99ef3822ff47ee24e01ce5a15c00985006730361eab247dd8a27 AS build
ARG APP_VERSION
ARG APP_COMMIT
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly
WORKDIR /src
RUN git clone --depth 1 --branch "${APP_VERSION}" https://github.com/traefik/whoami.git . \
 && test "$(git rev-parse HEAD)" = "${APP_COMMIT}" \
 && go mod download \
 && go build -trimpath -ldflags=-s -o /out/whoami .
# Licence notices of everything linked into the binary (STANDARD 9.1): each module's LICENSE/NOTICE, plus the Go
# runtime's BSD-3 text (the DHI toolchain image ships no GOROOT/LICENSE; its vendored golang.org/x/sys carries the same Go Authors text).
RUN mkdir -p /out/licenses \
 && go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . > /tmp/mods \
 && sort -u -o /tmp/mods /tmp/mods \
 && while read -r path dir; do \
      for f in "${dir}"/LICENSE* "${dir}"/COPYING* "${dir}"/NOTICE*; do \
        if [ -f "${f}" ]; then install -D -m 0444 "${f}" "/out/licenses/${path}/$(basename "${f}")"; fi; \
      done; \
    done < /tmp/mods \
 && install -D -m 0444 "$(go env GOROOT)/src/cmd/vendor/golang.org/x/sys/LICENSE" /out/licenses/golang-go/LICENSE \
 && test -f /out/licenses/github.com/gorilla/websocket/LICENSE

FROM dhi.io/static:20250419@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c
ARG APP_VERSION
ARG APP_COMMIT
LABEL org.opencontainers.image.source="https://github.com/D10Scot/hardened-images" \
      org.opencontainers.image.title="hardened-fixture" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${APP_COMMIT}"
COPY --from=build --chown=65532:65532 --chmod=0555 /out/whoami /usr/local/bin/whoami
COPY --from=build --chown=65532:65532 /src/LICENSE /usr/share/doc/whoami/LICENSE
COPY --from=build --chown=65532:65532 /out/licenses/ /usr/share/doc/whoami/third-party/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/whoami"]
CMD ["--port", "8080"]
