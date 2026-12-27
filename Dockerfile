# The build runs on the machine that makes the image, for the platform of the image.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY pkg pkg
COPY plugins plugins
COPY scripts/licenses.sh scripts/
COPY LICENSE /licenses/
RUN scripts/licenses.sh > /licenses/THIRD_PARTY_LICENSES
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X github.com/joeg-ita/chark/internal/version.Version=$VERSION" -o /out/ ./cmd/chark-server
RUN mkdir -m 0700 /data

# Only the program, the licenses and the certificate authorities, needed to clone over https.
FROM scratch
LABEL org.opencontainers.image.source=https://github.com/joeg-ita/chark
LABEL org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /licenses /licenses
COPY --from=build /out/chark-server /chark-server
COPY --from=build --chown=65532:65532 /data /var/lib/chark
USER 65532:65532
VOLUME /var/lib/chark
EXPOSE 8080
ENV CHARK_SERVER_CONFIG=/etc/chark/chark-server.yml
ENTRYPOINT ["/chark-server"]
CMD ["serve"]
