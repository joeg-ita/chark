FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY pkg pkg
COPY plugins plugins
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/joeg-ita/chark/internal/version.Version=$VERSION" -o /out/ ./cmd/chark-server
RUN mkdir -m 0700 /data

# Only the program and the certificate authorities, needed to clone over https.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/chark-server /chark-server
COPY --from=build --chown=65532:65532 /data /var/lib/chark
USER 65532:65532
VOLUME /var/lib/chark
EXPOSE 8080
ENV CHARK_SERVER_CONFIG=/etc/chark/chark-server.yml
ENTRYPOINT ["/chark-server"]
CMD ["serve"]
