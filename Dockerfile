FROM golang:1.26-alpine AS build
RUN apk add --no-cache build-base ca-certificates
WORKDIR /src
COPY go.* ./
RUN go mod download
COPY LICENSE LICENSE.sha256 ./
RUN sha256sum -c LICENSE.sha256
COPY assets.go ./
COPY web web
COPY cmd cmd
COPY internal internal
COPY scripts/notices.sh scripts/
RUN sh scripts/notices.sh > /THIRD_PARTY.txt
RUN --mount=type=cache,target=/root/.cache/go-build go vet ./... && go test ./... && go build -trimpath -ldflags="-s -w -linkmode external -extldflags -static" -o /ds-logport ./cmd/ds-logport && mkdir /data
FROM scratch
COPY --from=build /src/LICENSE /LICENSE
COPY --from=build /THIRD_PARTY.txt /THIRD_PARTY.txt
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build --chown=65532:65532 /data /data
COPY --from=build /ds-logport /ds-logport
USER 65532:65532
EXPOSE 8080 5514/udp 5514
ENTRYPOINT ["/ds-logport"]
