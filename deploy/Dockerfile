# syntax=docker/dockerfile:1
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/p2p-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/p2p-server /usr/local/bin/p2p-server
EXPOSE 8443/tcp
EXPOSE 3478/udp
VOLUME ["/etc/p2p-transfer"]
ENTRYPOINT ["/usr/local/bin/p2p-server", "-config", "/etc/p2p-transfer/server.json"]
