# syntax=docker/dockerfile:1
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o /out/app.wasm ./cmd/wasm \
 && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /out/

FROM caddy:2-alpine
COPY Caddyfile /etc/caddy/Caddyfile
COPY web/ /srv/
COPY --from=build /out/ /srv/
EXPOSE 8080
