# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# modernc.org/sqlite is pure Go, so the binary builds without cgo.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vxt ./cmd/vxt

FROM alpine:3.21
RUN adduser -D -u 10001 vxt && mkdir /data && chown vxt /data
COPY --from=build /out/vxt /usr/local/bin/vxt
COPY examples /examples
USER vxt
ENV VXT_DB=/data/vxt.db
VOLUME /data
ENTRYPOINT ["vxt"]
CMD ["--help"]
