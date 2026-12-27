# Build from the sensor/ module root:
#   docker build -f console/deploy/uploader/Dockerfile -t galaxy-body-uploader .
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/galaxy-body-uploader ./console/cmd/galaxy-body-uploader

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/galaxy-body-uploader /usr/local/bin/galaxy-body-uploader
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/galaxy-body-uploader"]
