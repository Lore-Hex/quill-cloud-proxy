FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY tools/kms-denial-probe/ ./tools/kms-denial-probe/
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -tags cloud_aws -o /probe ./tools/kms-denial-probe

FROM scratch
COPY --from=build /probe /probe
ENTRYPOINT ["/probe"]
