# syntax=docker/dockerfile:1

FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mint ./cmd/mint \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/resource ./cmd/resource

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/mint /out/resource /app/
COPY configs/docker-demo.yaml /app/configs/docker-demo.yaml
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/app/mint"]
CMD ["-config", "/app/configs/docker-demo.yaml"]
