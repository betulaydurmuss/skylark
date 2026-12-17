FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/skylark ./cmd/skylark

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/skylark /usr/local/bin/skylark
USER nonroot:nonroot
EXPOSE 8763
ENTRYPOINT ["/usr/local/bin/skylark"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8763", "-listen-any"]
