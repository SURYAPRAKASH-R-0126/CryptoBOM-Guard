# Multi-stage Dockerfile packaging the full CryptoBOM-Guard engine
FROM rust:1.85-bookworm AS rust-builder
WORKDIR /src/scanner-rs
COPY scanner-rs/ .
RUN cargo build --release

FROM golang:1.24-bookworm AS go-builder
WORKDIR /src/tls-sniffer-go
COPY tls-sniffer-go/ .
RUN CGO_ENABLED=0 go build -o /out/tls-sniffer .

FROM node:22-bookworm-slim AS ui-builder
WORKDIR /src/dashboard-ui
COPY dashboard-ui/package*.json ./
RUN npm ci
COPY dashboard-ui/ .
RUN npm run build

FROM python:3.12-slim AS runtime
WORKDIR /app
RUN pip install --no-cache-dir "cyclonedx-python-lib[json-validation]"
COPY --from=rust-builder /src/scanner-rs/target/release/cryptobom-scanner /usr/local/bin/cryptobom-scanner
COPY --from=go-builder /out/tls-sniffer /usr/local/bin/tls-sniffer
COPY *.py ./
COPY --from=ui-builder /src/dashboard-ui/dist /app/dashboard-dist
COPY samples /app/samples
CMD ["cryptobom-scanner", "--target", "/scan", "--output", "/out/cbom-rust.json", "--owners", "/config/owners.json"]
