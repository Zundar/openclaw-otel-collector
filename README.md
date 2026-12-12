# OpenClaw OTel Collector

OpenTelemetry Collector Contrib configuration for OpenClaw operational metrics, logs and traces.

- Accepts OTLP over gRPC and HTTP and collects host and Docker metrics.
- Filters Gateway diagnostics and projects operational logs into bounded, redacted records.
- Sends metrics and logs to Grafana Cloud. Traces have separate export queues for Grafana Cloud, Jaeger and Better Stack.

`config.yaml` is the Collector configuration shipped as a GitHub Release asset.
`event_policy.py` defines the structured log policy checked by the tests.
`collector-image.txt` pins the upstream Contrib image used in validation.

## Deployment inputs

Supply runtime values using [the example environment file](otel-collector.env.example).
Set `OTEL_COLLECTOR_HOST_NAME` to the host identity used in file-based logs.
The configuration expects `jaeger:4318` on the Collector's Docker network, and the
Search Router input must point to a single Docker JSON log file. Mount durable
storage at `/var/lib/otelcol` to keep the file log offsets across restarts.
Keep the configuration, host files and Docker log mounts read-only. Docker socket
access grants control over the Docker daemon, so the deployment must restrict it
to a trusted Collector and keep ingress private.

Pin the release URL and the SHA-256 of `config.yaml` in your deployment.
Each release publishes the same bytes as the source file at its Git tag.

## Tests

The runtime tests use synthetic fixtures and a local Docker daemon.

```bash
docker pull "$(cat collector-image.txt)"
uv run --locked pytest -q -ra
uv run --locked ruff check
```
