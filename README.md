# OpenClaw OTel Collector

Collect OpenClaw metrics, logs and traces with OpenTelemetry Collector Contrib. Send metrics and logs to Grafana Cloud and route traces to Grafana Cloud, Jaeger and Better Stack through separate export queues.

![OpenClaw trace routing. OTLP spans enter the Collector, which filters and batches them before exporting to Grafana Cloud, Jaeger and Better Stack.](assets/readme/trace-routing.gif)

[Static SVG](assets/readme/trace-routing.svg)

## Telemetry routes

| Signal | Inputs | Processing | Destination |
| --- | --- | --- | --- |
| Metrics | OTLP, host, Docker | Resource detection and batching | Grafana Cloud |
| Logs | OTLP, Search Router, system services, Docker operations | Allowlisting, Watchlist correlation, and bounded, redacted operational records | Grafana Cloud |
| Traces | OTLP | Gateway diagnostic filtering and batching | Grafana Cloud, Jaeger and Better Stack |

[config.yaml](config.yaml) defines the receivers, processors and exporters. OTLP accepts gRPC on `4317` and HTTP on `4318`.

## Deployment

1. Pin the GitHub Release URL for `config.yaml` and its SHA-256. The release asset matches the source file at its Git tag.
2. Supply runtime values from [the example environment file](otel-collector.env.example). Set `OTEL_COLLECTOR_HOST_NAME` to the host identity used in file-based logs.
3. Make `jaeger:4318` reachable on the Collector’s Docker network. Point the Search Router input at a single Docker JSON log file and mount durable storage at `/var/lib/otelcol` to keep file offsets across restarts.
4. Keep ingress private and mount the configuration, host files and Docker logs read-only. Restrict Docker socket access to a trusted Collector because it grants control of the Docker daemon.

## Tests

The runtime tests validate the Collector configuration and the structured log policy in [event_policy.py](event_policy.py) using synthetic fixtures and a local Docker daemon. [collector-image.txt](collector-image.txt) pins the Contrib image used for validation.

```bash
docker pull "$(cat collector-image.txt)"
uv run --locked pytest -q -ra
uv run --locked ruff check
```
