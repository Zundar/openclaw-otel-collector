from __future__ import annotations

import ast
import importlib.util
import json
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml


SERVICE = Path(__file__).parents[1]
event_policy_spec = importlib.util.spec_from_file_location("otel_event_policy", SERVICE / "event_policy.py")
event_policy = importlib.util.module_from_spec(event_policy_spec)
event_policy_spec.loader.exec_module(event_policy)
EVENT_POLICY = event_policy.EVENT_POLICY
compile_event_policy = event_policy.compile_event_policy
validate_event_policy_statements = event_policy.validate_event_policy_statements


def test_collector_config_keeps_metrics_bounded_and_host_scoped() -> None:
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))

    host = config["receivers"]["host_metrics"]
    docker = config["receivers"]["docker_stats"]
    exporter = config["exporters"]["otlp_http/grafana_cloud"]
    pipeline = config["service"]["pipelines"]["metrics"]

    assert host["root_path"] == "/hostfs"
    assert host["collection_interval"] == "60s"
    assert set(host["scrapers"]) == {"cpu", "disk", "filesystem", "load", "memory", "paging"}
    assert docker["api_version"] == "1.44"
    assert docker["collection_interval"] == "60s"
    assert docker["metrics"] == {
        "container.pids.count": {"enabled": True},
        "container.pids.limit": {"enabled": True},
    }
    assert exporter["sending_queue"]["queue_size"] == 256
    assert exporter["retry_on_failure"]["max_elapsed_time"] == "60s"
    assert pipeline["receivers"] == ["host_metrics", "docker_stats", "otlp"]
    assert pipeline["processors"] == ["memory_limiter", "resource_detection", "batch"]


def test_collector_owns_otlp_ingress_and_independent_trace_exports() -> None:
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))

    otlp = config["receivers"]["otlp"]["protocols"]
    assert otlp["grpc"]["endpoint"] == "0.0.0.0:4317"
    assert otlp["http"]["endpoint"] == "0.0.0.0:4318"

    pipeline = config["service"]["pipelines"]["traces"]
    assert pipeline["receivers"] == ["otlp"]
    assert pipeline["processors"] == ["memory_limiter", "filter/gateway_diagnostics", "batch"]
    assert pipeline["exporters"] == [
        "otlp_http/grafana_cloud_traces",
        "otlp_http/jaeger",
        "otlp_http/betterstack_traces",
    ]
    for exporter_name in pipeline["exporters"]:
        exporter = config["exporters"][exporter_name]
        assert exporter["sending_queue"]["queue_size"] == 256
        assert exporter["retry_on_failure"]["max_elapsed_time"] == "60s"

    assert config["exporters"]["otlp_http/jaeger"]["endpoint"] == "http://jaeger:4318"

    betterstack = config["exporters"]["otlp_http/betterstack_traces"]
    assert betterstack["endpoint"] == "${env:BETTERSTACK_OTLP_ENDPOINT}"
    assert betterstack["headers"] == {
        "Authorization": "Bearer ${env:BETTERSTACK_OTLP_SOURCE_TOKEN}"
    }
    assert "otlp_http/betterstack_traces" not in config["service"]["pipelines"]["metrics"]["exporters"]


def test_collector_does_not_claim_host_network_from_its_own_namespace() -> None:
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))

    # `network` reads /hostfs/proc/net, which is a magic symlink to self/net and
    # therefore reports the Collector container's network namespace, not the host.
    # DEV-13 removed it so Grafana never claims host network parity it cannot prove.
    assert "network" not in config["receivers"]["host_metrics"]["scrapers"]


def test_logs_are_allowlisted_bounded_and_trace_ids_are_not_labels() -> None:
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    assert "filelog/openclaw" not in config["receivers"]
    filelog = config["receivers"]["filelog/search_router"]
    assert filelog["include"] == ["${env:SEARCH_ROUTER_DOCKER_LOG_PATH}"]
    assert filelog["start_at"] == "end"
    assert filelog["storage"] == "file_storage/logs"
    assert filelog["operators"][1]["field"] == 'resource["service.name"]'
    assert filelog["operators"][2]["parse_from"] == "attributes.log"
    assert [operator["to"] for operator in filelog["operators"][3:5]] == ["attributes.trace_id", "attributes.span_id"]
    assert [operator["if"] for operator in filelog["operators"][3:5]] == [
        "attributes.traceId != nil",
        "attributes.spanId != nil",
    ]
    assert config["service"]["extensions"][-1] == "file_storage/logs"
    assert "trace_id" not in str(config["exporters"])
    allowlist = config["processors"]["filter/logs_allowlist"]
    assert allowlist["error_mode"] == "propagate"
    assert len(allowlist["logs"]["log_record"]) == 3
    conditions = "\n".join(allowlist["logs"]["log_record"])
    assert 'resource.attributes["service.name"]' in conditions
    assert 'attributes["openclaw.event"]' in conditions
    for event in (
        "watchlist.command.started",
        "watchlist.command.finished",
        "watchlist.command.failed",
    ):
        assert event in conditions
    logs = config["service"]["pipelines"]["logs"]
    assert logs["receivers"] == ["otlp", "filelog/search_router"]
    assert logs["processors"] == [
        "memory_limiter",
        "filter/logs_allowlist",
        "transform/watchlist_correlation",
        "batch",
    ]
    assert logs["exporters"] == ["otlp_http/grafana_cloud"]
    correlation = config["processors"]["transform/watchlist_correlation"]
    statements = correlation["log_statements"][-1]["statements"]
    assert statements == [
        'set(attributes["trace_id"], attributes["openclaw.correlation_trace_id"]) where attributes["openclaw.correlation_trace_id"] != nil',
        'delete_key(attributes, "openclaw.correlation_trace_id")',
        'set(attributes["span_id"], attributes["openclaw.correlation_span_id"]) where attributes["openclaw.correlation_span_id"] != nil',
        'delete_key(attributes, "openclaw.correlation_span_id")',
    ]
    assert "labels" not in str(correlation).lower()


def test_log_allowlist_drops_other_openclaw_and_preserves_search_router() -> None:
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    conditions = config["processors"]["filter/logs_allowlist"]["logs"]["log_record"]
    assert conditions[0].startswith('resource.attributes["service.name"] != "search-router"')
    assert 'resource.attributes["service.name"] != "rental-watch"' in conditions[0]
    assert conditions[1].startswith('resource.attributes["service.name"] == "openclaw-gateway"')

    allowed_events = {
        "watchlist.command.started",
        "watchlist.command.finished",
        "watchlist.command.failed",
    }

    def allowed(service: str, attributes: dict[str, str]) -> bool:
        return service in {"search-router", "rental-watch"} or service == "openclaw-gateway" and attributes.get("openclaw.event") in allowed_events

    assert allowed("openclaw-gateway", {"openclaw.event": "watchlist.command.finished"})
    assert not allowed("openclaw-gateway", {"openclaw.event": "gateway.authenticated"})
    assert allowed("search-router", {"event": "search_router.request.completed"})
    assert allowed("rental-watch", {"event": "rental.tick"})


def test_search_router_logs_keep_optional_correlation_fields() -> None:
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    operators = config["receivers"]["filelog/search_router"]["operators"]

    def parse_record(payload: dict[str, str]) -> dict[str, dict[str, str]]:
        record = {"attributes": {"log": json.dumps(payload)}, "resource": {}}
        for operator in operators:
            if operator["type"] == "add":
                record["resource"]["service.name"] = operator["value"]
            elif operator["type"] == "json_parser":
                record["attributes"].update(json.loads(record["attributes"]["log"]))
            elif operator["type"] == "move":
                source = operator["from"].split(".", 1)[1]
                destination = operator["to"].split(".", 1)[1]
                condition = operator["if"].split(" != ", 1)[0].split(".", 1)[1]
                if record["attributes"].get(condition) is not None:
                    record["attributes"][destination] = record["attributes"].pop(source)
        return record

    correlated = parse_record(
        {
            "event": "search_router.request.completed",
            "traceId": "trace-123",
            "spanId": "span-456",
        }
    )
    assert correlated["resource"]["service.name"] == "search-router"
    assert correlated["attributes"]["trace_id"] == "trace-123"
    assert correlated["attributes"]["span_id"] == "span-456"
    assert "traceId" not in correlated["attributes"]
    assert "spanId" not in correlated["attributes"]

    uncorrelated = parse_record({"event": "search_router.request.completed"})
    assert uncorrelated["resource"]["service.name"] == "search-router"
    assert uncorrelated["attributes"]["event"] == "search_router.request.completed"
    assert "trace_id" not in uncorrelated["attributes"]
    assert "span_id" not in uncorrelated["attributes"]


def _pinned_image() -> str:
    return (SERVICE / "collector-image.txt").read_text().strip()


def _validate(image: str, config: Path, hostfs: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-e",
            "GRAFANA_CLOUD_OTLP_ENDPOINT=http://127.0.0.1:4318",
            "-e",
            "GRAFANA_CLOUD_OTLP_INSTANCE_ID=validation",
            "-e",
            "GRAFANA_CLOUD_OTLP_API_KEY=validation",
            "-e",
            "BETTERSTACK_OTLP_ENDPOINT=http://127.0.0.1:4318",
            "-e",
            "BETTERSTACK_OTLP_SOURCE_TOKEN=validation",
            "-v",
            f"{config}:/etc/otelcol-contrib/config.yaml:ro",
            "-v",
            f"{hostfs}:/hostfs:ro",
            image,
            "validate",
            "--config=/etc/otelcol-contrib/config.yaml",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def test_collector_config_is_valid_for_the_pinned_binary(tmp_path: Path) -> None:
    image = _pinned_image()
    assert "@sha256:" in image
    if shutil.which("docker") is None:
        pytest.skip("docker is required to validate against the pinned Collector image")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode != 0:
        pytest.skip(f"pinned Collector image not available locally: {image}")

    hostfs = tmp_path / "hostfs"
    hostfs.mkdir()
    (hostfs / "tmp" / "openclaw").mkdir(parents=True)
    (hostfs / "file-storage").mkdir()
    hostfs.chmod(0o755)

    ok = _validate(image, SERVICE / "config.yaml", hostfs)
    assert ok.returncode == 0, ok.stdout + ok.stderr

    broken = tmp_path / "broken.yaml"
    broken.write_text(
        (SERVICE / "config.yaml").read_text(encoding="utf-8").replace("host_metrics", "not_a_receiver"),
        encoding="utf-8",
    )
    rejected = _validate(image, broken, hostfs)
    assert rejected.returncode != 0
    assert "unknown type" in rejected.stdout + rejected.stderr


def test_health_daily_stage_source_projects_bounded_fields_in_pinned_collector(tmp_path: Path) -> None:
    image = _pinned_image()
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "image", "inspect", image], capture_output=True
    ).returncode != 0:
        pytest.skip("pinned Collector image and docker are required for the runtime fixture")

    config_source = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    fixture.chmod(0o755)
    token = "FIXTURE_TOKEN_4a9e2d"
    path = "/private/fixture-health-path-7c21"
    music_completed = json.dumps({
        "memory_peak_bytes": 67108864, "memory_measurement_source": "cgroup_v2",
        "memory_measurement_scope": "worker_unit", "memory_measurement_coverage": "current_attempt",
        "memory_unit": "bytes",
        "event": "music.generation.completed", "job_id": "a" * 32,
        "model_family": "local_stable_audio_3", "model_revision": "b" * 40,
        "audio_seconds": 60, "inference_wall_seconds": 42.125,
        "assembly_wall_seconds": 0.75, "total_wall_seconds": 44.0,
        "status": "done", "delivery_status": "delivered", "timing_coverage": "complete",
    }, sort_keys=True, separators=(",", ":"))
    music_failed = json.dumps({
        "event": "music.generation.failed", "job_id": "c" * 32,
        "model_family": "local_stable_audio_3", "model_revision": "b" * 40,
        "audio_seconds": 60, "inference_wall_seconds": 12.5,
        "assembly_wall_seconds": 0, "total_wall_seconds": 13,
        "status": "failed", "delivery_status": "pending", "timing_coverage": "complete",
        "error_reason": "generation_failed", "error_message": "safe upstream diagnostic",
    }, sort_keys=True)
    def travel_line(status="success", failures=0, level="INFO", service="travel-assistant-pipeline", payload=None, second=13):
        event = json.dumps({"event": "travel.pipeline.completed", "failures": failures, "status": status}, sort_keys=True, separators=(",", ":")) if payload is None else payload
        return f"2026-10-07T13:30:{second:02d}Z example-host {service}[129]: 2026-10-07 13:30:{second:02d},123 [{level}] {event}"

    travel_lines = [
        travel_line(), travel_line("partial", 2, "ERROR"), travel_line("failed", 0, "ERROR"),
        travel_line("skipped", 0, "WARNING"), travel_line("dry_run"),
        travel_line(failures=2), travel_line(level="ERROR"),
        travel_line("dry_run", level="ERROR"), travel_line("skipped", level="INFO"),
        travel_line("skipped", 1, "WARNING"), travel_line("dry_run", 1),
        travel_line("partial", 0, "ERROR"), travel_line("partial", 1), travel_line("failed", level="INFO"),
        travel_line("skipped", 0, "WARNING", second=20),
        travel_line(service="other-service"), travel_line(second=20),
        travel_line(service="other-service", payload="ERROR travel.pipeline.completed reason=database_locked token=FIXTURE_OTHER_522", second=21),
        travel_line(service="other-service", payload="INFO travel.pipeline.completed harmless mention", second=22),
        travel_line(payload="ERROR reason=database_locked PNR=PRIVATE_PNR_522 Gmail=PRIVATE_GMAIL_522", second=23),
        travel_line(payload="Traceback PRIVATE_STDERR_522", second=20),
    ]
    for payload in (
        '{"event":"travel.pipeline.completed","failures":0,"status":"success","pnr":"PRIVATE_PNR_519"}',
        '{"event":"travel.pipeline.completed","failures":0,"status":"success"} PRIVATE_TRIP_519',
        '{"event":"travel.pipeline.completed","failures":0,"failures":1,"status":"success"}',
        '{"event":"travel.pipeline.completed","failures":false,"status":"success"}',
        '{"event":"travel.pipeline.completed","failures":-1,"status":"success"}',
        '{"event":"travel.pipeline.completed","failures":0.1,"status":"success"}',
        '{"event":"travel.pipeline.completed","failures":0,"status":"PRIVATE_STATUS_519"}',
        '{"event":"travel.pipeline.completed", broken PRIVATE_JSON_519',
        "Run-once finished: {'failures': 0, 'trip_ids': ['PRIVATE_TRIP_519']}",
        "Traceback exception token=FIXTURE_TRAVEL_SECRET PRIVATE_EXCEPTION_519",
    ):
        travel_lines.append(travel_line(payload=payload))

    cleanup_event = {"event": "music.cleanup.completed", "outcome": "success",
                     "count": 0, "deleted_count": 0, "errors": 0, "bytes": 0}
    cleanup_payloads = [
        cleanup_event,
        dict(cleanup_event, event="music.cleanup.incomplete", outcome="partial", errors=2),
        {"event": "music.cleanup.failed", "outcome": "failed"},
    ]
    invalid_cleanup = [
        {"bytes": 0, "candidates": [], "count": 0, "deleted_count": 0, "errors": 0},
        {"errors": 0},
        *[dict(cleanup_event, **{key: "PRIVATE_CLEANUP_528"}) for key in ("candidates", "path", "token", "outcome", "event")],
        *[dict(cleanup_event, errors=value) for value in ("0", False, -1, 0.5, None, [], {}, 9007199254740992)],
        dict(cleanup_event, errors=1), dict(cleanup_event, deleted_count=1),
        dict(cleanup_event, count=False), dict(cleanup_event, bytes=-1),
        dict(cleanup_event, deleted_count="0"), dict(cleanup_event, bytes=9007199254740992),
        dict(cleanup_event, path="PRIVATE_CLEANUP_528" * 100),
        dict(cleanup_event, event="music.cleanup.incomplete", outcome="partial"),
        dict(cleanup_event, event="music.cleanup.failed", outcome="failed"),
    ]
    cleanup_lines = [
        f"2026-10-07T13:31:{i:02d}Z example-host music-generation-cleanup[130]: {json.dumps(payload)}"
        for i, payload in enumerate(cleanup_payloads + invalid_cleanup)
    ]
    cleanup_lines += [
        '2026-10-07T13:31:40Z example-host music-generation-cleanup[130]: {broken PRIVATE_CLEANUP_528 error',
        '2026-10-07T13:31:41Z example-host music-generation-cleanup[130]: Traceback exception PRIVATE_CLEANUP_528',
        f'2026-10-07T13:31:42Z example-host other-service[130]: {json.dumps(dict(cleanup_event, token="PRIVATE_CLEANUP_528"))}',
        f'2026-10-07T13:31:43Z example-host other-service[130]: {json.dumps(cleanup_event)}',
        f'2026-10-07T13:31:44Z example-host stdout[130]: {json.dumps(cleanup_event)}',
        *[f'2026-10-07T13:31:45Z example-host music-generation-cleanup[130]: {json.dumps(dict(cleanup_event, bytes=b))}' for b in (8899, 8898)],
    ]

    escaped_cleanup = json.dumps(dict(cleanup_event, candidates=["/PRIVATE_CLEANUP_528/file.mp3"])).replace("music.cleanup.completed", r"music\u002ecleanup\u002ecompleted")
    cleanup_lines += [
        f'2026-10-07T13:31:46Z example-host {service}[130]: {escaped_cleanup}'
        for service in ("other-service", "stdout")
    ] + [
        f'2026-10-07T13:31:49Z example-host {service}[130]: {escaped_cleanup[:-1]}'
        for service in ("other-service", "stdout")
    ] + [
        '2026-10-07T13:31:50Z example-host other-service[130]: {"event":"started cleanup", broken PRIVATE_CLEANUP_528',
        '2026-10-07T13:31:47Z example-host music-generation-cleanup[130]: ["started cleanup"]',
        '2026-10-07T13:31:48Z example-host music-generation-cleanup[130]: "started cleanup"',
    ]

    cleanup_lines += [
        '2026-10-07T13:32:01Z example-host other-service[130]: [ERROR] database is locked',
        '2026-10-07T13:32:02Z example-host other-service[130]: [WARNING] database is locked',
        '2026-10-07T13:32:03Z example-host other-service[130]: ["database is locked"]',
        f'2026-10-07T13:32:04Z example-host other-service[130]: [{escaped_cleanup}]',
        f'2026-10-07T13:32:05Z example-host other-service[130]: [{escaped_cleanup[:-1]}',
    ]

    (fixture / "syslog").write_text(
        "\n".join(
            (
                "2026-10-07T13:30:00Z example-host health-daily[123]: health_daily_stage phase=start stage=qc",
                "2026-10-07T13:30:01Z example-host health-daily[123]: health_daily_stage phase=end stage=qc result=ok",
                "2026-10-07T13:30:02Z example-host health-daily[123]: health_daily_stage phase=end stage=qc result=failed",
                "2026-10-07T13:30:03Z example-host systemd[1]: Started health-daily.service - description omitted",
                "2026-10-07T13:30:04Z example-host systemd[1]: Service is ready to serve",
                f"2026-10-07T13:30:05Z example-host health-daily[123]: health_daily_stage phase=start stage=qc bearer={token} {path}",
                "2026-10-07T13:30:06Z example-host flaresolverr-watchdog: flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64 + " started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy docker_classification=success reason=fresh_success age_sec=4.200",
                "2026-10-07T13:30:06Z example-host other-service: flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64 + " started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy docker_classification=success reason=fresh_success age_sec=4.200",
                "2026-10-07T13:30:06Z example-host other-service: flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64 + " started_at=2026-10-07T13:20:00.000Z identity=verified health=unhealthy docker_classification=failed reason=failed age_sec=4.200",
                "2026-10-07T13:30:06Z example-host other-service: flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64 + " started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy docker_classification=success reason=fresh_success age_sec=4.200 foreign-restart-marker restart",
                "2026-10-07T13:30:06Z example-host flaresolverr-watchdog: flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64 + " started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy docker_classification=success reason=fresh_success age_sec=4.200 unexpected-error-marker error",
                "2026-10-07T13:30:06Z example-host flaresolverr-watchdog: flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64 + " started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy docker_classification=failed reason=failed age_sec=4.200",
                "2026-10-07T13:30:06Z example-host other-service: ordinary service failed marker",
                f"2026-10-07T13:30:07Z example-host flaresolverr-watchdog: flaresolverr.health_observed utc=2026-10-07T13:30:07.000Z container_id={'b' * 64} started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy docker_classification=success reason=fresh_success age_sec=4.200 token={token}",
                f"2026-10-07T13:30:08Z example-host music-generation[124]: {music_completed}",
                f"2026-10-07T13:30:09Z example-host other-service[125]: {music_completed}",
                "2026-10-07T13:30:10Z example-host music-generation[126]: {\"event\":\"music.generation.completed\",\"prompt\":\"private value\"}",
                f"2026-10-07T13:30:11Z example-host music-generation[127]: {music_failed}",
                "2026-10-07T13:30:12Z example-host other-service[128]: ordinary music status active",
                *travel_lines, *cleanup_lines,
            )
        )
        + "\n",
        encoding="utf-8",
    )
    (fixture / "syslog").chmod(0o644)
    receiver = config_source["receivers"]["filelog/system_services"]
    receiver.update(include=["/fixture/syslog"], start_at="beginning", poll_interval="100ms")
    receiver["operators"].append({
        "type": "add", "field": "attributes.stream", "value": "stderr",
        "if": 'body matches "13:30:20,123"',
    })
    for stream, marker in (("stderr", "8899"), ("stdout", "8898")):
        receiver["operators"].append({"type": "add", "field": "attributes.stream", "value": stream,
                                      "if": f'body matches "{marker}"'})
    receiver.pop("storage", None)
    config = {
        "receivers": {"filelog/test": receiver},
        "processors": {
            "transform/operational_projection": config_source["processors"]["transform/operational_projection"],
            "filter/operational_projection": config_source["processors"]["filter/operational_projection"],
            "batch": {"timeout": "100ms"},
        },
        "exporters": {"debug": {"verbosity": "detailed"}},
        "service": {
            "pipelines": {
                "logs/fixture": {
                    "receivers": ["filelog/test"],
                    "processors": ["transform/operational_projection", "filter/operational_projection", "batch"],
                    "exporters": ["debug"],
                }
            }
        },
    }
    runtime_config = fixture / "config.yaml"
    runtime_config.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    runtime_config.chmod(0o644)
    proc = subprocess.Popen(
        ["docker", "run", "--rm", "--network", "none", "-v", f"{fixture}:/fixture:ro", image, "--config=/fixture/config.yaml"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        try:
            output, _ = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.terminate()
            output, _ = proc.communicate(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()

    cleanup_blocks = [item for item in output.split("LogRecord #") if "Body: Str(operational: music.cleanup." in item]
    assert len(cleanup_blocks) == 3, output
    for block, code, severity in zip(cleanup_blocks, ("completed", "incomplete", "failed"), ("Info(9)", "Warn(13)", "Error(17)")):
        assert f"event.code: Str(music.cleanup.{code})" in block
        assert f"SeverityNumber: {severity}" in block
    assert "errors: Int(0)" in cleanup_blocks[0] and "errors: Int(2)" in cleanup_blocks[1]
    assert "PRIVATE_CLEANUP_528" not in output
    assert "Timestamp: 2026-10-07 13:31:41 +0000 UTC" not in output
    assert "Body: Str(operational: error)" in output
    assert '"candidates"' not in output
    assert "Timestamp: 2026-10-07 13:31:47 +0000 UTC" not in output
    assert "Timestamp: 2026-10-07 13:31:48 +0000 UTC" not in output
    assert "Timestamp: 2026-10-07 13:31:49 +0000 UTC" not in output
    assert "Timestamp: 2026-10-07 13:31:50 +0000 UTC" not in output

    for second, body in ((1, '[ERROR] database is locked'),
                         (2, '[WARNING] database is locked'),
                         (3, '["database is locked"]')):
        block = next(item for item in output.split("LogRecord #")
                     if f"Timestamp: 2026-10-07 13:32:{second:02d} +0000 UTC" in item)
        assert "event.code: Str(database_locked)" in block
        assert "SeverityNumber: Error(17)" in block
        assert f"Body: Str({body})" in block
    for second in (4, 5):
        assert f"Timestamp: 2026-10-07 13:32:{second:02d} +0000 UTC" not in output

    assert output.count("event.code: Str(health_daily_stage)") == 3, output
    assert "phase: Str(start)" in output and "phase: Str(end)" in output
    assert "result: Str(ok)" in output and "result: Str(failed)" in output
    assert "run_type: Str(daily)" in output
    assert output.count("unit: Str(health-daily.service)") == 4
    assert output.count("event.code: Str(service_started)") == 2
    assert output.count("event.code: Str(flaresolverr.health_observed)") == 2, "\n".join(
        line for line in output.splitlines() if "service.name: Str(" in line or "event.code: Str(" in line or "reason: Str(" in line or "Body: Str(flaresolverr" in line
    )
    assert output.count("event.code: Str(music.generation.completed)") == 1, output
    assert output.count("event.code: Str(music.generation.failed)") == 1, output
    assert music_completed in output and music_failed in output
    assert "memory_peak_bytes: Int(67108864)" in output
    assert "memory_measurement_scope: Str(worker_unit)" in output
    log_records = ["LogRecord #" + item for item in output.split("LogRecord #")[1:]]
    completed_block = next(item for item in log_records if "event.code: Str(music.generation.completed)" in item)
    failed_block = next(item for item in log_records if "event.code: Str(music.generation.failed)" in item)
    assert "SeverityNumber: Info(9)" in completed_block
    assert "SeverityNumber: Error(17)" in failed_block
    assert "ordinary music status active" not in output
    travel_blocks = [item for item in log_records if "operational: travel.pipeline." in item]
    assert len(travel_blocks) == 14, output
    assert sum("event.code: Str(travel.pipeline.dry_run)" in item for item in travel_blocks) == 1
    assert sum("event.code: Str(travel.pipeline.skipped)" in item for item in travel_blocks) == 1
    assert sum("event.code: Str(travel.pipeline.completed)" in item for item in travel_blocks) == 1
    for item in travel_blocks:
        if "event.code: Str(travel.pipeline.completed)" in item:
            assert "SeverityNumber: Info(9)" in item
            assert "status: Str(success)" in item and "failures: Int(0)" in item
        elif "event.code: Str(travel.pipeline.dry_run)" in item:
            assert "SeverityNumber: Info(9)" in item
            assert "status: Str(dry_run)" in item and "failures: Int(0)" in item
        elif "event.code: Str(travel.pipeline.skipped)" in item:
            assert "SeverityNumber: Warn(13)" in item
            assert "status: Str(skipped)" in item and "failures: Int(0)" in item
        else:
            assert "event.code: Str(travel.pipeline.incomplete)" in item
            assert "SeverityNumber: Error(17)" in item
        assert '"event":"travel.pipeline.completed"' not in item
    stderr_block = next(item for item in log_records if "Timestamp: 2026-10-07 13:30:20 +0000 UTC" in item)
    assert "SeverityNumber: Error(17)" in stderr_block
    for item in log_records:
        if "Timestamp: 2026-10-07 13:30:20 +0000 UTC" in item:
            assert "SeverityNumber: Info(9)" not in item and "SeverityNumber: Warn(13)" not in item
            assert "status: Str(" not in item
    assert "event.code: Str(travel.pipeline.completed)" not in stderr_block
    other = next(item for item in log_records if "Timestamp: 2026-10-07 13:30:21 +0000 UTC" in item)
    assert "ERROR travel.pipeline.completed reason=database_locked token=[REDACTED]" in other
    assert "event.code: Str(database_locked)" in other and "SeverityNumber: Error(17)" in other
    assert "status: Str(" not in other and "FIXTURE_OTHER_522" not in output
    assert "harmless mention" not in output
    private_travel = next(item for item in log_records if "Timestamp: 2026-10-07 13:30:23 +0000 UTC" in item)
    assert "Body: Str(operational: database_locked)" in private_travel
    assert "event.code: Str(database_locked)" in private_travel and "SeverityNumber: Error(17)" in private_travel
    assert "PRIVATE_PNR_522" not in output and "PRIVATE_GMAIL_522" not in output and "PRIVATE_STDERR_522" not in output
    assert "Run-once finished" not in output
    for private in ("PRIVATE_PNR_519", "PRIVATE_TRIP_519", "PRIVATE_STATUS_519", "PRIVATE_JSON_519", "FIXTURE_TRAVEL_SECRET", "PRIVATE_EXCEPTION_519"):
        assert private not in output

    assert "job_id: Str(" + "a" * 32 + ")" in completed_block
    assert "model_family: Str(local_stable_audio_3)" in completed_block
    assert "model_revision: Str(" + "b" * 40 + ")" in completed_block
    assert "status: Str(done)" in completed_block
    assert "audio_seconds: Int(60)" in completed_block
    assert "inference_wall_seconds: Double(42.125)" in completed_block
    assert "assembly_wall_seconds: Double(0.75)" in completed_block
    assert "total_wall_seconds: Double(44)" in completed_block
    assert "private value" not in output
    assert output.count("Body: Str(operational: flaresolverr.health_observed)") == 2
    assert "identity: Str(verified)" in output and "docker_classification: Str(success)" in output
    assert "reason: Str(fresh_success)" in output and "reason: Str(failed)" in output
    assert "pids_reason" not in output
    assert "event.code: Str(error)" in output and "ordinary service failed marker" in output
    assert "foreign-restart-marker" not in output and "unexpected-error-marker" not in output
    assert token not in output and path not in output


def test_fleet_operations_reuse_sources_and_project_before_export():
    config = yaml.safe_load((SERVICE / 'config.yaml').read_text())
    pipeline = config['service']['pipelines']['logs/operations']
    assert pipeline['exporters'] == ['otlp_http/grafana_cloud']
    assert pipeline['processors'] == [
        'memory_limiter', 'transform/operational_projection',
        'filter/operational_projection', 'batch',
    ]
    for name in pipeline['receivers']:
        receiver = config['receivers'][name]
        assert receiver['start_at'] == 'end'
        assert receiver['storage'] == 'file_storage/logs'
        assert receiver['max_log_size'] == '64KiB'
    assert 'filelog/music_generation_events' not in config['receivers']
    assert 'filelog/music_generation_events' not in pipeline['receivers']
    assert config['receivers']['filelog/system_services']['include'] == ['/hostfs/var/log/syslog']
    assert pipeline['receivers'] == ['filelog/system_services', 'filelog/docker_operations']
    assert 'filelog/rate_watcher_errors' not in config['receivers']
    assert config['receivers']['filelog/system_services']['operators'][1]['to'] == 'resource["service.name"]'
    assert config['receivers']['filelog/docker_operations']['exclude'] == ['${env:SEARCH_ROUTER_DOCKER_LOG_PATH}']
    docker_parser = config['receivers']['filelog/docker_operations']['operators'][0]
    assert docker_parser['timestamp']['parse_from'] == 'attributes.time'
    syslog_parser = config['receivers']['filelog/system_services']['operators'][0]
    assert syslog_parser['timestamp']['parse_from'] == 'attributes.timestamp'
    assert syslog_parser['timestamp']['on_error'] == 'send'
    statements = config['processors']['transform/operational_projection']['log_statements'][-1]['statements']
    assert 'keep_keys(attributes, [])' in statements
    assert 'keep_keys(resource.attributes, ["service.name", "host.name", "container.id"])' in statements
    assert statements[-1] == 'set(body, Concat(["operational: ", cache["event"]], "")) where cache["diagnostic"] == false'
    assert any('set(attributes["event.code"], cache["event"])' == s for s in statements)
    assert 'set(time, observed_time) where time == 0' in statements
    assert compile_event_policy()["defaults"][2] in statements
    assert config['processors']['filter/operational_projection']['logs']['log_record'] == [
        'attributes["event.code"] == "unclassified"',
        'resource.attributes["service.name"] == "rate_watcher_bot"',
    ]
    assert config['processors']['transform/operational_projection']['error_mode'] == 'propagate'

    assert all("rate_watcher" not in e["code"] for e in EVENT_POLICY)


def test_high_signal_log_fixtures_keep_causes_and_redact_credentials():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    statements = config["processors"]["transform/operational_projection"]["log_statements"][-1]["statements"]
    validate_event_policy_statements(statements)
    classifiers = []
    redactors = []
    for event in EVENT_POLICY:
        match = re.match(r'IsMatch\(body, ("(?:\\.|[^"])*")\)', event["when"])
        if match:
            classifiers.append((event["code"], ast.literal_eval(match.group(1))))
    for statement in statements:
        redactor = re.match(r'replace_pattern\(body, ("(?:\\.|[^"])*"), ("(?:\\.|[^"])*")\)', statement)
        if redactor:
            redactors.append((ast.literal_eval(redactor.group(1)), ast.literal_eval(redactor.group(2))))

    fixtures = {
        "Firefox EPERM CanCreateUserNamespace": "security_denied",
        "Firefox signal=SIGSEGV": "process_crash",
        "browser returned HTTP Error 500": "http_failure",
        "Memory cgroup out of memory: Killed process 42": "oom_kill",
        "request timed out": "timeout",
        'apparmor="DENIED" operation=capable': "security_denied",
        "flaresolverr.service: start-limit-hit": "start_limit_hit",
        "recovery probe failed with HTTP 500": "recovery_failed",
        "service restart completed": "recovery",
        "Traceback (most recent call last): ValueError: no session": "error",
    }
    event_policy = {event["code"]: event for event in EVENT_POLICY}
    for body, expected in fixtures.items():
        matches = [code for code, pattern in classifiers if re.search(pattern, body)]
        assert expected in matches, body
        assert event_policy[expected]["diagnostic"] is (expected != "recovery")
        assert body.startswith(("Firefox", "browser", "Memory", "request", "apparmor", "flaresolverr", "recovery", "service", "Traceback"))

    secrets = (
        'Authorization: Bearer abc.def.ghi',
        '"password":"a password with spaces"',
        'password: "another password with spaces"',
        'https://example.test/path?X-Amz-Signature=signed-value&safe=visible',
        'AWS_SECRET_ACCESS_KEY=cloud-secret-value',
        '-----BEGIN RSA PRIVATE KEY-----\\nprivate-key-bytes\\n-----END RSA PRIVATE KEY-----',  # gitleaks:allow (synthetic PEM fixture)
    )
    diagnostic = "\n".join(secrets)
    # OTTL's $1 references are equivalent to Python's named group replacement.
    for pattern, replacement in redactors:
        diagnostic = re.sub(pattern, re.sub(r"\$(\d+)", r"\\g<\1>", replacement.replace("$$", "$")), diagnostic)
    for secret in (
        "abc.def.ghi", "a password with spaces", "signed-value",
        "cloud-secret-value", "private-key-bytes",
    ):
        assert secret not in diagnostic
    assert "safe=visible" in diagnostic


def test_travel_pipeline_completion_requires_structured_outcome():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text())
    statements = config["processors"]["transform/operational_projection"]["log_statements"][-1]["statements"]
    validate_event_policy_statements(statements)
    event = next(e for e in EVENT_POLICY if e["code"] == "travel.pipeline.completed")
    assert event["diagnostic"] is False
    assert event["severity"] == "SEVERITY_NUMBER_INFO"
    assert 'attributes["stream"] != "stderr"' in event["when"]
    assert 'cache["travel_outcome"]["failures"] == 0' in event["when"]
    assert 'cache["travel_outcome"]["status"] == "success"' in event["when"]
    payload = '{"event":"travel.pipeline.completed","failures":0,"status":"success"}'
    match = re.fullmatch(event_policy.TRAVEL_OUTCOME_PATTERN, "2026-10-19 12:00:00,123 [INFO] " + payload)
    assert json.loads(match["payload"]) == json.loads(payload)
    for body in (payload + " private", payload.replace('"failures":0', '"failures":false'),
                 payload.replace('"failures":0', '"failures":-1'), "[INFO] finished successfully"):
        assert not re.fullmatch(event_policy.TRAVEL_OUTCOME_PATTERN, "2026-10-19 12:00:00,123 [INFO] " + body)


def test_event_policy_rejects_missing_or_orphan_retention_and_severity():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    statements = config["processors"]["transform/operational_projection"]["log_statements"][-1]["statements"]
    for field in ("diagnostic", "severity"):
        incomplete = [dict(event) for event in EVENT_POLICY]
        del incomplete[0][field]
        with pytest.raises(ValueError, match=field):
            compile_event_policy(incomplete)

    compiled = compile_event_policy()
    for missing in (compiled["diagnostic"], compiled["severity"][:1]):
        with pytest.raises(ValueError):
            validate_event_policy_statements([statement for statement in statements if statement not in missing])

    for orphan in (
        'set(body, "lost") where IsMatch(body, "travel[.]pipeline[.]completed")',
        'set ( body , "lost") where IsMatch(body, "travel.pipeline.completed")',
        'set(cache["diagnostic"], true) where cache["event"] == "orphan_event"',
        'set(cache["diagnostic"], false) where cache["event"] == "orphan_event"',
        'set(severity_number, SEVERITY_NUMBER_INFO) where cache["event"] == "orphan_event"',
    ):
        with pytest.raises(ValueError):
            validate_event_policy_statements([*statements, orphan])


def test_music_generation_events_are_the_only_new_info_projection():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    statements = config["processors"]["transform/operational_projection"]["log_statements"][-1]["statements"]
    validate_event_policy_statements(statements)
    policy = {event["code"]: event for event in EVENT_POLICY}
    completed = policy["music.generation.completed"]
    failed = policy["music.generation.failed"]

    assert completed["severity"] == "SEVERITY_NUMBER_INFO"
    assert completed["diagnostic"] is True
    assert failed["severity"] == "SEVERITY_NUMBER_ERROR"
    assert failed["diagnostic"] is True
    assert any('cache["event"], "music.generation.completed"' in s for s in statements)
    assert any('cache["event"], "music.generation.failed"' in s for s in statements)
    assert 'set(severity_number, SEVERITY_NUMBER_INFO) where cache["event"] == "music.generation.completed"' in statements
    assert 'keep_keys(resource.attributes, ["service.name", "host.name", "container.id"])' in statements
    assert not any('resource.attributes["job_id"]' in s for s in statements)
    assert all('resource.attributes["service.name"] == "music-generation"' in event["when"]
               for event in (completed, failed))
    assert any('ExtractPatterns(body' in statement and 'music.generation.completed' in statement
               for statement in statements)
    assert config["processors"]["filter/operational_projection"]["logs"]["log_record"] == [
        'attributes["event.code"] == "unclassified"',
        'resource.attributes["service.name"] == "rate_watcher_bot"',
    ]


def test_music_memory_allowlist_preserves_legacy_and_rejects_private_fields():
    event = dict(assembly_wall_seconds=0.25, audio_seconds=5, delivery_status="pending",
                 event="music.generation.completed", inference_wall_seconds=3.5, job_id="a" * 32,
                 model_family="local_stable_audio_3", model_revision="b" * 40, status="done",
                 timing_coverage="complete", total_wall_seconds=6)
    def accepted(value):
        return re.fullmatch(event_policy.MUSIC_COMPLETED_PATTERN,
                            json.dumps(value, sort_keys=True, separators=(",", ":")))
    assert accepted(event)
    assert accepted(dict(event, model_variant="medium/same-l/w8a8"))
    assert not accepted(dict(event, model_variant="private prompt"))
    for peak, source, coverage in [(67108864, "cgroup_v2", "current_attempt"), ("unknown", "unknown", "unknown")]:
        current = dict(event, memory_peak_bytes=peak, memory_measurement_source=source,
                       memory_measurement_scope="worker_unit", memory_measurement_coverage=coverage,
                       memory_unit="bytes")
        assert accepted(current)
        for key, value in [("prompt", "private"), ("memory_measurement_scope", "host"),
                           ("memory_peak_bytes", -1), ("memory_peak_bytes", 1.5),
                           ("memory_measurement_source", "/private/path")]:
            assert not accepted(dict(current, **{key: value}))


def test_transcript_quarantine_codes_are_finite_and_payload_is_projected():
    config = yaml.safe_load((SERVICE / 'config.yaml').read_text())
    statements = config['processors']['transform/operational_projection']['log_statements'][-1]['statements']
    events = [event for event in EVENT_POLICY if event['code'].startswith('transcript_event_')]
    codes = {event['code'] for event in events}
    projected = {
        statement.split('"')[3]
        for statement in statements
        if 'set(cache["event"], "transcript_event_' in statement
    }

    assert projected == codes
    for event in events:
        reason = event['code'].removeprefix('transcript_event_')
        assert any(event['code'] in statement and f'reason={reason}' in statement for statement in statements)
    assert 'keep_keys(attributes, [])' in statements
    assert any(s.startswith('set(body, Concat(["operational: ", cache["event"]], ""))') for s in statements)
    assert not any(name in " ".join(statements) for name in ('session_id', 'seq', 'transcript text'))


def test_geo_map_failures_project_only_finite_codes():
    config = yaml.safe_load((SERVICE / 'config.yaml').read_text())
    statements = config['processors']['transform/operational_projection']['log_statements'][-1]['statements']
    events = [event for event in EVENT_POLICY if event['code'].startswith('geo_map_render_')]
    codes = {event['code'] for event in events}
    projected = {
        statement.split('"')[3]
        for statement in statements
        if 'set(cache["event"], "geo_map_render_' in statement
    }

    assert projected == codes
    for event in events:
        kind = event['code'].removeprefix('geo_map_render_')
        assert any(event['code'] in statement and f'kind={kind}' in statement for statement in statements)
    assert 'keep_keys(attributes, [])' in statements
    assert 'keep_keys(resource.attributes, ["service.name", "host.name", "container.id"])' in statements
    assert not any(name in ' '.join(statements) for name in ('backend_error_code', 'return_code', 'coordinates', 'device_id'))


def test_fleet_error_precedes_success_even_during_startup():
    config = yaml.safe_load((SERVICE / 'config.yaml').read_text())
    statements = config['processors']['transform/operational_projection']['log_statements'][-1]['statements']
    positions = {code: next(i for i, s in enumerate(statements) if f'set(cache["event"], "{code}")' in s)
                 for code in ['error', 'service_started', 'service_stopped', 'no_space_left']}
    assert positions['error'] > positions['service_started']
    assert positions['error'] > positions['service_stopped']
    assert positions['no_space_left'] > positions['error']


def test_unknown_stderr_does_not_claim_error_severity():
    config = yaml.safe_load((SERVICE / 'config.yaml').read_text())
    statements = config['processors']['transform/operational_projection']['log_statements'][-1]['statements']
    stderr = next(event for event in EVENT_POLICY if event["code"] == "stderr")
    expected = f'set(severity_number, {stderr["severity"]}) where cache["event"] == "stderr"'
    assert expected in statements


def test_health_daily_stage_policy_projects_only_bounded_identity():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    statements = config["processors"]["transform/operational_projection"]["log_statements"][-1]["statements"]
    validate_event_policy_statements(statements)
    classifiers = [
        statement
        for statement in statements
        if statement.startswith('set(cache["event"], "') and " where " in statement
    ]
    stage_classifier = next(s for s in classifiers if '"health_daily_stage"' in s)
    started_classifier = next(s for s in classifiers if '"service_started"' in s)
    assert classifiers.index(stage_classifier) < classifiers.index(started_classifier)
    pattern = ast.literal_eval(re.search(r'IsMatch\(body, ("(?:\\.|[^"])*")\)$', stage_classifier).group(1))
    for line in (
        "health_daily_stage phase=start stage=qc",
        "health_daily_stage phase=end stage=qc result=ok",
    ):
        assert re.search(pattern, line)
    for line in (
        "health_daily_stage phase=start stage=arbitrary",
        "health_daily_stage phase=end stage=qc result=failed private=/secret",
        "health_daily_stage phase=start stage=qc token=secret",
    ):
        assert not re.search(pattern, line)

    joined = "\n".join(statements)
    assert 'keep_keys(attributes, [])' in statements
    assert 'set(attributes["stage"], cache["stage_fields"]["stage"]) where cache["event"] == "health_daily_stage"' in statements
    assert 'set(attributes["phase"], cache["stage_fields"]["phase"]) where cache["event"] == "health_daily_stage"' in statements
    assert 'set(attributes["unit"], cache["unit_match"]["unit"]) where cache["unit_match"]["unit"] != nil' in statements
    assert 'resource.attributes["service.name"] == "systemd"' in joined
    assert config["exporters"]["otlp_http/grafana_cloud"]["endpoint"]
    assert "unit" not in config["exporters"]["otlp_http/grafana_cloud"].get("labels", {})


def test_flaresolverr_health_event_policy_is_exact_and_projects_bounded_fields():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text(encoding="utf-8"))
    statements = config["processors"]["transform/operational_projection"]["log_statements"][-1]["statements"]
    validate_event_policy_statements(statements)
    classifier = next(s for s in compile_event_policy()["classifiers"] if '"flaresolverr.health_observed"' in s)
    health_restore, reserved_guard = compile_event_policy()["classifiers"][-2:]
    health_valid = next(
        s for s in compile_event_policy()["classifiers"] if 'set(cache["flaresolverr_health_valid"]' in s
    )
    pattern = ast.literal_eval(re.search(r'IsMatch\(body, ("(?:\\.|[^"])*")\)', classifier).group(1))
    assert 'resource.attributes["service.name"] == "flaresolverr-watchdog"' in classifier
    event = (
        "flaresolverr.health_observed utc=2026-10-07T13:30:06.000Z container_id=" + "a" * 64
        + " started_at=2026-10-07T13:20:00.000Z identity=verified health=healthy "
        "docker_classification=success reason=fresh_success age_sec=4.200"
    )
    assert re.fullmatch(pattern, event)
    assert "pids" not in classifier and "pids" not in statements
    assert not re.fullmatch(pattern, event + " token=secret")
    assert reserved_guard == (
        'set(cache["event"], "unclassified") where IsMatch(body, "^flaresolverr[.]health_observed ") '
        'and cache["flaresolverr_health_valid"] != true'
    )
    assert health_valid == (
        'set(cache["flaresolverr_health_valid"], true) '
        'where cache["event"] == "flaresolverr.health_observed"'
    )
    assert health_restore == (
        'set(cache["event"], "flaresolverr.health_observed") '
        'where cache["flaresolverr_health_valid"] == true'
    )
    assert statements.index(health_restore) > next(
        i for i, statement in enumerate(statements) if 'set(cache["event"], "recovery")' in statement
    )
    assert statements.index(reserved_guard) > next(
        i for i, statement in enumerate(statements) if 'set(cache["event"], "recovery")' in statement
    )
    assert 'set(attributes["event.code"], cache["event"])' in statements
    assert 'set(attributes["reason"], cache["health_fields"]["reason"]) where cache["event"] == "flaresolverr.health_observed"' in statements
    assert 'keep_keys(attributes, [])' in statements


def test_cleanup_parse_is_bounded_and_isolated_from_legacy_errors():
    config = yaml.safe_load((SERVICE / "config.yaml").read_text())
    groups = config["processors"]["transform/operational_projection"]["log_statements"]
    assert len(groups) == 2
    assert groups[0] == {"context": "log", "error_mode": "silent", "statements": compile_event_policy()["cleanup_parse"]}
    assert 'Len(body) <= 65536' in groups[0]["statements"][-1]
    validate_event_policy_statements(groups[-1]["statements"])
    for statement in compile_event_policy()["cleanup_projection"]:
        with pytest.raises(ValueError, match="cleanup projection|body projection"):
            validate_event_policy_statements([s for s in groups[-1]["statements"] if s != statement])


def test_gateway_diagnostic_filter_preserves_other_services_in_pinned_collector(tmp_path: Path) -> None:
    image = _pinned_image()
    if shutil.which("docker") is None or subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
        pytest.skip("pinned Collector image and docker are required")
    source = yaml.safe_load((SERVICE / "config.yaml").read_text())
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = {
        "receivers": {"otlp": {"protocols": {"http": {"endpoint": "0.0.0.0:4318"}}}},
        "processors": {"filter/gateway_diagnostics": source["processors"]["filter/gateway_diagnostics"]},
        "exporters": {"debug": {"verbosity": "detailed"}},
        "service": {"pipelines": {"traces": {"receivers": ["otlp"], "processors": ["filter/gateway_diagnostics"], "exporters": ["debug"]}}},
    }
    tmp_path.chmod(0o755)
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(config, sort_keys=False))
    retained = ["openclaw.liveness.warning", "openclaw.tool.execution", "openclaw.tool.loop", "openclaw.harness.run", "openclaw.memory.pressure", "openclaw.diagnostic.phase"]
    dropped = ["openclaw.run", "openclaw.model.usage", "openclaw.message.processed", "openclaw.unknown"]
    resources = []
    for service, names in (("openclaw-gateway", retained + dropped), ("crab-tracing", ["watchlist.command", "openclaw.turn"]), ("other-service", ["foreign.command"])):
        spans = [{"traceId": "1234567890abcdef1234567890abcdef", "spanId": f"{i+1:016x}", "name": name,
                  "startTimeUnixNano": "1793810000000000000", "endTimeUnixNano": "1793810000001000000"} for i, name in enumerate(names)]
        resources.append({"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]}, "scopeSpans": [{"spans": spans}]})
    output_file = (tmp_path / "collector.log").open("w+")
    proc = subprocess.Popen(["docker", "run", "--rm", "--cidfile", str(tmp_path / "cid"), "--cap-drop", "ALL", "--read-only", "-p", f"127.0.0.1:{port}:4318", "-v", f"{tmp_path}:/fixture:ro", image, "--config=/fixture/config.yaml"], stdout=output_file, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=0.2).close()
                break
            except urllib.error.HTTPError:
                break
            except OSError:
                if proc.poll() is not None:
                    pytest.fail((tmp_path / "collector.log").read_text())
                time.sleep(0.1)
        request = urllib.request.Request(f"http://127.0.0.1:{port}/v1/traces", data=json.dumps({"resourceSpans": resources}).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=5) as response:
            assert response.status == 200
        time.sleep(0.5)
        proc.terminate()
        proc.wait(timeout=10)
    finally:
        if (tmp_path / "cid").exists():
            subprocess.run(["docker", "stop", "--time", "2", (tmp_path / "cid").read_text().strip()], capture_output=True, timeout=10, check=False)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        output_file.close()
    output = (tmp_path / "collector.log").read_text()
    for name in retained + ["watchlist.command", "openclaw.turn", "foreign.command"]:
        assert f"Name           : {name}" in output, output
    for name in dropped:
        assert f"Name           : {name}" not in output, output
