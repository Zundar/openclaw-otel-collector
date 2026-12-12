"""Canonical policy for fleet operational events projected by the Collector."""

import json
import re

MUSIC_COMPLETED_PATTERN = (
    r'^\{"assembly_wall_seconds":(?P<assembly_wall_seconds>[0-9]+(?:[.][0-9]+)?),'
    r'"audio_seconds":(?P<audio_seconds>[0-9]+),'
    r'"delivery_status":"(?P<delivery_status>pending|sending|delivered|ambiguous|failed|blocked_missing_route|unknown)",'
    r'"event":"music[.]generation[.]completed",'
    r'"inference_wall_seconds":(?P<inference_wall_seconds>[0-9]+(?:[.][0-9]+)?),'
    r'"job_id":"(?P<job_id>[0-9a-f]{32})",'
    r'(?:"memory_measurement_coverage":"(?P<memory_measurement_coverage>current_attempt|unknown)",'
    r'"memory_measurement_scope":"(?P<memory_measurement_scope>worker_unit)",'
    r'"memory_measurement_source":"(?P<memory_measurement_source>cgroup_v2|unknown)",'
    r'"memory_peak_bytes":(?P<memory_peak_bytes>[0-9]{1,19}|"unknown"),'
    r'"memory_unit":"(?P<memory_unit>bytes)",)?'
    r'"model_family":"(?P<model_family>local_stable_audio_3)",'
    r'"model_revision":"(?P<model_revision>[0-9a-f]{40})",'
    r'(?:"model_variant":"(?P<model_variant>medium/same-l/w8a8)",)?'
    r'"status":"(?P<status>done)",'
    r'"timing_coverage":"(?P<timing_coverage>complete|partial|unknown)",'
    r'"total_wall_seconds":(?P<total_wall_seconds>[0-9]+(?:[.][0-9]+)?)\}$'
)

# Bound the complete JSON envelope before ParseJSON; unknown fields never reach cloud diagnostics.
TRAVEL_OUTCOME_PATTERN = (
    r'^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2},[0-9]{3} '
    r'\[(?:INFO|WARNING|ERROR)\] (?P<payload>\{"event":"travel[.]pipeline[.]completed",'
    r'"failures":[0-9]{1,12},"status":"(?:success|partial|failed|skipped|dry_run)"\})$'
)
TRAVEL_VALID = 'cache["travel_outcome"] != nil and attributes["stream"] != "stderr"'
TRAVEL_SUCCESS = TRAVEL_VALID + ' and cache["travel_outcome"]["status"] == "success" and cache["travel_outcome"]["failures"] == 0 and IsMatch(body, "[[]INFO[]] ")'

TRAVEL_DRY_RUN = TRAVEL_VALID + ' and cache["travel_outcome"]["status"] == "dry_run" and cache["travel_outcome"]["failures"] == 0 and IsMatch(body, "[[]INFO[]] ")'
TRAVEL_SKIPPED = TRAVEL_VALID + ' and cache["travel_outcome"]["status"] == "skipped" and cache["travel_outcome"]["failures"] == 0 and IsMatch(body, "[[]WARNING[]] ")'


CLEANUP_SOURCE = 'resource.attributes["service.name"] == "music-generation-cleanup"'
CLEANUP_FIELDS = ("count", "deleted_count", "errors", "bytes")
CLEANUP_VALID = CLEANUP_SOURCE + ' and Len(body) <= 1024 and IsMap(cache["cleanup"]) and attributes["stream"] == nil and Len(cache["cleanup"]) == 6'
for _field in CLEANUP_FIELDS:
    _value = f'cache["cleanup"]["{_field}"]'
    CLEANUP_VALID += f' and (IsInt({_value}) or IsDouble({_value})) and {_value} >= 0 and {_value} <= 9007199254740991 and {_value} == Int({_value})'
CLEANUP_VALID += ' and cache["cleanup"]["deleted_count"] <= cache["cleanup"]["count"]'
# JSON token starts distinguish arrays from ordinary bracket-prefixed diagnostics.
CLEANUP_JSON_START = json.dumps(r'^[[:space:]]*(\{|\[[[:space:]]*(\]|\[|\{|"|-|[0-9]|true|false|null))')
CLEANUP_PARSE = [
    'delete_key(attributes, "music.cleanup.parsed")',
    # Decode foreign identities too; filelog already bounds every source to 64 KiB.
    'set(attributes["music.cleanup.parsed"], ParseJSON(body)) where Len(body) <= 65536 and IsMatch(body, ' + CLEANUP_JSON_START + ')',
]


EVENT_POLICY = (
    {"code": "stderr", "when": 'attributes["stream"] == "stderr"', "diagnostic": True, "severity": "SEVERITY_NUMBER_UNSPECIFIED"},
    {"code": "health_daily_stage", "when": 'IsMatch(body, "^health_daily_stage phase=(start|end) stage=(ingest[.]manifest|ingest[.]drive2|ingest[.]drive1|qc|reconcile|insights[.]daily|render_process[.]daily|insights[.]weekly|render_process[.]weekly)( result=(ok|failed))?$")', "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "flaresolverr.health_observed", "when": 'IsMatch(body, "^flaresolverr[.]health_observed utc=(?P<utc>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z) container_id=(?P<container_id>[a-f0-9]{64}|unknown) started_at=(?P<started_at>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z|unknown) identity=(?P<identity>verified|unavailable) health=(?P<health>healthy|starting|unhealthy|unknown) docker_classification=(?P<docker_classification>success|failed|missing|unknown) reason=(?P<reason>fresh_success|startup_grace|stale|unhealthy|missing|runner_unavailable|runner_denied|invalid_metadata|identity_unverified|clock_skew|failed) age_sec=(?P<age_sec>[0-9]{1,12}([.][0-9]{1,3})?|unavailable)$") and resource.attributes["service.name"] == "flaresolverr-watchdog"', "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "service_started", "when": 'IsMatch(body, "(?i)(started |starting |listening |ready to |startup complete)")', "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "service_stopped", "when": 'IsMatch(body, "(?i)(stopped |stopping |shutdown complete)")', "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "recovery", "when": 'IsMatch(body, "(?i)(recovery|watchdog|restart)")', "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "error", "when": 'IsMatch(body, "(?i)(error|exception|failed|failure|fatal|panic|traceback)") and cache["event"] != "health_daily_stage"', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "travel.pipeline.completed", "when": TRAVEL_SUCCESS, "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "travel.pipeline.dry_run", "when": TRAVEL_DRY_RUN, "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "travel.pipeline.skipped", "when": TRAVEL_SKIPPED, "diagnostic": False, "severity": "SEVERITY_NUMBER_WARN"},
    {"code": "travel.pipeline.incomplete", "when": TRAVEL_VALID + ' and not (' + TRAVEL_SUCCESS + ' or ' + TRAVEL_DRY_RUN + ' or ' + TRAVEL_SKIPPED + ')', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "music.generation.completed", "when": f'resource.attributes["service.name"] == "music-generation" and IsMatch(body, {json.dumps(MUSIC_COMPLETED_PATTERN)})', "diagnostic": True, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "music.generation.failed", "when": 'resource.attributes["service.name"] == "music-generation" and IsMatch(body, "music[.]generation[.]failed")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "geo_map_render_backend_error", "when": 'IsMatch(body, "geo_map_render_failure kind=backend_error")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "geo_map_render_timeout", "when": 'IsMatch(body, "geo_map_render_failure kind=timeout")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "geo_map_render_malformed_output", "when": 'IsMatch(body, "geo_map_render_failure kind=malformed_output")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "geo_map_render_invalid_url", "when": 'IsMatch(body, "geo_map_render_failure kind=invalid_url")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "geo_map_render_exec_error", "when": 'IsMatch(body, "geo_map_render_failure kind=exec_error")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "transcript_event_null_event_json", "when": 'IsMatch(body, "transcript_event_quarantined .*reason=null_event_json")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "transcript_event_invalid_json", "when": 'IsMatch(body, "transcript_event_quarantined .*reason=invalid_json")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "transcript_event_non_object_event", "when": 'IsMatch(body, "transcript_event_quarantined .*reason=non_object_event")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "transcript_event_oversized_event_json", "when": 'IsMatch(body, "transcript_event_quarantined .*reason=oversized_event_json")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "transcript_event_invalid_event_structure", "when": 'IsMatch(body, "transcript_event_quarantined .*reason=invalid_event_structure")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "no_space_left", "when": 'IsMatch(body, "(?i)(no space left|database or disk is full|not enough free space|reason=no_space_left)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "permission_denied", "when": 'IsMatch(body, "(?i)(permission denied|operation not permitted|reason=permission_denied)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "database_locked", "when": 'IsMatch(body, "(?i)(database is locked|database is busy|reason=database_locked)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "database_corrupt", "when": 'IsMatch(body, "(?i)(database disk image is malformed|file is not a database|reason=database_corrupt)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "connection_failed", "when": 'IsMatch(body, "(?i)(connection refused|connection reset|network is unreachable|temporary failure in name resolution)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "timeout", "when": 'IsMatch(body, "(?i)(timed out|timeout|time out)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "browser_start_failed", "when": 'IsMatch(body, "(?i)(Xvfb failed|Xvfb .*did not become ready|browser.*(crashed|failed to start))")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "http_failure", "when": 'IsMatch(body, "(?i)HTTP(?:/[0-9.]+)?(?: Error)? [45][0-9][0-9]|status(?:_code)?[=: ]+[45][0-9][0-9]")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "process_crash", "when": 'IsMatch(body, "(?i)(SIG(SEGV|ABRT|BUS|ILL|KILL)|signal=[0-9]+|process .* (crashed|exited with (code|status) [1-9])|exit (code|status)[=: ]+[1-9][0-9]*)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "oom_kill", "when": 'IsMatch(body, "(?i)(out of memory|oom.?killed|oom-kill|oom killer|killed process|exit code 137)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "security_denied", "when": 'IsMatch(body, "(?i)(apparmor.*denied|seccomp.*(denied|violation|type=1326)|audit.*(denied|type=AVC|type=1326)|permission denied|operation not permitted|\\\\bEPERM\\\\b)")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "recovery_failed", "when": 'IsMatch(body, "(?i)(recovery|watchdog|restart).*(failed|failure|error|timeout|crash|denied|killed|SIG(SEGV|ABRT|BUS|ILL|KILL)|HTTP(?:/[0-9.]+)?(?: Error)? [45][0-9][0-9])")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "start_limit_hit", "when": 'IsMatch(body, "(?i)start-limit-hit")', "diagnostic": True, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "music.cleanup.completed", "when": CLEANUP_VALID + ' and cache["cleanup"]["event"] == "music.cleanup.completed" and cache["cleanup"]["outcome"] == "success" and cache["cleanup"]["errors"] == 0', "diagnostic": False, "severity": "SEVERITY_NUMBER_INFO"},
    {"code": "music.cleanup.incomplete", "when": CLEANUP_VALID + ' and cache["cleanup"]["event"] == "music.cleanup.incomplete" and cache["cleanup"]["outcome"] == "partial" and cache["cleanup"]["errors"] > 0', "diagnostic": False, "severity": "SEVERITY_NUMBER_WARN"},
    {"code": "music.cleanup.failed", "when": CLEANUP_SOURCE + ' and Len(body) <= 1024 and IsMap(cache["cleanup"]) and attributes["stream"] == nil and Len(cache["cleanup"]) == 2 and cache["cleanup"]["event"] == "music.cleanup.failed" and cache["cleanup"]["outcome"] == "failed"', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR"},
    {"code": "unclassified", "when": 'IsMatch(body, "otelcol[.]component[.]id")', "diagnostic": False, "severity": "SEVERITY_NUMBER_ERROR", "fallback": True},
)


def compile_event_policy(policy=EVENT_POLICY):
    """Return the OTTL statements owned by the canonical event policy."""
    classifiers = [
        'set(cache["cleanup"], attributes["music.cleanup.parsed"])',
        'delete_key(attributes, "music.cleanup.parsed")',
        f'set(cache["travel_envelope"], ExtractPatterns(body, {json.dumps(TRAVEL_OUTCOME_PATTERN)})) where resource.attributes["service.name"] == "travel-assistant-pipeline"',
        'set(cache["travel_outcome"], ParseJSON(cache["travel_envelope"]["payload"])) where cache["travel_envelope"]["payload"] != nil',
    ]
    diagnostic_codes = []
    severity_overrides = []
    seen = set()
    fallbacks = []
    has_flaresolverr_health_event = False
    for event in policy:
        required = {"code", "when", "diagnostic", "severity"}
        missing = required - set(event)
        if missing:
            raise ValueError("event missing fields: " + ", ".join(sorted(missing)))
        if set(event) - required - {"fallback"}:
            raise ValueError("event contains unsupported fields")
        if "fallback" in event and type(event["fallback"]) is not bool:
            raise ValueError("event fallback must be boolean")
        if event.get("fallback", False):
            fallbacks.append(event)
        code, condition = event["code"], event["when"]
        if not isinstance(code, str) or not code or code in seen:
            raise ValueError(f"invalid or duplicate event code: {code!r}")
        if not isinstance(condition, str) or not condition:
            raise ValueError(f"event {code!r} requires a classifier condition")
        if type(event["diagnostic"]) is not bool:
            raise ValueError(f"event {code!r} requires boolean diagnostic retention")
        severity = event["severity"]
        if severity not in {"SEVERITY_NUMBER_ERROR", "SEVERITY_NUMBER_INFO", "SEVERITY_NUMBER_UNSPECIFIED", "SEVERITY_NUMBER_WARN", "SEVERITY_NUMBER_FATAL"}:
            raise ValueError(f"event {code!r} requires a supported severity")
        seen.add(code)
        if code == "flaresolverr.health_observed":
            has_flaresolverr_health_event = True
        classifiers.append(f'set(cache["event"], "{code}") where {condition}')
        if code == "flaresolverr.health_observed":
            classifiers.append(
                'set(cache["flaresolverr_health_valid"], true) '
                'where cache["event"] == "flaresolverr.health_observed"'
            )
        if event["diagnostic"]:
            diagnostic_codes.append(f'cache["event"] == "{code}"')
        if severity != "SEVERITY_NUMBER_ERROR":
            severity_overrides.append(f'set(severity_number, {severity}) where cache["event"] == "{code}"')
    if not has_flaresolverr_health_event:
        raise ValueError("event policy requires a FlareSolverr health classifier")
    cleanup_events = " or ".join(f'cache["event"] == "{e["code"]}"' for e in policy if e["code"].startswith("music.cleanup."))
    classifiers.append(
        'set(cache["event"], "unclassified") where (' + CLEANUP_SOURCE
        + ' or (cache["cleanup"] == nil and IsMatch(body, ' + CLEANUP_JSON_START + '))'
        + ' or IsMatch(body, "music[.]cleanup[.]") or (cache["cleanup"] != nil and IsMatch(String(cache["cleanup"]), "music[.]cleanup[.]")))'
        + ' and not (' + cleanup_events + ')'
    )
    classifiers.extend(
        [
            'set(cache["event"], "flaresolverr.health_observed") '
            'where cache["flaresolverr_health_valid"] == true',
            'set(cache["event"], "unclassified") where IsMatch(body, "^flaresolverr[.]health_observed ") '
            'and cache["flaresolverr_health_valid"] != true',
        ]
    )
    if len(fallbacks) != 1 or fallbacks[0]["code"] != "unclassified":
        raise ValueError("event policy requires one unclassified fallback")
    fallback = fallbacks[0]
    travel_events = " or ".join(f'cache["event"] == "{event["code"]}"' for event in policy if event["code"].startswith("travel.pipeline."))
    travel_projection = [
        'set(body, Concat(["operational: ", cache["event"]], "")) where resource.attributes["service.name"] == "travel-assistant-pipeline"',
        'set(attributes["status"], cache["travel_outcome"]["status"]) where ' + travel_events,
        'set(attributes["failures"], Int(cache["travel_outcome"]["failures"])) where ' + travel_events,
    ]
    cleanup_projection = [
        'set(body, Concat(["operational: ", cache["event"]], "")) where ' + CLEANUP_SOURCE,
        'set(attributes["outcome"], cache["cleanup"]["outcome"]) where ' + cleanup_events,
        *[f'set(attributes["{field}"], Int(cache["cleanup"]["{field}"])) where (' + cleanup_events + ') and cache["event"] != "music.cleanup.failed"' for field in CLEANUP_FIELDS],
    ]
    return {
        "cleanup_parse": CLEANUP_PARSE,
        "cleanup_projection": cleanup_projection,
        "travel_projection": travel_projection,
        "body_projection": [travel_projection[0], cleanup_projection[0],
            'set(body, Concat(["operational: ", cache["event"]], "")) where cache["diagnostic"] == false'],
        "classifiers": classifiers,
        "defaults": [
            f'set(cache["event"], "{fallback["code"]}")',
            f'set(cache["diagnostic"], {str(fallback["diagnostic"]).lower()})',
            f'set(severity_number, {fallback["severity"]})',
        ],
        "diagnostic": (
            ['set(cache["diagnostic"], true) where ' + " or ".join(diagnostic_codes)]
            if diagnostic_codes
            else []
        ),
        "severity": severity_overrides,
    }


def validate_event_policy_statements(statements, policy=EVENT_POLICY):
    """Reject missing or orphan policy semantics in the compiled Collector config."""
    compiled = compile_event_policy(policy)
    classifiers = [
        statement
        for statement in statements
        if statement.startswith('set(cache["event"], "') and ' where ' in statement
        or statement.startswith('set(cache["flaresolverr_health_valid"], ')
        or statement.startswith('set(cache["travel_')
        or statement.startswith('set(cache["cleanup"], ')
        or statement == 'delete_key(attributes, "music.cleanup.parsed")'
    ]
    defaults = [
        statement
        for statement in statements
        if statement.startswith('set(cache["event"], "') and ' where ' not in statement
        or statement.startswith('set(cache["diagnostic"], ') and " where " not in statement
        or statement.startswith("set(severity_number, ") and " where " not in statement
    ]
    diagnostic = [
        statement
        for statement in statements
        if statement.startswith('set(cache["diagnostic"], ') and " where " in statement
    ]
    severity = [
        statement
        for statement in statements
        if statement.startswith("set(severity_number, ") and " where " in statement
    ]
    if classifiers != compiled["classifiers"]:
        raise ValueError("Collector classifiers differ from canonical event policy")
    if defaults != compiled["defaults"]:
        raise ValueError("Collector fallback semantics differ from canonical event policy")
    if diagnostic != compiled["diagnostic"]:
        raise ValueError("Collector diagnostic retention differs from canonical event policy")
    if severity != compiled["severity"]:
        raise ValueError("Collector severity overrides differ from canonical event policy")

    travel_projection = [s for s in statements if s in compiled["travel_projection"]]
    if travel_projection != compiled["travel_projection"]:
        raise ValueError("Collector Travel projection differs from canonical event policy")

    if [s for s in statements if s in compiled["cleanup_projection"]] != compiled["cleanup_projection"]:
        raise ValueError("Collector cleanup projection differs from canonical event policy")

    if [s for s in statements if re.match(r"\s*set\s*\(\s*body\s*,", s)] != compiled["body_projection"]:
        raise ValueError("Collector body projection differs from canonical event policy")
