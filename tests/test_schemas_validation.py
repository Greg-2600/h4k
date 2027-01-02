# Offline validation coverage for h4k/api/schemas.py: missing required
# fields, rejected types, enum membership, bounded Field() constraints and
# default isolation. Complements tests/test_schemas.py (happy paths).
import pytest
from pydantic import ValidationError
from schemas import (
    ADBloodhoundRequest,
    AflRunRequest,
    AiRequest,
    Attack,
    AttackRequest,
    BatchScanRequest,
    BisectResult,
    CiGateRequest,
    Coverage,
    Credential,
    CustomRuleRequest,
    EngagementRequest,
    FindingsCsvDeltaRequest,
    FuzzCandidate,
    FuzzRequest,
    FuzzResult,
    Host,
    Job,
    JohnRequest,
    JwtTestRequest,
    KerberosRoastRequest,
    NmapImportRequest,
    OllamaRceResult,
    PaginatedJobs,
    RateFuzzRequest,
    Recommendation,
    Report,
    ScanDepth,
    ScanMode,
    ScanRequest,
    SecurityAssessment,
    Service,
    ShardFuzzRequest,
    SnmpAuditRequest,
    SourceExploitRequest,
    SpiderRequest,
    SqlmapDumpRequest,
    StatefulFuzzRequest,
    StreamEvent,
    TlsFingerprintRequest,
    TlsInventoryDigestRequest,
    TlsInventoryRequest,
    VulnLeadsRequest,
    VulnVexRequest,
)

# ---- missing required fields ------------------------------------------------


@pytest.mark.parametrize(
    "model",
    [
        ScanRequest,
        VulnLeadsRequest,
        AttackRequest,
        FuzzRequest,
        NmapImportRequest,
        JwtTestRequest,
        AiRequest,
        SourceExploitRequest,
        ADBloodhoundRequest,
    ],
)
def test_missing_required_field_rejected(model):
    # Every model above declares at least one required field; an empty
    # payload must fail rather than silently default.
    with pytest.raises(ValidationError):
        model()


def test_scan_request_requires_target():
    with pytest.raises(ValidationError) as excinfo:
        ScanRequest()
    assert excinfo.value.errors()[0]["loc"] == ("target",)
    assert excinfo.value.errors()[0]["type"] == "missing"


def test_report_requires_mode_and_created_at():
    with pytest.raises(ValidationError):
        Report(target="t")
    with pytest.raises(ValidationError):
        Report(target="t", mode=ScanMode.overt)


def test_job_requires_id_and_status():
    with pytest.raises(ValidationError):
        Job(status="done")
    with pytest.raises(ValidationError):
        Job(id="abc")


def test_service_requires_port():
    with pytest.raises(ValidationError) as excinfo:
        Service()
    assert excinfo.value.errors()[0]["loc"] == ("port",)


def test_host_requires_address():
    with pytest.raises(ValidationError):
        Host()


def test_credential_requires_core_fields():
    with pytest.raises(ValidationError):
        Credential(vendor="acme")


def test_recommendation_requires_rank_title_why_difficulty():
    with pytest.raises(ValidationError):
        Recommendation(rank=1, title="t", why="w")


def test_engagement_requires_name_and_scope():
    with pytest.raises(ValidationError):
        EngagementRequest(scope=["10.0.0.0/24"])
    with pytest.raises(ValidationError):
        EngagementRequest(name="lab")


def test_batch_scan_requires_targets():
    with pytest.raises(ValidationError):
        BatchScanRequest()


def test_paginated_jobs_requires_all_counters():
    with pytest.raises(ValidationError):
        PaginatedJobs(jobs=[])


def test_stream_event_requires_event_job_id_data():
    with pytest.raises(ValidationError):
        StreamEvent(event="log", job_id="abc")


def test_attack_requires_host_service_module_result():
    with pytest.raises(ValidationError):
        Attack(host="h", service="ssh", port=22)


def test_version_lead_and_fuzz_models_require_fields():
    with pytest.raises(ValidationError):
        FuzzCandidate(host="h", service="http")
    with pytest.raises(ValidationError):
        FuzzResult(host="h", service="http", vector="GET /", signal="hang")


def test_security_assessment_requires_level_and_score():
    with pytest.raises(ValidationError):
        SecurityAssessment(host="h")


def test_triage_result_requires_derived_fields():
    from schemas import TriageResult

    with pytest.raises(ValidationError):
        TriageResult(candidate="c")


def test_ollama_rce_result_requires_target_port_command():
    with pytest.raises(ValidationError):
        OllamaRceResult(target="127.0.0.1")


def test_custom_rule_requires_rule_id_name_pattern():
    with pytest.raises(ValidationError):
        CustomRuleRequest(rule_id="r1", name="n")


def test_ci_gate_requires_findings():
    with pytest.raises(ValidationError):
        CiGateRequest()


def test_vuln_vex_request_is_fully_defaulted():
    # VulnVexRequest is fully defaulted by design (operator pastes anything).
    req = VulnVexRequest()
    assert req.files == [] and req.dependencies == []


# ---- rejected types ---------------------------------------------------------


def test_int_target_rejected_for_str_field():
    with pytest.raises(ValidationError) as excinfo:
        ScanRequest(target=123)
    assert excinfo.value.errors()[0]["type"] == "string_type"


def test_list_target_rejected_for_str_field():
    with pytest.raises(ValidationError):
        ScanRequest(target=["a"])


def test_int_scope_rejected_for_list_field():
    with pytest.raises(ValidationError):
        EngagementRequest(name="lab", scope=123)


def test_invalid_mode_enum_rejected():
    with pytest.raises(ValidationError) as excinfo:
        ScanRequest(target="t", mode="noisy")
    assert excinfo.value.errors()[0]["type"] == "enum"


def test_invalid_depth_enum_rejected():
    with pytest.raises(ValidationError):
        ScanRequest(target="t", depth="everything")


def test_wrong_nested_model_type_rejected():
    with pytest.raises(ValidationError):
        Report(
            target="t",
            mode=ScanMode.overt,
            created_at="2026-01-01T00:00:00Z",
            hosts="not-a-list",
        )


def test_non_numeric_port_rejected():
    with pytest.raises(ValidationError):
        Service(port="ssh")


def test_float_port_with_fraction_rejected():
    with pytest.raises(ValidationError):
        Service(port=80.5)


def test_str_int_port_laxly_coerced():
    # pydantic v2 lax mode accepts numeric strings for int fields.
    assert Service(port="80").port == 80


def test_scan_mode_string_laxly_coerced_to_enum():
    req = ScanRequest(target="t", mode="stealth", depth="full")
    assert req.mode is ScanMode.stealth
    assert req.depth is ScanDepth.full


def test_options_dict_allows_any_values():
    req = AttackRequest(target="t", options={"USER_FILE": "/tmp/u", "n": 3})
    assert req.options == {"USER_FILE": "/tmp/u", "n": 3}


# ---- bounded Field() constraints (boundary values) --------------------------


@pytest.mark.parametrize("iterations", [1, 200_000])
def test_fuzz_request_iterations_bounds_ok(iterations):
    assert FuzzRequest(target="t", iterations=iterations).iterations == iterations


@pytest.mark.parametrize("iterations", [0, -1, 200_001])
def test_fuzz_request_iterations_bounds_rejected(iterations):
    with pytest.raises(ValidationError) as excinfo:
        FuzzRequest(target="t", iterations=iterations)
    assert excinfo.value.errors()[0]["type"] in {
        "greater_than_equal",
        "less_than_equal",
    }


@pytest.mark.parametrize("timeout", [0.001, 60.0])
def test_fuzz_request_timeout_bounds_ok(timeout):
    assert FuzzRequest(target="t", timeout=timeout).timeout == timeout


@pytest.mark.parametrize("timeout", [0, -1.0, 60.1])
def test_fuzz_request_timeout_bounds_rejected(timeout):
    with pytest.raises(ValidationError):
        FuzzRequest(target="t", timeout=timeout)


@pytest.mark.parametrize("value", [1, 36_000])
def test_john_max_time_bounds_ok(value):
    assert JohnRequest(hashes="abc", max_time_per_format=value)


@pytest.mark.parametrize("value", [0, 36_001])
def test_john_max_time_bounds_rejected(value):
    with pytest.raises(ValidationError):
        JohnRequest(hashes="abc", max_time_per_format=value)


def test_john_hashes_accepts_str_or_list():
    assert JohnRequest(hashes="a:b").hashes == "a:b"
    assert JohnRequest(hashes=["a:b", "c:d"]).hashes == ["a:b", "c:d"]
    with pytest.raises(ValidationError):
        JohnRequest(hashes=123)


@pytest.mark.parametrize("value", [1, 3600])
def test_kerberos_max_time_bounds_ok(value):
    assert KerberosRoastRequest(domain="lab", max_time=value)


@pytest.mark.parametrize("value", [0, 3601])
def test_kerberos_max_time_bounds_rejected(value):
    with pytest.raises(ValidationError):
        KerberosRoastRequest(domain="lab", max_time=value)


@pytest.mark.parametrize("port", [1, 65_535])
def test_snmp_port_bounds_ok(port):
    assert SnmpAuditRequest(port=port).port == port


@pytest.mark.parametrize("port", [0, 65_536])
def test_snmp_port_bounds_rejected(port):
    with pytest.raises(ValidationError):
        SnmpAuditRequest(port=port)


@pytest.mark.parametrize("depth", [0, 5])
def test_spider_max_depth_bounds_ok(depth):
    assert SpiderRequest(target="http://x", max_depth=depth).max_depth == depth


@pytest.mark.parametrize("depth", [-1, 6])
def test_spider_max_depth_bounds_rejected(depth):
    with pytest.raises(ValidationError):
        SpiderRequest(target="http://x", max_depth=depth)


@pytest.mark.parametrize("pages", [1, 500])
def test_spider_max_pages_bounds_ok(pages):
    assert SpiderRequest(target="http://x", max_pages=pages).max_pages == pages


@pytest.mark.parametrize("pages", [0, 501])
def test_spider_max_pages_bounds_rejected(pages):
    with pytest.raises(ValidationError):
        SpiderRequest(target="http://x", max_pages=pages)


def test_sqlmap_dump_timeout_bounds():
    assert SqlmapDumpRequest(url="http://x", timeout=1).timeout == 1
    assert SqlmapDumpRequest(url="http://x", timeout=3600).timeout == 3600
    with pytest.raises(ValidationError):
        SqlmapDumpRequest(url="http://x", timeout=0)
    with pytest.raises(ValidationError):
        SqlmapDumpRequest(url="http://x", timeout=3601)


def test_tls_request_timeout_bounds():
    for model, kwargs in (
        (TlsFingerprintRequest, {"target": "t"}),
        (TlsInventoryRequest, {}),
    ):
        assert model(timeout=0.5, **kwargs).timeout == 0.5
        assert model(timeout=60.0, **kwargs).timeout == 60.0
        with pytest.raises(ValidationError):
            model(timeout=0, **kwargs)
        with pytest.raises(ValidationError):
            model(timeout=60.1, **kwargs)


def test_container_fuzz_bounds_via_import():
    from schemas import ContainerFuzzRequest

    assert ContainerFuzzRequest(iterations=1).iterations == 1
    assert ContainerFuzzRequest(iterations=20_000).iterations == 20_000
    with pytest.raises(ValidationError):
        ContainerFuzzRequest(iterations=0)
    with pytest.raises(ValidationError):
        ContainerFuzzRequest(iterations=20_001)
    with pytest.raises(ValidationError):
        ContainerFuzzRequest(timeout=10.1)


def test_shard_fuzz_bounds():
    assert ShardFuzzRequest(workers=1, iterations=1).workers == 1
    assert ShardFuzzRequest(workers=8, iterations=2000).workers == 8
    with pytest.raises(ValidationError):
        ShardFuzzRequest(workers=0)
    with pytest.raises(ValidationError):
        ShardFuzzRequest(workers=9)
    with pytest.raises(ValidationError):
        ShardFuzzRequest(iterations=0)
    with pytest.raises(ValidationError):
        ShardFuzzRequest(iterations=2001)
    with pytest.raises(ValidationError):
        ShardFuzzRequest(timeout=30.1)


def test_afl_run_request_bounds():
    assert AflRunRequest(iterations=1).iterations == 1
    assert AflRunRequest(iterations=1_000_000).iterations == 1_000_000
    with pytest.raises(ValidationError):
        AflRunRequest(iterations=0)
    # port is optional but bounded when supplied
    assert AflRunRequest(port=None).port is None
    assert AflRunRequest(port=65_535).port == 65_535
    with pytest.raises(ValidationError):
        AflRunRequest(port=0)
    with pytest.raises(ValidationError):
        AflRunRequest(port=65_536)


def test_rate_fuzz_request_bounds():
    assert RateFuzzRequest(url="http://x", requests=1).requests == 1
    assert RateFuzzRequest(url="http://x", requests=200).requests == 200
    with pytest.raises(ValidationError):
        RateFuzzRequest(url="http://x", requests=0)
    with pytest.raises(ValidationError):
        RateFuzzRequest(url="http://x", requests=201)
    with pytest.raises(ValidationError):
        RateFuzzRequest(url="http://x", timeout=30.1)
    with pytest.raises(ValidationError):
        RateFuzzRequest(url="http://x", max_backoff=120.1)


def test_stateful_fuzz_request_bounds():
    assert StatefulFuzzRequest(login_url="http://x", iterations=1).iterations == 1
    assert StatefulFuzzRequest(login_url="http://x", iterations=200).iterations == 200
    with pytest.raises(ValidationError):
        StatefulFuzzRequest(login_url="http://x", iterations=0)
    with pytest.raises(ValidationError):
        StatefulFuzzRequest(login_url="http://x", iterations=201)
    with pytest.raises(ValidationError):
        StatefulFuzzRequest(login_url="http://x", timeout=30.1)


# ---- empty-string and default behavior --------------------------------------


def test_empty_strings_accepted_for_str_fields():
    # str fields have no min_length: an empty target/xml is valid input
    # (downstream routers decide how to react, not the schema).
    assert ScanRequest(target="").target == ""
    assert NmapImportRequest(xml="").xml == ""
    assert AttackRequest(target="").target == ""


def test_coverage_defaults():
    cov = Coverage()
    assert cov.depth == "standard"
    assert cov.ports_spec == "top-1000"
    assert cov.max_ports == 1000
    assert cov.complete is False


def test_scan_mode_and_depth_members():
    assert [m.value for m in ScanMode] == ["stealth", "tor", "overt"]
    assert [d.value for d in ScanDepth] == ["quick", "standard", "full"]


def test_bisect_result_is_not_a_pytest_class():
    # BisectResult deliberately sets __test__ = False so pytest does not
    # collect it as a test class.
    assert BisectResult.__test__ is False
    res = BisectResult()
    assert res.mode == "marker" and res.reduced is False


# ---- default isolation (mutable defaults are per-instance) ------------------


def test_list_defaults_not_shared_between_instances():
    a = Report(target="a", mode=ScanMode.overt, created_at="2026-01-01T00:00:00Z")
    b = Report(target="b", mode=ScanMode.tor, created_at="2026-01-01T00:00:00Z")
    a.hosts.append(Host(address="10.0.0.1"))
    assert b.hosts == []


def test_default_factory_lists_not_shared():
    one = CiGateRequest(findings=[])
    two = CiGateRequest(findings=[])
    one.ignore_rule_ids.append("r1")
    assert two.ignore_rule_ids == []


def test_optional_none_fields_default_to_none():
    job = Job(id="abc", status="queued")
    assert job.report is None
    assert job.error is None
    assert job.target is None
    assert job.type is None
    attack = Attack(host="h", service="ssh", module="m", result="skipped")
    assert attack.port is None and attack.session_id is None


def test_union_field_accepts_str_dict_and_none():
    # FindingsCsvDeltaRequest / TLS digest inventory accept several shapes.
    assert FindingsCsvDeltaRequest().before is None
    assert FindingsCsvDeltaRequest(before="a,b\n").before == "a,b\n"
    assert FindingsCsvDeltaRequest(after={"content": "x"}).after == {"content": "x"}
    digest = TlsInventoryDigestRequest(inventory={"entries": []})
    assert digest.inventory == {"entries": []}
    assert TlsInventoryDigestRequest(label="run-1").label == "run-1"


# ---- extra-field handling and serialization round trips ---------------------


def test_extra_fields_are_ignored_at_top_level_and_nested():
    request = ScanRequest.model_validate(
        {"target": "lab.example", "unexpected": "ignored"}
    )
    assert request.target == "lab.example"
    assert "unexpected" not in request.model_dump()

    job = Job.model_validate(
        {
            "id": "job-1",
            "status": "done",
            "unexpected": "ignored",
            "report": {
                "target": "lab.example",
                "mode": "overt",
                "created_at": "2026-01-01T00:00:00Z",
                "unexpected": "ignored",
                "hosts": [{"address": "192.0.2.10", "unexpected": "ignored"}],
            },
        }
    )
    dumped = job.model_dump()
    assert "unexpected" not in dumped
    assert "unexpected" not in dumped["report"]
    assert "unexpected" not in dumped["report"]["hosts"][0]


def test_main_request_model_round_trips_through_json_dump():
    request = ScanRequest(
        target="lab.example",
        mode=ScanMode.stealth,
        do_dns_recon=False,
        do_attack=True,
        depth=ScanDepth.full,
    )

    payload = request.model_dump(mode="json")
    assert payload["mode"] == "stealth"
    assert payload["depth"] == "full"
    assert ScanRequest.model_validate(payload) == request


def test_main_response_models_round_trip_with_nested_models():
    report = Report(
        target="lab.example",
        mode=ScanMode.overt,
        created_at="2026-01-01T00:00:00Z",
        hosts=[
            Host(
                address="192.0.2.10",
                services=[Service(port=443, service="https", state="open")],
            )
        ],
        credentials=[
            Credential(
                service="https",
                host="192.0.2.10",
                user="operator",
                password="test-only",
                verified=True,
            )
        ],
        coverage=Coverage(depth="full", ports_spec="1-65535", max_ports=65535),
    )
    job = Job(
        id="job-1",
        status="done",
        progress=100.0,
        report=report,
        log=["scan complete"],
        target="lab.example",
        type="scan",
    )

    report_payload = report.model_dump(mode="json")
    job_payload = job.model_dump(mode="json")
    assert report_payload["mode"] == "overt"
    assert job_payload["report"] == report_payload
    assert Report.model_validate(report_payload) == report
    assert Job.model_validate(job_payload) == job
