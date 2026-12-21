# CVSS re-score tests: exact v3.1 scoring, honest v4.0 handling, and the
# engagement store's append-only override audit trail. Fully offline -- no
# network, model, clock or dataset bundle.
import pytest
from services.cvss import parse_vector, score_v31, score_vector, severity_for
from services.engagement import EngagementStore, ScopeError

# ---- scoring (published FIRST vectors) ------------------------------------


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        # CVE-2021-44228 (Log4Shell)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_v31_published_vectors(vector, expected):
    assert score_v31(parse_vector(vector)["metrics"]) == expected
    scored = score_vector(vector)
    assert scored["version"] == "3.1"
    assert scored["computed"] is True
    assert scored["score"] == expected


def test_v31_scores_are_rounded_up_to_one_decimal():
    # 5.3 is the spec's rounded-up value, not 5.25.
    scored = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    assert f"{scored['score']:.1f}" == "5.3"


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (10.0, "critical"),
        (9.0, "critical"),
        (8.9, "high"),
        (7.0, "high"),
        (6.9, "medium"),
        (4.0, "medium"),
        (3.9, "low"),
        (0.1, "low"),
        (0.0, "none"),
    ],
)
def test_severity_bands(score, band):
    assert severity_for(score) == band


def test_v40_requires_an_operator_asserted_score():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/" "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    with pytest.raises(ValueError, match="asserted"):
        score_vector(vector)
    scored = score_vector(vector, 9.3)
    assert scored["version"] == "4.0"
    assert scored["computed"] is False
    assert scored["score"] == 9.3
    assert scored["metrics"]["AT"] == "N"


@pytest.mark.parametrize("asserted", [-0.1, 10.1, "high"])
def test_v40_rejects_a_bad_asserted_score(asserted):
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    with pytest.raises(ValueError, match="asserted score"):
        score_vector(vector, asserted)


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
        # v3.1 vector missing the scope metric
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H",
        # unknown metric value
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        # v4.0 vector missing a base metric
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
    ],
)
def test_bad_vectors_are_rejected(vector):
    with pytest.raises(ValueError):
        parse_vector(vector)


# ---- override audit trail -------------------------------------------------


@pytest.fixture
def store(tmp_path):
    return EngagementStore(tmp_path / "engagements.db")


@pytest.fixture
def eng(store):
    return store.create_engagement("acme", ["10.0.0.0/24"])


@pytest.fixture
def vuln(store, eng):
    store.record_vuln(
        eng["id"],
        "10.0.0.5",
        {"name": "OpenSSH outdated", "severity": "high", "cwe": "CWE-1104"},
    )
    return "10.0.0.5", "OpenSSH outdated"


def _override(store, eng, host, name, **kwargs):
    payload = {
        "new_severity": "critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "score": 9.8,
        "rationale": "internet-exposed and pre-auth",
        "actor": "alice",
    }
    payload.update(kwargs)
    return store.record_override(eng["id"], host, name, **payload)


def test_override_applies_to_effective_vulns(store, eng, vuln):
    host, name = vuln
    row = _override(store, eng, host, name)
    assert row["old_severity"] == "high"
    assert row["new_severity"] == "critical"
    assert row["actor"] == "alice"

    effective = store.effective_vulns(eng["id"])
    assert len(effective) == 1
    finding = effective[0]
    assert finding["severity"] == "critical"
    assert finding["original_severity"] == "high"
    assert finding["override"]["score"] == 9.8
    assert finding["override"]["rationale"] == "internet-exposed and pre-auth"
    # the stored finding itself is untouched
    assert store.vulns(eng["id"])[0]["severity"] == "high"


def test_override_history_is_append_only_and_newest_wins(store, eng, vuln):
    host, name = vuln
    _override(store, eng, host, name, new_severity="critical", score=9.8)
    _override(
        store,
        eng,
        host,
        name,
        new_severity="medium",
        score=5.5,
        rationale="mitigated by WAF",
        actor="bob",
    )
    history = store.list_overrides(eng["id"])
    assert [row["new_severity"] for row in history] == ["medium", "critical"]
    assert history[0]["actor"] == "bob"
    assert history[1]["old_severity"] == "high"
    # a later override's from-value is the original finding, not the last override
    assert history[0]["old_severity"] == "high"
    assert store.effective_vulns(eng["id"])[0]["severity"] == "medium"


def test_override_keeps_suppression_annotation(store, eng, vuln):
    host, name = vuln
    store.suppress_vuln(eng["id"], host, name, "false positive", days=30, actor="x")
    _override(store, eng, host, name)
    finding = store.effective_vulns(eng["id"])[0]
    assert finding["suppressed"] is True
    assert finding["severity"] == "critical"


def test_override_is_scope_enforced(store, eng, vuln):
    _host, name = vuln
    with pytest.raises(ScopeError):
        _override(store, eng, "192.168.5.5", name)


def test_override_rejects_an_unknown_finding(store, eng):
    with pytest.raises(ValueError, match="unknown finding"):
        _override(store, eng, "10.0.0.5", "not-a-finding")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rationale": " "},
        {"vector": ""},
        {"new_severity": "urgent"},
        {"score": 11.0},
        {"score": "high"},
    ],
)
def test_override_validates_its_inputs(store, eng, vuln, kwargs):
    host, name = vuln
    with pytest.raises(ValueError):
        _override(store, eng, host, name, **kwargs)


# ---- additional parser and scoring edges ----------------------------------


@pytest.mark.parametrize(
    ("vector", "message"),
    [
        (
            "CVSS:3.1/AV:N",
            "v3.1 vector missing: AC, PR, UI, S, C, I, A",
        ),
        (
            "CVSS:4.0/AV:N",
            "v4.0 vector missing: AC, AT, PR, UI, VC, VI, VA, SC, SI, SA",
        ),
    ],
)
def test_parse_vector_reports_all_missing_base_metrics(vector, message):
    with pytest.raises(ValueError, match=message):
        parse_vector(vector)


@pytest.mark.parametrize(
    "vector",
    [
        "cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/",
    ],
)
def test_parse_vector_rejects_malformed_syntax(vector):
    with pytest.raises(ValueError, match="vector must start"):
        parse_vector(vector)


@pytest.mark.parametrize(
    ("metric", "value"),
    [("AV", "X"), ("AT", "L"), ("SI", "X")],
)
def test_parse_v40_rejects_invalid_metric_values(metric, value):
    metrics = {
        "AV": "N",
        "AC": "L",
        "AT": "N",
        "PR": "N",
        "UI": "N",
        "VC": "H",
        "VI": "H",
        "VA": "H",
        "SC": "N",
        "SI": "N",
        "SA": "N",
    }
    metrics[metric] = value
    vector = "CVSS:4.0/" + "/".join(f"{key}:{val}" for key, val in metrics.items())
    with pytest.raises(ValueError, match=f"bad v4.0 {metric}:{value}"):
        parse_vector(vector)


def test_v31_zero_impact_with_changed_scope_scores_zero():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N"
    assert score_vector(vector)["score"] == 0.0


@pytest.mark.parametrize(
    ("asserted", "expected"),
    [(0.0, 0.0), (10.0, 10.0), (9.96, 10.0)],
)
def test_v40_asserted_score_boundaries_are_accepted_and_rounded(asserted, expected):
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert score_vector(vector, asserted)["score"] == expected


@pytest.mark.parametrize("score", [-0.1, float("nan")])
def test_severity_below_zero_or_nan_is_none(score):
    assert severity_for(score) == "none"
