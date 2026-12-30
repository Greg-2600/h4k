# Deterministic offline edge-case tests for services/cvss.py (issue #308).
#
# Complements tests/test_cvss.py: this file focuses on malformed or
# truncated vector strings, missing and duplicate metrics, boundary
# scores and the severity band edges. Fully offline -- no network, model,
# clock or engagement store.
import pytest
from services.cvss import parse_vector, score_vector, severity_for

_V31_BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_V40_BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

# ---- malformed or truncated vectors ----------------------------------------


@pytest.mark.parametrize(
    "vector",
    [
        None,  # type: ignore[arg-type] -- runtime guard: (vector or "")
        "",
        "   ",
        "not a cvss vector at all",
        "CVSS:3.1/",  # version header with no metrics at all
        "CVSS:4.0/",
        "CVSS:3.1/AV:N/AC:",  # truncated mid metric pair
        "CVSS:3.1/AV:/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # empty value
        "CVSS:3.1/AV:N/AC: L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # interior space
        "CVSS:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h",  # lowercase keys+values
        "CVSS:3.1/AV:N1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # digit in v3.1 value
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H:extra",  # extra colon
        "CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.10/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 3.1 is not 3.10
    ],
)
def test_malformed_or_truncated_vectors_are_rejected(vector):
    with pytest.raises(ValueError, match="vector must start"):
        parse_vector(vector)


@pytest.mark.parametrize("vector", [_V31_BASE, f"  {_V31_BASE}  ", f"\t{_V31_BASE}\n"])
def test_surrounding_whitespace_is_stripped(vector):
    assert parse_vector(vector)["version"] == "3.1"


# ---- missing metrics --------------------------------------------------------

_V31_FULL = {
    "AV": "N",
    "AC": "L",
    "PR": "N",
    "UI": "N",
    "S": "U",
    "C": "H",
    "I": "H",
    "A": "H",
}
_V40_FULL = {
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


@pytest.mark.parametrize("key", ("AV", "AC", "PR", "UI", "S", "C", "I", "A"))
def test_v31_missing_single_metric_is_reported(key):
    metrics = {k: v for k, v in _V31_FULL.items() if k != key}
    vector = "CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in metrics.items())
    with pytest.raises(ValueError, match=rf"v3\.1 vector missing: {key}"):
        parse_vector(vector)


@pytest.mark.parametrize(
    "key",
    ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"),
)
def test_v40_missing_single_metric_is_reported(key):
    metrics = {k: v for k, v in _V40_FULL.items() if k != key}
    vector = "CVSS:4.0/" + "/".join(f"{k}:{v}" for k, v in metrics.items())
    with pytest.raises(ValueError, match=rf"v4\.0 vector missing: {key}"):
        parse_vector(vector)


# ---- duplicate metrics (current behaviour: last occurrence wins) -----------


def test_v31_duplicate_metric_keeps_the_last_value():
    # The parser collapses repeats (dict overwrite), so the last occurrence
    # wins -- pinned here so changing that is a conscious decision.
    vector = "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    parsed = parse_vector(vector)
    assert parsed["metrics"]["AV"] == "L"
    canonical = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert score_vector(vector)["score"] == score_vector(canonical)["score"]


def test_v31_identical_duplicate_metric_is_harmless():
    vector = "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    parsed = parse_vector(vector)
    assert parsed["metrics"]["AV"] == "N"
    assert len(parsed["metrics"]) == 8  # collapsed, not kept twice


def test_v31_duplicate_scope_metric_switches_the_scope_formulas():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/S:C/C:H/I:H/A:H"
    parsed = parse_vector(vector)
    assert parsed["metrics"]["S"] == "C"
    # same result as the canonical scope-changed vector (Log4Shell)
    assert score_vector(vector)["score"] == 10.0


def test_v31_duplicate_with_invalid_second_value_is_rejected():
    vector = "CVSS:3.1/AV:N/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    with pytest.raises(ValueError, match=r"bad v3\.1 AV:X"):
        parse_vector(vector)


def test_v40_duplicate_metric_keeps_the_last_value():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SI:S/SA:N"
    parsed = parse_vector(vector)
    assert parsed["metrics"]["SI"] == "S"
    assert score_vector(vector, 8.0)["score"] == 8.0


def test_v40_duplicate_with_invalid_second_value_is_rejected():
    vector = "CVSS:4.0/AV:N/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    with pytest.raises(ValueError, match=r"bad v4\.0 AV:Z"):
        parse_vector(vector)


def test_unknown_extra_metrics_are_kept_but_never_scored():
    # Current behaviour: only the known base metrics are validated, so an
    # extra (typo'd or future) metric is kept in the dict but ignored when
    # scoring. Pinned here so tightening it later is a conscious change.
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O"
    parsed = parse_vector(vector)
    assert parsed["metrics"]["E"] == "F"
    assert parsed["metrics"]["RL"] == "O"
    assert score_vector(vector)["score"] == 9.8


# ---- syntax-valid vectors with semantically bad values ---------------------


@pytest.mark.parametrize(
    ("vector", "message"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H", "bad v3.1 S:X"),
        ("CVSS:3.1/AV:N/AC:L/PR:X/UI:N/S:U/C:H/I:H/A:H", "bad v3.1 PR:X"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:Z/S:U/C:H/I:H/A:H", "bad v3.1 UI:Z"),
        # v4.0 values may carry digits syntactically but must still be valid
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N1",
            "bad v4.0 SA:N1",
        ),
    ],
)
def test_syntax_valid_vectors_with_bad_values_are_rejected(vector, message):
    with pytest.raises(ValueError, match=message):
        parse_vector(vector)


# ---- boundary scores and severity band edges -------------------------------


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (0.0, "none"),
        (3.9, "low"),
        (4.0, "medium"),
        (6.9, "medium"),
        (7.0, "high"),
        (8.9, "high"),
        (9.0, "critical"),
        (10.0, "critical"),
    ],
)
def test_severity_band_boundary_scores(score, band):
    assert severity_for(score) == band


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (-0.001, "none"),
        (0.001, "low"),
        (3.99, "low"),
        (4.01, "medium"),
        (6.99, "medium"),
        (7.01, "high"),
        (8.99, "high"),
        (9.01, "critical"),
    ],
)
def test_severity_band_edges_just_below_and_above(score, band):
    assert severity_for(score) == band


@pytest.mark.parametrize(
    ("vector", "score", "band"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N", 0.0, "none"),
    ],
)
def test_computed_scores_land_in_the_expected_band(vector, score, band):
    scored = score_vector(vector)
    assert scored["score"] == score
    assert severity_for(scored["score"]) == band


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:N/A:N",
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:N/I:L/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    ],
)
def test_computed_scores_stay_within_zero_and_ten(vector):
    scored = score_vector(vector)
    assert 0.0 <= scored["score"] <= 10.0


def test_scope_changed_uses_a_different_pr_weighting():
    unchanged = score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
    changed = score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
    assert changed["score"] > unchanged["score"]
