"""Модульні тести перевірки структури та правил аналізу (Варіант 1)."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from labs.lab04 import analysis

CVE_ID = "CVE-2099-10001"
VARIANT_1 = 1


def _set_primary_cvss(
    payload: dict[str, Any],
    **updates: Any,
) -> dict[str, Any]:
    """Оновлює поля cvssData у копії синтетичної відповіді."""
    cvss_data = payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss_data.update(updates)
    return payload


@pytest.mark.parametrize(
    ("score", "expected_decision"),
    [
        (6.9, "other"),
        (7.0, "review"),
        (7.1, "review"),
        (9.8, "review"),
    ],
)
def test_variant1_threshold_boundaries(
    sample_payload: dict[str, Any],
    score: float,
    expected_decision: str,
) -> None:
    """Перевіряє оцінки нижче порога, точно на порозі (7.0) і вище порога."""
    _set_primary_cvss(sample_payload, baseScore=score, attackVector="NETWORK")

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == "NETWORK"
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }


@pytest.mark.parametrize(
    "vector_value",
    ["LOCAL", "ADJACENT_NETWORK", "PHYSICAL"],
)
def test_variant1_high_score_non_matching_attack_vector(
    sample_payload: dict[str, Any],
    vector_value: str,
) -> None:
    """Висока оцінка за невідповідного attackVector дає стан other."""
    _set_primary_cvss(sample_payload, baseScore=9.8, attackVector=vector_value)

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["decision"] == "other"
    assert report["observed"] == vector_value
    assert report["score"] == 9.8


def test_not_found_returns_expected_report() -> None:
    """Порожній список vulnerabilities формує звіт зі станом not_found."""
    payload = {"totalResults": 0, "vulnerabilities": []}

    record = analysis.extract_record(payload, CVE_ID)
    assert record is None

    report = analysis.build_report(record, CVE_ID, VARIANT_1)
    assert report == {
        "cve_id": CVE_ID,
        "variant": 1,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 7.0,
            "field": "attackVector",
            "expected": "NETWORK",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_status_skips_metrics_analysis(
    sample_payload: dict[str, Any],
) -> None:
    """Статус Rejected дає rejected без аналізу оцінок навіть за score 9.8."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = "broken-metrics-ignored-for-rejected"

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert (
        report["description"]
        == "Synthetic vulnerability for offline API testing."
    )
    assert report["cvss_version"] is None
    assert report["score"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["observed"] is None


def test_missing_vuln_status_gives_insufficient_data_without_metrics(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутній vulnStatus дає insufficient_data без аналізу оцінок."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    del cve["vulnStatus"]
    cve["metrics"] = "broken-metrics-ignored-when-status-missing"

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize(
    "metrics_value",
    [
        "DELETE_METRICS",
        {},
        {"cvssMetricV31": []},
        {"cvssMetricV2": [{"source": "nvd@nist.gov", "cvssData": {}}]},
    ],
)
def test_missing_cvss_v31_gives_insufficient_data(
    sample_payload: dict[str, Any],
    metrics_value: Any,
) -> None:
    """Відсутність оцінки CVSS v3.1 дає стан insufficient_data."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    if metrics_value == "DELETE_METRICS":
        del cve["metrics"]
    else:
        cve["metrics"] = metrics_value

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутність поля attackVector у cvssData дає insufficient_data."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    del cvss_data["attackVector"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["cvss_version"] == "3.1"
    assert report["observed"] is None


@pytest.mark.parametrize(
    "bad_value",
    [None, "", "network", "REMOTE", 123, True, ["NETWORK"]],
)
def test_invalid_variant_field_raises_value_error(
    sample_payload: dict[str, Any],
    bad_value: Any,
) -> None:
    """Некоректний тип або значення поля attackVector спричиняє ValueError."""
    _set_primary_cvss(sample_payload, attackVector=bad_value)

    record = analysis.extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT_1)


def test_primary_metric_has_priority_over_earlier_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """Перша оцінка Primary має пріоритет над попередньою Secondary."""
    secondary = {
        "source": "secondary@example.invalid",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
            "attackVector": "LOCAL",
            "baseScore": 2.1,
        },
    }
    primary = {
        "source": "primary@example.invalid",
        "type": "Primary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attackVector": "NETWORK",
            "baseScore": 8.5,
        },
    }
    second_primary = {
        "source": "second-primary@example.invalid",
        "type": "Primary",
        "cvssData": "invalid-unselected-entry-ignored",
    }
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"] = [secondary, primary, second_primary]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["score_source"] == "primary@example.invalid"
    assert report["score"] == 8.5
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


def test_fallback_to_first_metric_when_no_primary(
    sample_payload: dict[str, Any],
) -> None:
    """За відсутності Primary вибирається перший елемент списку v3.1."""
    first_secondary = {
        "source": "cna-first@example.invalid",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "attackVector": "NETWORK",
            "baseScore": 7.5,
        },
    }
    second_secondary = {
        "source": "cna-second@example.invalid",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "attackVector": "LOCAL",
            "baseScore": 3.0,
        },
    }
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"] = [first_secondary, second_secondary]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["score_source"] == "cna-first@example.invalid"
    assert report["score"] == 7.5
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "bad_score",
    ["9.8", True, False, None, -0.1, 10.1, float("inf"), float("nan")],
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    """Некоректні значення baseScore відхиляються через ValueError."""
    _set_primary_cvss(sample_payload, baseScore=bad_score)

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


@pytest.mark.parametrize(
    "bad_payload",
    [
        [],
        {},
        {"vulnerabilities": "not-a-list"},
        {"vulnerabilities": [{}, {}]},
        {"vulnerabilities": ["not-a-dict"]},
        {"vulnerabilities": [{"cve": "not-a-dict"}]},
    ],
)
def test_invalid_top_level_structure_raises_value_error(
    bad_payload: Any,
) -> None:
    """Порушення структури відповіді викликає ValueError."""
    with pytest.raises(ValueError):
        analysis.extract_record(bad_payload, CVE_ID)


def test_mismatched_cve_id_raises_value_error(
    sample_payload: dict[str, Any],
) -> None:
    """Невідповідність cve.id запитаному ідентифікатору викликає ValueError."""
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, "CVE-2099-99999")


@pytest.mark.parametrize(
    ("key", "bad_value"),
    [
        ("metrics", None),
        ("metrics", []),
        ("vulnStatus", None),
        ("vulnStatus", ""),
        ("vulnStatus", "   "),
        ("descriptions", None),
        ("descriptions", [{"lang": "en", "value": 123}]),
    ],
)
def test_invalid_cve_field_types_raise_value_error(
    sample_payload: dict[str, Any],
    key: str,
    bad_value: Any,
) -> None:
    """Наявне поле з некоректним типом (включно з null) спричиняє помилку."""
    sample_payload["vulnerabilities"][0]["cve"][key] = bad_value

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_invalid_cvss_version_raises_value_error(
    sample_payload: dict[str, Any],
) -> None:
    """Наявне поле cvssData.version, відмінне від '3.1', є помилкою."""
    _set_primary_cvss(sample_payload, version="3.0")

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_optional_metric_fields_absent_become_none(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутні необов'язкові поля version, vectorString, source -> None."""
    metric = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    sample_payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "uk", "value": "Український опис"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First non-empty English description."},
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT_1)

    assert report["cvss_version"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["description"] == "First non-empty English description."
    assert report["decision"] == "review"


def test_extract_and_build_do_not_mutate_payload(
    sample_payload: dict[str, Any],
) -> None:
    """Функції аналізу не змінюють вхідний словник payload."""
    original = copy.deepcopy(sample_payload)

    record = analysis.extract_record(sample_payload, CVE_ID)
    analysis.build_report(record, CVE_ID, VARIANT_1)

    assert sample_payload == original


@pytest.mark.parametrize("bad_variant", [0, 16, -1, True, False, "1", 1.0])
def test_invalid_variant_raises_value_error(
    sample_payload: dict[str, Any],
    bad_variant: Any,
) -> None:
    """Некоректний номер варіанта відхиляється з ValueError."""
    record = analysis.extract_record(sample_payload, CVE_ID)

    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, bad_variant)
