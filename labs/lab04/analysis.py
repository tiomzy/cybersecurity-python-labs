"""Перевірка відповіді NVD API 2.0 та застосування правила варіанта."""

from __future__ import annotations

import math
from typing import Any

ALLOWED_CVSS_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset(
        {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}
    ),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {
        "threshold": 7.0,
        "field": "confidentialityImpact",
        "expected": "HIGH",
    },
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {
        "threshold": 6.0,
        "field": "userInteraction",
        "expected": "REQUIRED",
    },
    12: {
        "threshold": 6.0,
        "field": "confidentialityImpact",
        "expected": "LOW",
    },
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def validate_variant(variant: Any) -> int:
    """Перевіряє, що номер варіанта є цілим числом від 1 до 15 (не bool)."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError(
            "Номер варіанта має бути цілим числом від 1 до 15 (не bool)."
        )
    return variant


def _extract_optional_nonempty_str(
    container: dict[str, Any],
    key: str,
    label: str,
) -> str | None:
    """Повертає None, якщо ключа немає, або непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {label} має бути непорожнім рядком.")
    return value


def _extract_description(cve: dict[str, Any]) -> str | None:
    """Перевіряє descriptions і повертає перший непорожній англійський опис."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле descriptions має бути списком.")

    english_description: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент descriptions має бути словником.")
        if "lang" not in item or not isinstance(item["lang"], str):
            raise ValueError("Поле descriptions[].lang має бути рядком.")
        if "value" not in item or not isinstance(item["value"], str):
            raise ValueError("Поле descriptions[].value має бути рядком.")
        if (
            english_description is None
            and item["lang"] == "en"
            and item["value"].strip()
        ):
            english_description = item["value"]
    return english_description


def _select_cvss_v31_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає першу оцінку CVSS v3.1 типу Primary або перший елемент."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле metrics має бути словником.")

    if "cvssMetricV31" not in metrics:
        return None
    cvss_list = metrics["cvssMetricV31"]
    if not isinstance(cvss_list, list):
        raise ValueError("Поле metrics.cvssMetricV31 має бути списком.")
    if not cvss_list:
        return None

    for item in cvss_list:
        if not isinstance(item, dict):
            raise ValueError("Елемент cvssMetricV31 має бути словником.")

    for item in cvss_list:
        if item.get("type") == "Primary":
            return item
    return cvss_list[0]


def _validate_base_score(cvss_data: dict[str, Any]) -> int | float:
    """Перевіряє, що baseScore є скінченним числом від 0 до 10 (не bool)."""
    if "baseScore" not in cvss_data:
        raise ValueError("У cvssData відсутнє обов'язкове поле baseScore.")
    score = cvss_data["baseScore"]
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("Поле baseScore має бути числом (не bool).")
    if not math.isfinite(score) or score < 0 or score > 10:
        raise ValueError(
            "Поле baseScore має бути скінченним числом у межах 0..10."
        )
    return score


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє структуру відповіді NVD і повертає внутрішній запис або None.

    Формат внутрішнього запису (словник):
        - ``cve_id`` (str): перевірений ідентифікатор CVE.
        - ``vuln_status`` (str | None): статус ``vulnStatus`` або ``None``.
        - ``description`` (str | None): перший непорожній опис англійською.
        - ``cvss_version`` (str | None): ``"3.1"`` або ``None``.
        - ``score`` (int | float | None): вибрана оцінка ``baseScore``.
        - ``score_source`` (str | None): поле ``source`` вибраної оцінки.
        - ``vector`` (str | None): ``vectorString`` вибраної оцінки.
        - ``cvss_data`` (dict[str, Any] | None): поверхнева копія словника
          ``cvssData`` вибраної оцінки для подальшої перевірки поля варіанта
          у ``build_report``.

    Функція не змінює переданий ``payload`` і піднімає ``ValueError`` за
    порушення контракту структури або типів даних.
    """
    if not isinstance(payload, dict):
        raise ValueError("Корінь відповіді NVD має бути словником.")
    if "vulnerabilities" not in payload or not isinstance(
        payload["vulnerabilities"], list
    ):
        raise ValueError("Поле vulnerabilities має бути списком.")

    vulnerabilities = payload["vulnerabilities"]
    if len(vulnerabilities) == 0:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError(
            "Очікується нуль або один елемент у списку vulnerabilities."
        )

    item = vulnerabilities[0]
    if not isinstance(item, dict):
        raise ValueError("Елемент vulnerabilities має бути словником.")
    cve = item.get("cve")
    if not isinstance(cve, dict):
        raise ValueError("Поле cve має бути словником.")

    actual_id = cve.get("id")
    if not isinstance(actual_id, str) or actual_id != cve_id:
        raise ValueError(
            "Ідентифікатор cve.id не збігається із запитаним CVE."
        )

    vuln_status = _extract_optional_nonempty_str(
        cve, "vulnStatus", "vulnStatus"
    )
    description = _extract_description(cve)

    record: dict[str, Any] = {
        "cve_id": actual_id,
        "vuln_status": vuln_status,
        "description": description,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return record

    selected = _select_cvss_v31_metric(cve)
    if selected is None:
        return record

    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("Поле cvssData вибраної оцінки має бути словником.")

    score = _validate_base_score(cvss_data)
    cvss_version = _extract_optional_nonempty_str(
        cvss_data, "version", "cvssData.version"
    )
    if cvss_version is not None and cvss_version != "3.1":
        raise ValueError("Поле cvssData.version має дорівнювати '3.1'.")

    vector = _extract_optional_nonempty_str(
        cvss_data, "vectorString", "cvssData.vectorString"
    )
    score_source = _extract_optional_nonempty_str(selected, "source", "source")

    record["cvss_version"] = cvss_version
    record["score"] = score
    record["score_source"] = score_source
    record["vector"] = vector
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Застосовує правило варіанта до внутрішнього запису й формує звіт.

    Перевіряє коректність номера варіанта та значення поля варіанта у
    ``cvss_data`` вибраної оцінки за допустимими значеннями CVSS v3.1.
    """
    valid_variant = validate_variant(variant)
    rule = dict(VARIANT_RULES[valid_variant])

    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": valid_variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    if not isinstance(record, dict):
        raise ValueError("Внутрішній запис має бути словником або None.")

    report["description"] = record.get("description")
    vuln_status = record.get("vuln_status")
    report["vuln_status"] = vuln_status

    if vuln_status == "Rejected":
        report["decision"] = "rejected"
        return report

    if vuln_status is None:
        report["decision"] = "insufficient_data"
        return report

    cvss_data = record.get("cvss_data")
    score = record.get("score")
    if cvss_data is None or score is None:
        report["decision"] = "insufficient_data"
        return report

    if not isinstance(cvss_data, dict):
        raise ValueError("Поле cvss_data у записі має бути словником.")

    report["cvss_version"] = record.get("cvss_version")
    report["score"] = score
    report["score_source"] = record.get("score_source")
    report["vector"] = record.get("vector")

    field = rule["field"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed = cvss_data[field]
    allowed = ALLOWED_CVSS_VALUES[field]
    if not isinstance(observed, str) or observed not in allowed:
        raise ValueError(
            f"Неприпустиме значення поля cvssData.{field} для CVSS v3.1."
        )

    report["observed"] = observed
    if score >= rule["threshold"] and observed == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
