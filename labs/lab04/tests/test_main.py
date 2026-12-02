"""Інтеграційні тести CLI-інтерфейсу (labs/lab04/main.py)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

SAMPLE_FILE = (
    Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
)


def test_cli_local_input_forms_variant1_report(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Локальний запуск формує звіт Варіанта 1 без звернення до мережі."""
    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 1,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "attackVector",
            "expected": "NETWORK",
        },
        "observed": "NETWORK",
        "decision": "review",
    }


def test_cli_other_variant_via_monkeypatch(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Підміна VARIANT_NUMBER у main застосовує правило іншого варіанта."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", 8)

    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["variant"] == 8
    assert report["observed"] == "UNCHANGED"
    assert report["decision"] == "other"


def test_cli_missing_input_file_returns_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Відсутній файл завершується кодом 1 і повідомленням у stderr."""
    missing = tmp_path / "does_not_exist.json"

    exit_code = main.main(["--cve", "CVE-2099-10001", "--input", str(missing)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_invalid_json_file_returns_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Некоректний JSON завершується кодом 1 і повідомленням у stderr."""
    broken_file = tmp_path / "broken.json"
    broken_file.write_text("{not valid json", encoding="utf-8")

    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(broken_file)]
    )
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "JSON" in captured.err


def test_cli_invalid_structure_file_returns_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Порушення структури NVD у JSON-файлі завершується кодом 1."""
    bad_file = tmp_path / "bad_structure.json"
    bad_file.write_text(json.dumps({"wrong": []}), encoding="utf-8")

    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(bad_file)]
    )
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert captured.err.strip() != ""


@pytest.mark.parametrize(
    "bad_cve",
    ["cve-2021-44228", "CVE-21-44228", "CVE-2021-123", "INVALID"],
)
def test_cli_invalid_cve_format_returns_2(
    bad_cve: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Некоректний формат --cve повертає код 2 і пише помилку в stderr."""
    exit_code = main.main(["--cve", bad_cve, "--input", str(SAMPLE_FILE)])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_missing_cve_argument_exits_with_code_2(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Відсутність обов'язкового --cve завершується SystemExit(2)."""
    with pytest.raises(SystemExit) as exc_info:
        main.main([])

    captured = capsys.readouterr()
    assert exc_info.value.code == 2
    assert captured.err.strip() != ""


@pytest.mark.parametrize("bad_variant", [0, 16, True, "1"])
def test_cli_invalid_variant_returns_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_variant: Any,
) -> None:
    """Некоректний VARIANT_NUMBER завершується кодом 2."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad_variant)

    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_api_mode_success(
    monkeypatch: pytest.MonkeyPatch,
    sample_payload: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Режим API формує JSON-звіт за даними, повернутими клієнтом."""
    monkeypatch.setattr(
        api_client,
        "fetch_response",
        lambda cve_id: sample_payload,
    )

    exit_code = main.main(["--cve", "CVE-2099-10001"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["decision"] == "review"


def test_cli_http_404_is_error_not_empty_result_and_hides_secrets(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """HTTP 404 дає код 1 (не not_found) і не розкриває секрети чи тіло."""
    secret = "super-secret-api-key"
    monkeypatch.setenv("NVD_API_KEY", secret)

    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.text = "SENSITIVE_INTERNAL_BODY"
    response.raise_for_status.side_effect = requests.HTTPError(
        f"404 error with {secret}", response=response
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )

    exit_code = main.main(["--cve", "CVE-2099-10001"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "404" in captured.err
    assert secret not in captured.err
    assert "SENSITIVE_INTERNAL_BODY" not in captured.err


def test_cli_network_timeout_returns_1_without_raw_exception(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Таймаут завершується кодом 1 без виведення сирого тексту винятку."""
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(
            side_effect=requests.exceptions.Timeout(
                "RAW_INTERNAL_SOCKET_DETAILS"
            )
        ),
    )

    exit_code = main.main(["--cve", "CVE-2099-10001"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert captured.err.strip() != ""
    assert "RAW_INTERNAL_SOCKET_DETAILS" not in captured.err
