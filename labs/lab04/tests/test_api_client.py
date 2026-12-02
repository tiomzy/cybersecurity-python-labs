"""Модульні тести HTTP-клієнта NVD API (labs/lab04/api_client.py)."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client


def test_build_headers_without_key() -> None:
    """Без змінної NVD_API_KEY повертається лише заголовок Accept."""
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("blank_value", ["", "   ", "\t\n"])
def test_build_headers_ignores_blank_key(
    monkeypatch: pytest.MonkeyPatch,
    blank_value: str,
) -> None:
    """Порожній або пробільний NVD_API_KEY трактується як відсутність ключа."""
    monkeypatch.setenv("NVD_API_KEY", blank_value)

    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_with_fake_key_strips_whitespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Непорожній ключ очищається від крайніх пробілів і йде в apiKey."""
    monkeypatch.setenv("NVD_API_KEY", "  fake-nvd-key-0001  ")

    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-nvd-key-0001",
    }


def test_fetch_uses_expected_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Успішний GET-запит передає URL, cveId, заголовки, таймаут і прапорці."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_includes_api_key_header_when_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """За наявності NVD_API_KEY заголовок apiKey передається у GET-запиті."""
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")
    payload = {"vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={
            "Accept": "application/json",
            "apiKey": "fake-test-key",
        },
        timeout=(3.05, 10),
        allow_redirects=False,
    )


def test_fetch_raises_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP-помилка з raise_for_status() прокидається назовні."""
    response = Mock(spec=requests.Response)
    response.status_code = 500
    response.raise_for_status.side_effect = requests.HTTPError(
        "500 Server Error", response=response
    )

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(requests.HTTPError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")

    assert exc_info.value.response is response


@pytest.mark.parametrize("status_code", [204, 301, 302])
def test_fetch_rejects_non_200_status(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    """Перенаправлення та інші не-200 статуси викликають помилку."""
    response = Mock(spec=requests.Response)
    response.status_code = status_code

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")

    assert exc_info.value.status_code == status_code


def test_fetch_raises_network_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Помилка таймауту Requests прокидається без приховування."""
    fake_get = Mock(side_effect=requests.exceptions.Timeout("Read timed out"))
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_raises_on_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    """Некоректний JSON у тілі відповіді викликає JSONDecodeError."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")
