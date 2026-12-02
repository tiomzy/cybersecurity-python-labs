"""HTTP-клієнт для отримання записів CVE з NVD CVE API 2.0."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT: tuple[float, int] = (3.05, 10)


class UnexpectedStatusError(requests.HTTPError):
    """Виняток для неочікуваного HTTP-статусу (наприклад, 3xx або 204)."""

    def __init__(
        self,
        status_code: int,
        response: requests.Response | None = None,
    ) -> None:
        self.status_code = status_code
        super().__init__(
            f"Неочікуваний HTTP-статус: {status_code}",
            response=response,
        )


def build_headers() -> dict[str, str]:
    """Формує HTTP-заголовки для запиту до NVD API.

    Зчитує змінну середовища ``NVD_API_KEY`` під час виклику. Порожнє або
    заповнене лише пробілами значення означає запуск без ключа.
    """
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        api_key = raw_key.strip()
        if api_key:
            headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD API 2.0 за ідентифікатором CVE.

    Вимикає перенаправлення, залишає перевірку TLS-сертифіката увімкненою,
    перевіряє HTTP-статус 200 та декодує тіло відповіді як JSON.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code, response=response)
    return response.json()
