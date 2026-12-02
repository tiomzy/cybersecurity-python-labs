"""Командний інтерфейс утиліти аналізу записів CVE з NVD API 2.0."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: str | Path) -> Any:
    """Читає локальний UTF-8 JSON-файл із відповіддю NVD."""
    raw_text = Path(path).read_text(encoding="utf-8")
    return json.loads(raw_text)


def _build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description=(
            "Перегляд запису про вразливість CVE у NVD API 2.0 "
            "та формування JSON-звіту за правилом варіанта."
        ),
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор вразливості у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        dest="input_path",
        default=None,
        help="Необов'язковий шлях до локального JSON-файла відповіді NVD.",
    )
    return parser


def _print_error(message: str) -> None:
    """Виводить повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI; повертає код завершення (0, 1 або 2)."""
    try:
        variant = analysis.validate_variant(VARIANT_NUMBER)
    except ValueError as exc:
        _print_error(str(exc))
        return 2

    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if CVE_ID_PATTERN.fullmatch(args.cve) is None:
        _print_error(
            "Некоректний формат --cve. Очікується CVE-YYYY-NNNN "
            "(наприклад, CVE-2021-44228)."
        )
        return 2

    if args.input_path is not None:
        try:
            payload = load_response(args.input_path)
        except OSError:
            _print_error("не вдалося прочитати локальний файл відповіді.")
            return 1
        except UnicodeDecodeError:
            _print_error(
                "помилка декодування файла (очікується кодування UTF-8)."
            )
            return 1
        except json.JSONDecodeError:
            _print_error("некоректний JSON у локальному файлі відповіді.")
            return 1
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except requests.exceptions.Timeout:
            _print_error(
                "перевищено час очікування відповіді від NVD API (таймаут)."
            )
            return 1
        except requests.exceptions.ConnectionError:
            _print_error("помилка з'єднання під час запиту до NVD API.")
            return 1
        except api_client.UnexpectedStatusError as exc:
            _print_error(
                f"неочікуваний HTTP-статус відповіді NVD API: "
                f"{exc.status_code}."
            )
            return 1
        except requests.exceptions.HTTPError as exc:
            status = (
                exc.response.status_code
                if exc.response is not None
                else "невідомий"
            )
            _print_error(
                f"HTTP-помилка під час запиту до NVD API (статус {status})."
            )
            return 1
        except requests.exceptions.JSONDecodeError:
            _print_error("некоректний JSON у відповіді NVD API.")
            return 1
        except requests.exceptions.RequestException:
            _print_error("мережева помилка під час запиту до NVD API.")
            return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        _print_error(f"порушення структури або значень даних: {exc}")
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
