"""Завдання 2: CLI-утиліта аналізатора логів веб-сервера (Варіант 1)."""

import argparse
import csv
import json
import logging
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

# Налаштування UTF-8 для виведення в консолі Windows
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# Регулярний вираз для розбору рядків Apache/Nginx (Common/Combined Log)
LOG_PATTERN: re.Pattern[str] = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<uri>.+?)(?:\s+(?P<protocol>HTTP/[0-9.]+))?"\s+'
    r"(?P<status>\d{3})\s+(?P<bytes>\d+|-)$"
)

# Сигнатури базових атак веб-додатків
ATTACK_SIGNATURES: dict[str, re.Pattern[str]] = {
    "SQLi": re.compile(
        r"(?i)(?:\b(union\s+(?:all\s+)?select|select\s+.*?\s+from|"
        r"insert\s+into|drop\s+table|update\s+.*?\s+set|delete\s+from)\b|"
        r"'\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+|--|\bOR\s+['\d\w]+=['\d\w]+)"
    ),
    "Directory Traversal": re.compile(
        r"(?i)(?:\.\.[/\\]|\/etc\/(?:passwd|shadow|hosts)|boot\.ini|win\.ini)"
    ),
    "XSS": re.compile(
        r"(?i)(?:<script\b[^>]*>|alert\s*\(|document\.cookie|"
        r"<img\b[^>]*onerror|javascript:|<svg\b[^>]*onload)"
    ),
}

logger = logging.getLogger("web_log_analyzer")


@dataclass(frozen=True)
class LogEntry:
    """Модель розібраного запису журналу веб-сервера."""

    ip: str
    timestamp: datetime
    method: str
    uri: str
    protocol: str
    status: int
    bytes_sent: int
    raw_line: str


@dataclass(frozen=True)
class AttackAlert:
    """Модель виявленої потенційної атаки у запиті."""

    ip: str
    timestamp: datetime
    attack_type: str
    method: str
    uri: str
    matched_pattern: str


def parse_log_timestamp(ts_str: str) -> datetime:
    """Перетворює рядок дати логу в об'єкт datetime."""
    return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")


def iter_entries(file_path: Path | str) -> Iterator[LogEntry]:
    """Генератор для порядкового читання та економії оперативної пам'яті."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Файл логу не знайдено: {path}")

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_num, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            match = LOG_PATTERN.match(stripped)
            if not match:
                logger.debug(
                    "Рядок %d не відповідає шаблону: %s",
                    line_num,
                    stripped,
                )
                continue

            data = match.groupdict()
            try:
                ts = parse_log_timestamp(data["timestamp"])
                bytes_sent = int(data["bytes"]) if data["bytes"] != "-" else 0
                yield LogEntry(
                    ip=data["ip"],
                    timestamp=ts,
                    method=data["method"],
                    uri=data["uri"],
                    protocol=data["protocol"] or "HTTP/1.1",
                    status=int(data["status"]),
                    bytes_sent=bytes_sent,
                    raw_line=stripped,
                )
            except (ValueError, KeyError) as err:
                logger.debug(
                    "Помилка парсингу рядка %d: %s (%s)",
                    line_num,
                    err,
                    stripped,
                )


def check_attack_signatures(entry: LogEntry) -> list[AttackAlert]:
    """Перевіряє URI запиту на сигнатури атак з урахуванням декодування."""
    decoded_uri = unquote_plus(entry.uri)
    alerts: list[AttackAlert] = []

    for attack_type, pattern in ATTACK_SIGNATURES.items():
        # Перевірка як декодованого, так і сирого URI
        match = pattern.search(decoded_uri) or pattern.search(entry.uri)
        if match:
            alerts.append(
                AttackAlert(
                    ip=entry.ip,
                    timestamp=entry.timestamp,
                    attack_type=attack_type,
                    method=entry.method,
                    uri=entry.uri,
                    matched_pattern=match.group(0),
                )
            )
    return alerts


def parse_datetime_arg(value: str) -> datetime:
    """Парсить аргумент дати командного рядка."""
    formats = (
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d%z",
        "%Y-%m-%d",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S",
    )
    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue

    try:
        return datetime.fromisoformat(value)
    except ValueError:
        pass

    raise argparse.ArgumentTypeError(
        f"Некоректний формат дати: '{value}'. "
        "Використовуйте 'YYYY-MM-DD HH:MM:SS' або 'YYYY-MM-DD'."
    )


def is_in_time_range(
    ts: datetime,
    start: datetime | None,
    end: datetime | None,
) -> bool:
    """Перевіряє, чи входить мітка часу у заданий діапазон."""
    if start is not None:
        if start.tzinfo is not None:
            if ts < start:
                return False
        elif ts.replace(tzinfo=None) < start:
            return False

    if end is not None:
        if end.tzinfo is not None:
            if ts > end:
                return False
        elif ts.replace(tzinfo=None) > end:
            return False

    return True


def validate_status_code(value: str) -> int:
    """Валідує HTTP статус-код."""
    try:
        code = int(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError(
            f"Статус-код має бути числом: '{value}'"
        ) from err
    if not (100 <= code <= 599):
        raise argparse.ArgumentTypeError(
            f"Статус-код повинен бути у діапазоні 100-599: {code}"
        )
    return code


def validate_positive_int(value: str) -> int:
    """Валідує додатне ціле число."""
    try:
        num = int(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError(
            f"Значення має бути цілим числом: '{value}'"
        ) from err
    if num <= 0:
        raise argparse.ArgumentTypeError(
            f"Значення має бути більшим за 0: {num}"
        )
    return num


def export_report_json(report_data: dict[str, Any], output_path: Path) -> None:
    """Зберігає звіт аналізу у форматі JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2)


def export_report_csv(report_data: dict[str, Any], output_path: Path) -> None:
    """Зберігає звіт аналізу у форматі CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "RecordType",
                "IP",
                "Timestamp",
                "Method",
                "URI_or_StatusCode",
                "Details",
            ]
        )

        for item in report_data.get("top_error_ips", []):
            breakdown_str = "; ".join(
                f"{k}: {v}" for k, v in item["status_distribution"].items()
            )
            writer.writerow(
                [
                    "TOP_ERROR_IP",
                    item["ip"],
                    "",
                    "",
                    f"TotalErrors: {item['error_count']}",
                    breakdown_str,
                ]
            )

        for attack in report_data.get("attacks", []):
            details_str = (
                f"Type: {attack['attack_type']}, "
                f"Pattern: {attack['matched_pattern']}"
            )
            writer.writerow(
                [
                    "ATTACK_ALERT",
                    attack["ip"],
                    attack["timestamp"],
                    attack["method"],
                    attack["uri"],
                    details_str,
                ]
            )


def add_analyzer_arguments(parser: argparse.ArgumentParser) -> None:
    """Додає аргументи аналізатора логів до парсера argparse."""
    parser.add_argument(
        "--log-file",
        type=Path,
        default=Path("labs/lab02/data/data_v01/access.log"),
        help="Шлях до файлу журналу access.log",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("labs/lab02/data/data_v01/web_analysis_report.json"),
        help="Шлях для збереження вихідного звіту",
    )
    parser.add_argument(
        "--min-status",
        type=validate_status_code,
        default=400,
        help="Мінімальний статус-код помилки для підрахунку (дефолт: 400)",
    )
    parser.add_argument(
        "--top",
        type=validate_positive_int,
        default=5,
        help="Кількість топ IP-адрес із помилками для виводу (дефолт: 5)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Формат звіту (json або csv, дефолт: json)",
    )
    parser.add_argument(
        "--start",
        type=parse_datetime_arg,
        default=None,
        help="Початкова дата/час фільтрації (напр. '2026-09-27 08:00:00')",
    )
    parser.add_argument(
        "--end",
        type=parse_datetime_arg,
        default=None,
        help="Кінцева дата/час фільтрації (напр. '2026-09-27 12:00:00')",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Увімкнути детальний рівень логування (DEBUG)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Створює та налаштовує парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="task2",
        description="Аналізатор журналів веб-сервера (Access Log)",
    )
    add_analyzer_arguments(parser)
    return parser


def process_analysis(parsed_args: argparse.Namespace) -> int:
    """Обробляє аналіз логу за переданими параметрами."""
    log_level = logging.DEBUG if parsed_args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
        force=True,
    )

    if parsed_args.start and parsed_args.end:
        s = parsed_args.start
        e = parsed_args.end
        if (s.tzinfo is None) != (e.tzinfo is None):
            s = s.replace(tzinfo=timezone.utc) if s.tzinfo is None else s
            e = e.replace(tzinfo=timezone.utc) if e.tzinfo is None else e
        if s > e:
            logger.error(
                "Початкова дата (--start) не може бути пізнішою за кінцеву"
            )
            return 1

    log_file: Path = parsed_args.log_file
    if not log_file.is_file():
        logger.error("Файл журналу не знайдено: %s", log_file)
        return 1

    logger.info("Loading access log from %s...", log_file)

    error_ip_counter: Counter[str] = Counter()
    status_distribution: defaultdict[str, Counter[int]] = defaultdict(Counter)
    attacks: list[AttackAlert] = []

    total_processed = 0
    first_seen_ts: datetime | None = None
    last_seen_ts: datetime | None = None

    for entry in iter_entries(log_file):
        # Фільтрація за часовим інтервалом
        if not is_in_time_range(
            entry.timestamp, parsed_args.start, parsed_args.end
        ):
            continue

        total_processed += 1
        if first_seen_ts is None or entry.timestamp < first_seen_ts:
            first_seen_ts = entry.timestamp
        if last_seen_ts is None or entry.timestamp > last_seen_ts:
            last_seen_ts = entry.timestamp

        # Підрахунок помилок (4xx та 5xx)
        if entry.status >= parsed_args.min_status:
            error_ip_counter[entry.ip] += 1
            status_distribution[entry.ip][entry.status] += 1

        # Пошук сигнатур атак
        entry_alerts = check_attack_signatures(entry)
        if entry_alerts:
            attacks.extend(entry_alerts)

    # Формування повідомлення про оброблені записи
    ts_range_str = ""
    if first_seen_ts and last_seen_ts:
        start_fmt = first_seen_ts.strftime("%Y-%m-%d %H:%M:%S")
        end_fmt = last_seen_ts.strftime("%Y-%m-%d %H:%M:%S")
        ts_range_str = f" from {start_fmt} to {end_fmt}"

    logger.info(
        "Processed %d log entries%s.",
        total_processed,
        ts_range_str,
    )

    # Вивід топ IP адрес із помилками
    top_n = parsed_args.top
    print(f"\n=== Top-{top_n} IP Addresses with Error Statuses (4xx/5xx) ===")
    top_ips = error_ip_counter.most_common(top_n)
    if not top_ips:
        print("Не виявлено IP-адрес із помилками у вказаному діапазоні.")
    else:
        for ip, count in top_ips:
            breakdown_dict = status_distribution[ip]
            breakdown_str = ", ".join(
                f"{st}: {cnt}" for st, cnt in sorted(breakdown_dict.items())
            )
            print(f"{ip:<15} - {count} errors ({breakdown_str})")

    # Вивід виявлених сигнатур атак
    print("\n=== Detected Attack Signatures ===")
    if not attacks:
        print("Атакуючих сигнатур не виявлено.")
    else:
        for alert in attacks:
            msg = (
                f"[ALERT] Potential {alert.attack_type} attack "
                f'from {alert.ip}: "{alert.method} {alert.uri}"'
            )
            print(msg)

    print()

    # Підготовка звіту
    output_path: Path = parsed_args.output
    # Автокорекція розширення за форматом, якщо не вказано специфічно
    if parsed_args.format == "csv" and output_path.suffix == ".json":
        output_path = output_path.with_suffix(".csv")
    elif parsed_args.format == "json" and output_path.suffix == ".csv":
        output_path = output_path.with_suffix(".json")

    report_data = {
        "summary": {
            "log_file": str(log_file),
            "total_entries_processed": total_processed,
            "time_range": {
                "start": (
                    first_seen_ts.isoformat() if first_seen_ts else None
                ),
                "end": (last_seen_ts.isoformat() if last_seen_ts else None),
            },
            "min_status": parsed_args.min_status,
            "total_error_events": sum(error_ip_counter.values()),
            "total_attacks_detected": len(attacks),
        },
        "top_error_ips": [
            {
                "ip": ip,
                "error_count": count,
                "status_distribution": dict(status_distribution[ip]),
            }
            for ip, count in top_ips
        ],
        "attacks": [
            {
                **asdict(a),
                "timestamp": a.timestamp.isoformat(),
            }
            for a in attacks
        ],
    }

    if parsed_args.format == "json":
        export_report_json(report_data, output_path)
    else:
        export_report_csv(report_data, output_path)

    logger.info("Analysis report saved to %s", output_path)
    return 0


def run(args: list[str] | None = None) -> int:
    """Точка входу для виконання утиліти як окремого модуля або функції."""
    parser = build_parser()
    parsed_args = parser.parse_args(args)
    return process_analysis(parsed_args)


if __name__ == "__main__":
    sys.exit(run())
