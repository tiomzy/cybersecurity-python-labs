"""Головний модуль запуску завдань Лабораторної роботи №2."""

import argparse
import os
import sys

# Додаємо корінь проєкту до sys.path для підтримки прямого виклику
sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import (
    add_analyzer_arguments,
    process_analysis,
)

# Налаштування кодування UTF-8 для виведення в консолі
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def build_main_parser() -> argparse.ArgumentParser:
    """Створює головний CLI парсер для підкоманд demo та analyze."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="Лабораторна робота №2: Консольні утиліти кібербезпеки",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Увімкнути розширене логування (DEBUG)",
    )
    subparsers = parser.add_subparsers(
        dest="command",
        title="Доступні команди",
        required=True,
        help="Підкоманда для запуску",
    )

    # Підкоманда demo
    subparsers.add_parser(
        "demo",
        help="Запуск демонстрації Завдання 1 (ООП модель безпеки)",
    )

    # Підкоманда analyze
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запуск Завдання 2 (Аналізатор журналу access.log)",
    )
    add_analyzer_arguments(analyze_parser)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Головна точка входу лабораторної роботи."""
    parser = build_main_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        run_demo()
        return 0

    if args.command == "analyze":
        return process_analysis(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
