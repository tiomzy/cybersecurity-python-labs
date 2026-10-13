"""Головний файл ЛР №1: послідовно запускає всі три завдання."""

import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from task1 import run_task1
from task2 import run_task2
from task3 import main as run_task3


def main() -> None:
    """Запускає завдання 1-3."""
    for run in (run_task1, run_task2, run_task3):
        run()
        print()


if __name__ == "__main__":
    main()
