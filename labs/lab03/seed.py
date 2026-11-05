"""Початкове заповнення бази даних SQLite навчальними даними з seed.json."""

import json
import logging
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from labs.lab03.config import SEED_PATH
from labs.lab03.database import get_connection, initialize_database
from labs.lab03.schemas import SeedPayload

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

logger = logging.getLogger(__name__)


def load_seed_payload(seed_path: Path = SEED_PATH) -> SeedPayload:
    """Зчитати та перевірити початкові дані з JSON-файлу."""
    if not seed_path.is_file():
        raise FileNotFoundError(
            f"Файл початкових даних не знайдено: {seed_path.name}"
        )
    raw_data = json.loads(seed_path.read_text(encoding="utf-8"))
    return SeedPayload.model_validate(raw_data)


def seed_database(seed_path: Path = SEED_PATH) -> bool:
    """Заповнити порожню базу даних у межах однієї транзакції."""
    initialize_database()
    payload = load_seed_payload(seed_path)

    with closing(get_connection()) as connection:
        cat_count = connection.execute(
            "SELECT COUNT(*) FROM categories"
        ).fetchone()[0]
        rec_count = connection.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0]

        if cat_count > 0 or rec_count > 0:
            print(
                f"[INFO] База вже містить дані "
                f"(категорій: {cat_count}, записів: {rec_count}). "
                "Повторне заповнення пропущено без змін."
            )
            return False

        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(cat.id, cat.name) for cat in payload.categories],
                )
                connection.executemany(
                    """
                    INSERT INTO records (
                        code, title, category_id, value, status
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            rec.code,
                            rec.title,
                            rec.category_id,
                            rec.value,
                            rec.status,
                        )
                        for rec in payload.records
                    ],
                )
        except sqlite3.Error as exc:
            logger.error("Помилка транзакції початкового заповнення: %s", exc)
            raise ValueError(
                "Початкові дані порушують обмеження цілісності бази даних; "
                "усі зміни скасовано."
            ) from exc

    print(
        f"[OK] Початкове заповнення виконано успішно: "
        f"додано {len(payload.categories)} категорії та "
        f"{len(payload.records)} записів."
    )
    return True


def main() -> int:
    """Точка входу скрипту початкового заповнення бази."""
    try:
        seed_database()
        return 0
    except (
        FileNotFoundError,
        json.JSONDecodeError,
        ValidationError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        logger.error("Помилка початкового заповнення: %s", exc)
        print(
            "[ERROR] Не вдалося виконати початкове заповнення бази даних: "
            "перевірте коректність файлу seed.json та обмеження полів."
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
