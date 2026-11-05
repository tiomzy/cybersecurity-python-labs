"""Шар доступу до даних: параметризовані запити та транзакції SQLite."""

import logging
import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection
from labs.lab03.schemas import (
    CategoryCreate,
    CategoryRead,
    RecordCreate,
    RecordRead,
    RecordReplace,
)

logger = logging.getLogger(__name__)

SELECT_RECORD_WITH_CATEGORY_SQL = """
SELECT
    r.id,
    r.code,
    r.title,
    r.category_id,
    r.value,
    r.status,
    c.name AS category_name
FROM records r
JOIN categories c ON r.category_id = c.id
"""


class RepositoryError(Exception):
    """Базовий виняток шару роботи з базою даних."""


class NotFoundError(RepositoryError):
    """Виняток, коли запитуваний ресурс або категорія не існують."""


class ConflictError(RepositoryError):
    """Виняток порушення унікальності або зв'язків зовнішнього ключа."""


class DatabaseOperationError(RepositoryError):
    """Виняток неочікуваної помилки роботи з базою даних."""


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    """Перевірити існування категорії за ідентифікатором."""
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def _record_exists(connection: sqlite3.Connection, record_id: int) -> bool:
    """Перевірити існування запису за ідентифікатором."""
    row = connection.execute(
        "SELECT 1 FROM records WHERE id = ?",
        (record_id,),
    ).fetchone()
    return row is not None


def _fetch_record_by_id(
    connection: sqlite3.Connection,
    record_id: int,
) -> RecordRead | None:
    """Отримати запис разом із назвою категорії через JOIN."""
    row = connection.execute(
        f"{SELECT_RECORD_WITH_CATEGORY_SQL} WHERE r.id = ?",
        (record_id,),
    ).fetchone()
    if row is None:
        return None
    return RecordRead(**dict(row))


def list_categories() -> list[CategoryRead]:
    """Отримати список усіх категорій за зростанням id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                "SELECT id, name FROM categories ORDER BY id ASC"
            ).fetchall()
            return [CategoryRead(**dict(row)) for row in rows]
        except sqlite3.Error as exc:
            logger.exception("Помилка читання списку категорій")
            raise DatabaseOperationError(
                "Не вдалося отримати список категорій."
            ) from exc


def create_category(data: CategoryCreate) -> CategoryRead:
    """Створити нову категорію в базі даних."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)",
                    (data.name,),
                )
                category_id = int(cursor.lastrowid or 0)
            row = connection.execute(
                "SELECT id, name FROM categories WHERE id = ?",
                (category_id,),
            ).fetchone()
            return CategoryRead(**dict(row))
        except sqlite3.IntegrityError as exc:
            logger.warning(
                "Конфлікт під час створення категорії '%s': %s",
                data.name,
                exc,
            )
            raise ConflictError(
                f"Категорія з назвою '{data.name}' уже існує."
            ) from exc
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час створення категорії")
            raise DatabaseOperationError(
                "Не вдалося створити категорію."
            ) from exc


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію за id."""
    with closing(get_connection()) as connection:
        try:
            with connection:
                if not _category_exists(connection, category_id):
                    raise NotFoundError(
                        f"Категорію з id={category_id} не знайдено."
                    )
                connection.execute(
                    "DELETE FROM categories WHERE id = ?",
                    (category_id,),
                )
        except sqlite3.IntegrityError as exc:
            logger.warning(
                "Спроба видалити непорожню категорію id=%d: %s",
                category_id,
                exc,
            )
            raise ConflictError(
                f"Категорія з id={category_id} містить пов'язані записи "
                "і не може бути видалена."
            ) from exc
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час видалення категорії")
            raise DatabaseOperationError(
                "Не вдалося видалити категорію."
            ) from exc


def get_record_by_id(record_id: int) -> RecordRead:
    """Отримати один запис за id разом із назвою категорії."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            record = _fetch_record_by_id(connection, record_id)
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час отримання запису")
            raise DatabaseOperationError("Не вдалося отримати запис.") from exc

        if record is None:
            raise NotFoundError(f"Запис з id={record_id} не знайдено.")
        return record


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[RecordRead]:
    """Отримати список записів із фільтрами та поділом на сторінки."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    query = SELECT_RECORD_WITH_CATEGORY_SQL
    if conditions:
        where_clause = " AND ".join(conditions)
        query = f"{query} WHERE {where_clause}"
    query = f"{query} ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(query, tuple(params)).fetchall()
            return [RecordRead(**dict(row)) for row in rows]
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час вибірки записів")
            raise DatabaseOperationError(
                "Не вдалося отримати список записів."
            ) from exc


def create_record(data: RecordCreate) -> RecordRead:
    """Створити новий запис у базі даних."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                if not _category_exists(connection, data.category_id):
                    raise NotFoundError(
                        f"Категорію з id={data.category_id} не знайдено."
                    )
                cursor = connection.execute(
                    """
                    INSERT INTO records (
                        code, title, category_id, value, status
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        data.code,
                        data.title,
                        data.category_id,
                        data.value,
                        data.status,
                    ),
                )
                record_id = int(cursor.lastrowid or 0)
            record = _fetch_record_by_id(connection, record_id)
            if record is None:
                raise DatabaseOperationError(
                    "Не вдалося прочитати створений запис."
                )
            return record
        except sqlite3.IntegrityError as exc:
            logger.warning(
                "Конфлікт унікальності під час створення запису '%s': %s",
                data.code,
                exc,
            )
            raise ConflictError(
                f"Запис із кодом '{data.code}' уже існує."
            ) from exc
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час створення запису")
            raise DatabaseOperationError("Не вдалося створити запис.") from exc


def replace_record(record_id: int, data: RecordReplace) -> RecordRead:
    """Повністю оновити змінювані поля запису за id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                if not _record_exists(connection, record_id):
                    raise NotFoundError(f"Запис з id={record_id} не знайдено.")
                if not _category_exists(connection, data.category_id):
                    raise NotFoundError(
                        f"Категорію з id={data.category_id} не знайдено."
                    )
                connection.execute(
                    """
                    UPDATE records
                    SET code = ?,
                        title = ?,
                        category_id = ?,
                        value = ?,
                        status = ?
                    WHERE id = ?
                    """,
                    (
                        data.code,
                        data.title,
                        data.category_id,
                        data.value,
                        data.status,
                        record_id,
                    ),
                )
            record = _fetch_record_by_id(connection, record_id)
            if record is None:
                raise NotFoundError(f"Запис з id={record_id} не знайдено.")
            return record
        except sqlite3.IntegrityError as exc:
            logger.warning(
                "Конфлікт під час оновлення запису id=%d (code='%s'): %s",
                record_id,
                data.code,
                exc,
            )
            raise ConflictError(
                f"Запис із кодом '{data.code}' уже існує."
            ) from exc
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час оновлення запису")
            raise DatabaseOperationError("Не вдалося оновити запис.") from exc


def delete_record(record_id: int) -> None:
    """Видалити запис за id."""
    with closing(get_connection()) as connection:
        try:
            with connection:
                if not _record_exists(connection, record_id):
                    raise NotFoundError(f"Запис з id={record_id} не знайдено.")
                connection.execute(
                    "DELETE FROM records WHERE id = ?",
                    (record_id,),
                )
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час видалення запису")
            raise DatabaseOperationError("Не вдалося видалити запис.") from exc


def bulk_create_records(items: list[RecordCreate]) -> list[RecordRead]:
    """Пакетно додати записи в межах однієї атомарної транзакції."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        created_ids: list[int] = []
        try:
            with connection:
                for item in items:
                    if not _category_exists(connection, item.category_id):
                        raise NotFoundError(
                            f"Категорію з id={item.category_id} не знайдено."
                        )
                    cursor = connection.execute(
                        """
                        INSERT INTO records (
                            code, title, category_id, value, status
                        )
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            item.code,
                            item.title,
                            item.category_id,
                            item.value,
                            item.status,
                        ),
                    )
                    created_ids.append(int(cursor.lastrowid or 0))

            results: list[RecordRead] = []
            for record_id in created_ids:
                record = _fetch_record_by_id(connection, record_id)
                if record is not None:
                    results.append(record)
            return results
        except sqlite3.IntegrityError as exc:
            logger.warning(
                "Скасовано пакетне додавання через конфлікт даних: %s",
                exc,
            )
            raise ConflictError(
                "Пакет містить дублікат коду запису або порушує обмеження; "
                "жоден елемент пакета не збережено."
            ) from exc
        except sqlite3.Error as exc:
            logger.exception("Помилка бази даних під час пакетного додавання")
            raise DatabaseOperationError(
                "Не вдалося виконати пакетне додавання записів."
            ) from exc
