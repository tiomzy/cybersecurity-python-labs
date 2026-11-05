"""Маршрути FastAPI для керування записами про знахідки вебаудиту."""

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query
from fastapi import status as http_status

from labs.lab03 import repository
from labs.lab03.config import (
    DEFAULT_LIMIT,
    MAX_BULK_SIZE,
    MAX_LIMIT,
    MAX_VALUE,
    MIN_VALUE,
)
from labs.lab03.repository import (
    ConflictError,
    DatabaseOperationError,
    NotFoundError,
)
from labs.lab03.schemas import (
    RecordCreate,
    RecordRead,
    RecordReplace,
    RecordStatus,
)

router = APIRouter(prefix="/records", tags=["Записи знахідок"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список записів із фільтрами",
    description=(
        "Повертає список записів за зростанням id із фільтрацією "
        "за категорією, статусом, мінімальною оцінкою небезпеки, "
        "буквальним підрядком у title та поділом на сторінки."
    ),
)
def get_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, description="Фільтр за ідентифікатором категорії"),
    ] = None,
    status: Annotated[
        RecordStatus | None,
        Query(description="Фільтр за статусом (new, in_progress, done)"),
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=MIN_VALUE,
            le=MAX_VALUE,
            allow_inf_nan=False,
            description="Мінімальна оцінка небезпеки (0..10)",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний підрядок у title (з урахуванням регістру)",
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=MAX_LIMIT,
            description="Максимальна кількість записів на сторінку (1–100)",
        ),
    ] = DEFAULT_LIMIT,
    offset: Annotated[
        int,
        Query(
            ge=0,
            description="Кількість пропущених записів",
        ),
    ] = 0,
) -> list[RecordRead]:
    """Отримати відфільтрований список записів."""
    try:
        return repository.list_records(
            category_id=category_id,
            status=status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.post(
    "",
    response_model=RecordRead,
    status_code=http_status.HTTP_201_CREATED,
    summary="Створити новий запис",
    description="Створює новий запис знахідки та повертає його з id.",
    responses={
        http_status.HTTP_404_NOT_FOUND: {
            "description": "Вказана категорія не існує",
        },
        http_status.HTTP_409_CONFLICT: {
            "description": "Запис із таким code вже існує",
        },
    },
)
def create_record(payload: RecordCreate) -> RecordRead:
    """Створити новий запис знахідки."""
    try:
        return repository.create_record(payload)
    except NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=http_status.HTTP_201_CREATED,
    summary="Пакетне створення записів в одній транзакції",
    description=(
        "Атомарно додає від 1 до 100 записів у межах однієї транзакції. "
        "У разі неіснуючої категорії або дублікату code скасовує весь пакет."
    ),
    responses={
        http_status.HTTP_404_NOT_FOUND: {
            "description": "Категорія одного з елементів не існує",
        },
        http_status.HTTP_409_CONFLICT: {
            "description": "Дублікат code у базі або всередині пакета",
        },
    },
)
def create_records_bulk(
    payload: Annotated[
        list[RecordCreate],
        Body(
            min_length=1,
            max_length=MAX_BULK_SIZE,
            description="JSON-масив записів (від 1 до 100 елементів)",
        ),
    ],
) -> list[RecordRead]:
    """Пакетно створити записи в одній транзакції."""
    try:
        return repository.bulk_create_records(payload)
    except NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис за id",
    description="Повертає запис за його id разом із назвою категорії.",
    responses={
        http_status.HTTP_404_NOT_FOUND: {
            "description": "Запис не знайдено",
        },
    },
)
def get_record(
    record_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор запису"),
    ],
) -> RecordRead:
    """Отримати запис за id."""
    try:
        return repository.get_record_by_id(record_id)
    except NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити змінювані поля запису",
    description="Оновлює code, title, category_id, value та status запису.",
    responses={
        http_status.HTTP_404_NOT_FOUND: {
            "description": "Запис або нова категорія не існує",
        },
        http_status.HTTP_409_CONFLICT: {
            "description": "Новий code конфліктує з іншим записом",
        },
    },
)
def replace_record(
    record_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор запису"),
    ],
    payload: RecordReplace,
) -> RecordRead:
    """Повністю замінити змінювані поля запису за id."""
    try:
        return repository.replace_record(record_id, payload)
    except NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.delete(
    "/{record_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    summary="Видалити запис за id",
    description="Видаляє запис за його ідентифікатором.",
    responses={
        http_status.HTTP_404_NOT_FOUND: {
            "description": "Запис не знайдено",
        },
    },
)
def delete_record(
    record_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор запису"),
    ],
) -> None:
    """Видалити запис за id."""
    try:
        repository.delete_record(record_id)
    except NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
