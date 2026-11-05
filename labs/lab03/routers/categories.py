"""Маршрути FastAPI для керування категоріями."""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status

from labs.lab03 import repository
from labs.lab03.repository import (
    ConflictError,
    DatabaseOperationError,
    NotFoundError,
)
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Категорії"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Отримати список категорій",
    description="Повертає список усіх категорій за зростанням id.",
)
def get_categories() -> list[CategoryRead]:
    """Отримати список категорій."""
    try:
        return repository.list_categories()
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити нову категорію",
    description="Створює нову категорію компонента з унікальною назвою.",
    responses={
        status.HTTP_409_CONFLICT: {
            "description": "Категорія з такою назвою вже існує",
        },
    },
)
def create_category(payload: CategoryCreate) -> CategoryRead:
    """Створити нову категорію."""
    try:
        return repository.create_category(payload)
    except ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    description=(
        "Видаляє категорію за id, якщо до неї не прив'язано жодного запису."
    ),
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "Категорію не знайдено",
        },
        status.HTTP_409_CONFLICT: {
            "description": "Категорія містить пов'язані записи",
        },
    },
)
def delete_category(
    category_id: Annotated[
        int,
        Path(gt=0, description="Додатний ідентифікатор категорії"),
    ],
) -> None:
    """Видалити порожню категорію."""
    try:
        repository.delete_category(category_id)
    except NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except DatabaseOperationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
