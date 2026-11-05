"""Pydantic-моделі запитів і відповідей для API реєстру вразливостей."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import MAX_VALUE, MIN_VALUE

RecordStatus = Literal["new", "in_progress", "done"]


class PingResponse(BaseModel):
    """Модель відповіді перевірки доступності сервісу."""

    status: Literal["ok"] = "ok"


class StudentRead(BaseModel):
    """Модель відповіді з інформацією про студента."""

    student_name: str
    group_name: str
    variant_number: int


class CategoryCreate(BaseModel):
    """Модель створення нової категорії."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(
        min_length=2,
        max_length=40,
        description="Унікальна назва категорії компонента",
    )


class CategoryRead(BaseModel):
    """Модель читання категорії з ідентифікатором."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    id: int = Field(gt=0, description="Ідентифікатор категорії")
    name: str = Field(
        min_length=2,
        max_length=40,
        description="Назва категорії",
    )


class RecordCreate(BaseModel):
    """Модель створення нового запису про знахідку вебаудиту."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    code: str = Field(
        min_length=3,
        max_length=40,
        description="Унікальний код знахідки (напр. V01-01)",
    )
    title: str = Field(
        min_length=3,
        max_length=120,
        description="Назва знахідки вебаудиту",
    )
    category_id: int = Field(
        gt=0,
        description="Ідентифікатор категорії",
    )
    value: float = Field(
        ge=MIN_VALUE,
        le=MAX_VALUE,
        allow_inf_nan=False,
        description="Навчальна оцінка небезпеки вразливості (0..10 score)",
    )
    status: RecordStatus = Field(
        description="Стан опрацювання (new, in_progress, done)",
    )


class RecordReplace(RecordCreate):
    """Модель повної заміни змінюваних полів запису (PUT)."""


class RecordRead(RecordCreate):
    """Модель читання запису разом з id та назвою категорії."""

    id: int = Field(gt=0, description="Ідентифікатор запису")
    category_name: str = Field(
        min_length=2,
        max_length=40,
        description="Назва пов'язаної категорії",
    )


class SeedPayload(BaseModel):
    """Модель перевірки структури початкових даних seed.json."""

    model_config = ConfigDict(extra="forbid")

    categories: list[CategoryRead] = Field(min_length=3, max_length=3)
    records: list[RecordCreate] = Field(min_length=8, max_length=8)
