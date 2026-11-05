"""Головний модуль FastAPI-застосунку для Лабораторної роботи №3."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import APP_DESCRIPTION, APP_TITLE, APP_VERSION
from labs.lab03.database import initialize_database
from labs.lab03.routers.categories import router as categories_router
from labs.lab03.routers.records import router as records_router
from labs.lab03.schemas import PingResponse, StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ініціалізувати таблиці SQLite під час запуску застосунку."""
    initialize_database()
    yield


app = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version=APP_VERSION,
    lifespan=lifespan,
)


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["Система"],
    summary="Перевірка доступності API",
    description="Повертає статус працездатності сервісу.",
)
def ping() -> PingResponse:
    """Перевірити доступність сервісу."""
    return PingResponse(status="ok")


@app.get(
    "/student",
    response_model=StudentRead,
    tags=["Система"],
    summary="Інформація про студента",
    description="Повертає ПІБ, групу та номер варіанта з shared/student.py.",
)
def get_student() -> StudentRead:
    """Повернути персональні дані студента."""
    return StudentRead(
        student_name=STUDENT_NAME,
        group_name=GROUP_NAME,
        variant_number=VARIANT_NUMBER,
    )


app.include_router(categories_router)
app.include_router(records_router)
