"""Конфігурація та обмеження предметної області для Варіанта 1."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SEED_PATH = BASE_DIR / "data" / "seed.json"

APP_TITLE = "Реєстр вразливостей вебзастосунку"
APP_DESCRIPTION = (
    "Сервіс обліку знахідок перевірки вебзастосунку (Варіант 1). "
    "Категорія визначає компонент застосунку (web, api, database), "
    "value — навчальну оцінку небезпеки вразливості (одиниця вимірювання: "
    "score, діапазон: 0.0–10.0 включно, поріг реагування: 7.0), "
    "status — стан опрацювання знахідки (new, in_progress, done)."
)
APP_VERSION = "1.0.0"

UNIT = "score"
VALUE_MEANING = "Навчальна оцінка небезпеки вразливості"
MIN_VALUE = 0.0
MAX_VALUE = 10.0
THRESHOLD = 7.0

RECORD_TITLE_PREFIX = "Знахідка вебаудиту"
DEFAULT_CATEGORIES = ("web", "api", "database")
ALLOWED_STATUSES = ("new", "in_progress", "done")

DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_BULK_SIZE = 100
