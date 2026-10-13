"""Завдання 3: Хешування, CSV-база та JSON-логування (варіант 1)."""

import csv
import hashlib
import json
import os
import sys
from datetime import datetime
from functools import wraps

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

HASH_ALGORITHM = "sha3_512"
MIN_PASSWORD_LENGTH = 12
SALT = str(VARIANT_NUMBER).zfill(5)  # "00001"

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
USERS_CSV_PATH = os.path.join(DATA_DIR, "users.csv")
LOG_JSON_PATH = os.path.join(DATA_DIR, "log.json")


class ValidationError(Exception):
    """Пароль не відповідає вимогам політики безпеки."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повертає hex-хеш sha3_512 від конкатенації пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль або сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль коротший за {MIN_PASSWORD_LENGTH} символів"
        )
    data = (password + salt).encode("utf-8")
    return hashlib.sha3_512(data).hexdigest()


def _append_log(entry: dict) -> None:
    """Додає запис до журналу log.json (створює файл за потреби)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    logs = []
    if os.path.exists(LOG_JSON_PATH):
        try:
            with open(LOG_JSON_PATH, encoding="utf-8") as f:
                logs = json.load(f)
        except json.JSONDecodeError:
            logs = []
    logs.append(entry)
    with open(LOG_JSON_PATH, "w", encoding="utf-8") as f:
        json.dump(logs, f, ensure_ascii=False, indent=4)


def log_event(func):
    """Декоратор: фіксує кожну спробу входу у log.json.

    Пароль навмисно не потрапляє в журнал: у args/kwargs
    записуються лише додаткові аргументи, крім логіна та пароля.
    """

    @wraps(func)
    def wrapper(username, password, *args, **kwargs):
        result = "failure"
        try:
            ok = func(username, password, *args, **kwargs)
            result = "success" if ok else "failure"
            return ok
        finally:
            _append_log(
                {
                    "event": "login",
                    "user": username,
                    "result": result,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "args": list(args),
                    "kwargs": kwargs,
                }
            )

    return wrapper


def create_user(username: str, password: str) -> tuple:
    """Хешує пароль із персональною сіллю, повертає (логін, хеш)."""
    if not username:
        raise ValueError("Логін не може бути порожнім")
    return username, generate_hash(password, SALT)


def create_users(users_list) -> int:
    """Записує валідних користувачів у users.csv, повертає їх кількість."""
    os.makedirs(DATA_DIR, exist_ok=True)
    valid_users = []
    for username, password in users_list:
        try:
            valid_users.append(create_user(username, password))
        except (ValueError, ValidationError) as err:
            print(f"  [ПРОПУЩЕНО] '{username}': {err}")

    with open(USERS_CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["username", "hash_value"])
        writer.writerows(valid_users)
    return len(valid_users)


def read_users_db(path: str = USERS_CSV_PATH) -> list:
    """Зчитує CSV-базу у список кортежів (логін, хеш)."""
    users_db = []
    with open(path, encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)  # пропуск заголовка
        for row in reader:
            if len(row) == 2:
                users_db.append((row[0], row[1]))
    return users_db


@log_event
def login(username: str, password: str) -> bool:
    """Перевіряє логін і пароль за хешем, збереженим у users.csv."""
    if not username or not password:
        raise ValueError("Логін та пароль не можуть бути порожніми")
    try:
        input_hash = generate_hash(password, SALT)
    except ValidationError:
        return False  # такий пароль не міг бути зареєстрований
    for db_user, db_hash in read_users_db():
        if db_user == username and db_hash == input_hash:
            return True
    return False


users_to_register = (
    ("admin001", "Adm1n#Secure2026"),
    ("analyst_ivan", "S0c!Analyst_2026"),
    ("manager456", "Mgr$Operations99"),
    ("dev_olena", "D3v@Pipeline!Ok"),
    ("auditor_k", "Aud1t#Logs2026"),
    ("net_admin", "N3t@Firewall#77"),
    ("db_backup", "B@ckup_Vault2026"),
)


def print_users_table(users_db: list) -> None:
    """Виводить базу користувачів у вигляді таблиці."""
    print(f"{'№':<3} | {'Username':<14} | SHA3-512 hash (перші 32 симв.)")
    print("-" * 60)
    for num, (username, hash_value) in enumerate(users_db, start=1):
        print(f"{num:<3} | {username:<14} | {hash_value[:32]}...")


def main() -> None:
    """Головна функція Завдання 3: реєстрація, читання, вхід."""
    print(
        f"=== Завдання 3 | Студент: {STUDENT_NAME} ({GROUP_NAME}), "
        f"Варіант {VARIANT_NUMBER} ==="
    )
    print(
        f"Алгоритм: {HASH_ALGORITHM} | Мін. довжина: "
        f"{MIN_PASSWORD_LENGTH} | Сіль: '{SALT}'"
    )

    try:
        print("\n1. Реєстрація користувачів -> users.csv")
        saved = create_users(users_to_register)
        print(f"  Збережено {saved} з {len(users_to_register)} записів")

        print("\n2. Вміст бази даних users.csv:")
        print_users_table(read_users_db())

        print("\n3. Тестування входу:")
        test_logins = [
            ("admin001", "Adm1n#Secure2026"),  # правильний пароль
            ("manager456", "WrongPassword!1"),  # невірний пароль
            ("ghost_user", "Ghost@Pass2026"),  # неіснуючий користувач
            ("analyst_ivan", "short"),  # закороткий пароль
        ]
        for username, password in test_logins:
            status = "УСПІШНО" if login(username, password) else "ВІДМОВА"
            print(f"  login user=[{username}] -> {status}")

        print("\n4. Перевірка обробки винятків:")
        try:
            login("", "")
        except ValueError as err:
            print(f"  ValueError (порожній вхід): {err}")
        try:
            generate_hash("short", SALT)
        except ValidationError as err:
            print(f"  ValidationError (generate_hash): {err}")
        try:
            read_users_db(os.path.join(DATA_DIR, "missing.csv"))
        except FileNotFoundError as err:
            print(f"  FileNotFoundError: {err.strerror}")

        print(f"\nЖурнал подій: {os.path.relpath(LOG_JSON_PATH)}")
    except FileNotFoundError as err:
        print(f"[ПОМИЛКА] Файл не знайдено: {err}")
    except PermissionError as err:
        print(f"[ПОМИЛКА] Немає прав доступу до файлу: {err}")
    except OSError as err:  # IOError є псевдонімом OSError
        print(f"[ПОМИЛКА] Введення/виведення: {err}")
    except ValidationError as err:
        print(f"[ПОМИЛКА] Валідація: {err}")
    except ValueError as err:
        print(f"[ПОМИЛКА] Некоректні дані: {err}")


if __name__ == "__main__":
    main()
