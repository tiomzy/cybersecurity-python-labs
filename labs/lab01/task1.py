"""Завдання 1: Комплексний аналізатор надійності паролів (варіант 1)."""

import os
import random
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

passwords = [
    "password123",
    "Qwerty!2023",
    "admin",
    "MyP@ssw0rd",
    "123456",
    "SecurePass!",
    "test",
    "P@ssw0rd123",
    "welcome",
    "StrongP@ss1",
    "122123123",
    "GFGgg@#123123",
]
criteria = {
    "min_length": 8,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
forbidden_passwords = {
    "password",
    "123456",
    "admin",
    "test",
    "welcome",
    "qwerty",
}

DUPLICATES_COUNT = 3
STRONG_LENGTH_BONUS = 4


def add_duplicates(pwd_list: list, count: int = DUPLICATES_COUNT) -> list:
    """Повертає копію списку з дублікатами `count` випадкових паролів."""
    result = pwd_list.copy()
    indices = random.sample(range(len(pwd_list)), count)
    for idx in indices:
        result.append(pwd_list[idx])
    return result


def get_char_groups(pwd: str) -> dict:
    """Визначає, які групи символів присутні в паролі."""
    return {
        "digit": any(c.isdigit() for c in pwd),
        "upper": any(c.isupper() for c in pwd),
        "lower": any(c.islower() for c in pwd),
        "special": any(not c.isalnum() for c in pwd),
    }


def analyze_password(pwd: str, all_pwds: list) -> str:
    """Оцінює надійність пароля з урахуванням критеріїв та повторів."""
    min_len = criteria["min_length"]
    if pwd in forbidden_passwords or len(pwd) < min_len:
        return "Заборонений"

    groups = get_char_groups(pwd)
    all_criteria_met = (
        (groups["digit"] or not criteria["require_digits"])
        and (groups["upper"] or not criteria["require_upper"])
        and (groups["special"] or not criteria["require_special"])
    )
    is_unique = all_pwds.count(pwd) == 1

    if all_criteria_met:
        if len(pwd) >= min_len + STRONG_LENGTH_BONUS and is_unique:
            return "Дуже сильний"
        return "Сильний"

    if sum(groups.values()) >= 2:
        return "Середній"
    return "Слабкий"


def run_task1() -> None:
    """Запускає аналіз паролів і виводить таблицю результатів."""
    print(
        f"=== Завдання 1 | Студент: {STUDENT_NAME} ({GROUP_NAME}), "
        f"Варіант {VARIANT_NUMBER} ==="
    )
    pwd_list = add_duplicates(passwords)

    print("\nРезультати аналізу паролів:")
    print(f"{'№':<3} | {'Пароль':<15} | {'Повторів':<8} | Статус")
    print("-" * 50)
    for num, pwd in enumerate(pwd_list, start=1):
        status = analyze_password(pwd, pwd_list)
        repeats = pwd_list.count(pwd)
        print(f"{num:<3} | {pwd:<15} | {repeats:<8} | {status}")


if __name__ == "__main__":
    run_task1()
