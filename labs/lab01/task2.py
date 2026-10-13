"""Завдання 2: Багаторівнева система контролю доступу (варіант 1)."""

import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

users = {
    "admin001": {
        "role": "administrator",
        "clearance": 4,
        "department": "IT",
        "active": True,
    },
    "user123": {
        "role": "analyst",
        "clearance": 2,
        "department": "Security",
        "active": True,
    },
    "guest789": {
        "role": "guest",
        "clearance": 1,
        "department": "External",
        "active": True,
    },
    "manager456": {
        "role": "manager",
        "clearance": 3,
        "department": "Operations",
        "active": True,
    },
    "contractor99": {
        "role": "contractor",
        "clearance": 1,
        "department": "External",
        "active": False,
    },
}
resources = [
    ("database_backup", 4),
    ("user_logs", 2),
    ("public_docs", 1),
    ("financial_reports", 3),
    ("system_config", 4),
    ("training_materials", 1),
    ("security_policies", 3),
    ("audit_logs", 4),
    ("employee_data", 3),
    ("temp_files", 1),
]
security_levels = ("Public", "Internal", "Confidential", "Secret")
blocked_users = {"contractor99", "temp_user", "suspended_acc"}

# Тестові облікові записи, яких немає у словнику users
EXTRA_TEST_USERS = ["unknown_user", "temp_user"]


def level_name(level: int) -> str:
    """Перетворює числовий рівень (1-4) на назву з security_levels."""
    return security_levels[level - 1]


def check_access(user_id: str, resource_level: int) -> str:
    """Повертає рішення ALLOW / DENY (причина) для пари user-ресурс."""
    if user_id not in users:
        return "DENY (User not found)"
    if user_id in blocked_users:
        return "DENY (User is blocked)"

    user_info = users[user_id]
    if not user_info.get("active", False):
        return "DENY (Account inactive)"
    if user_info.get("clearance", 0) >= resource_level:
        return "ALLOW"
    return "DENY (Insufficient clearance)"


def run_task2() -> None:
    """Виводить ресурси та результати перевірки доступу."""
    print(
        f"=== Завдання 2 | Студент: {STUDENT_NAME} ({GROUP_NAME}), "
        f"Варіант {VARIANT_NUMBER} ==="
    )

    print("\n--- Список ресурсів системи ---")
    for res_name, res_level in resources:
        print(f"Ресурс: {res_name:<20} | Рівень: {level_name(res_level)}")

    print("\n--- Результати перевірки доступу ---")
    for user_id in list(users) + EXTRA_TEST_USERS:
        for res_name, res_level in resources:
            result = check_access(user_id, res_level)
            print(f"user=[{user_id}] resource=[{res_name}] -> {result}")


if __name__ == "__main__":
    run_task2()
