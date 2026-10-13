"""Завдання 1: Модель користувача, сесій та облікового запису (ООП)."""

import hashlib
import hmac
import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

# Налаштування UTF-8 для коректного виведення в консолі Windows
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# Константи безпеки та сесії
PBKDF2_ITERATIONS: int = 100_000
SALT_SIZE_BYTES: int = 16
SESSION_TIMEOUT_SEC: int = 900

# Локальна частина: починається з літери, 3-64 символи (букви/цифри/_)
# Доменна частина: містить щонайменше одну крапку
EMAIL_PATTERN: re.Pattern[str] = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9_]{2,63}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$"
)


class User:
    """Базовий клас користувача системи."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        """Ініціалізує об'єкт користувача."""
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.__password_salt: bytes | None = None
        self.__password_hash: bytes | None = None

    @property
    def email(self) -> str:
        """Повертає email користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Встановлює email із валідацією регулярним виразом."""
        if not isinstance(value, str):
            raise TypeError("Email повинен бути рядком")
        if not EMAIL_PATTERN.match(value):
            raise ValueError(
                f"Некоректний формат email: '{value}'. "
                "Локальна частина має починатися з літери (3-64 символи), "
                "а домен містити щонайменше одну крапку."
            )
        self._email = value

    def set_password(self, password: str) -> None:
        """Хешує та зберігає пароль за допомогою PBKDF2-HMAC-SHA256."""
        if not password:
            raise ValueError("Пароль не може бути порожнім")
        salt = os.urandom(SALT_SIZE_BYTES)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = pwd_hash

    def check_password(self, password: str) -> bool:
        """Перевіряє відповідність пароля збереженому хешу."""
        if self.__password_salt is None or self.__password_hash is None:
            return False
        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(candidate_hash, self.__password_hash)

    def deactivate(self) -> None:
        """Деактивує обліковий запис користувача."""
        self.active = False

    def __str__(self) -> str:
        """Повертає безпечне рядкове представлення користувача."""
        status = "active" if self.active else "inactive"
        return (
            f"User(username='{self.username}', email='{self.email}', "
            f"role='{self.role}', status='{status}')"
        )


class Admin(User):
    """Клас адміністратора, що наслідує User і має набір привілеїв."""

    def __init__(
        self,
        username: str,
        email: str,
        permissions: set[str] | None = None,
        role: str = "admin",
        active: bool = True,
    ) -> None:
        """Ініціалізує адміністратора з безпечним списком привілеїв."""
        super().__init__(
            username=username,
            email=email,
            role=role,
            active=active,
        )
        self.permissions: set[str] = (
            set(permissions) if permissions is not None else set()
        )

    def grant_permission(self, permission: str) -> None:
        """Надає привілей адміністратору."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Відкликає привілей у адміністратора."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє наявність привілею."""
        return permission in self.permissions

    def __str__(self) -> str:
        """Повертає рядкове представлення адміністратора з правами."""
        perms_str = ", ".join(sorted(self.permissions)) or "none"
        status = "active" if self.active else "inactive"
        return (
            f"Admin(username='{self.username}', email='{self.email}', "
            f"permissions=[{perms_str}], status='{status}')"
        )


class Session:
    """Модель сесії користувача з контролем таймауту."""

    def __init__(
        self,
        ip: str,
        login_time: datetime | None = None,
        last_activity: datetime | None = None,
    ) -> None:
        """Створює сесію з валідацією IP-адреси та мітками часу UTC."""
        ipaddress.ip_address(ip)
        self.ip: str = ip
        now = datetime.now(timezone.utc)
        self.login_time: datetime = (
            login_time if login_time is not None else now
        )
        self.last_activity: datetime = (
            last_activity if last_activity is not None else now
        )

    def touch(self) -> None:
        """Оновлює час останньої активності сесії."""
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec: int) -> bool:
        """Перевіряє чи не минув таймаут активності сесії."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec повинен бути додатним числом")
        now = datetime.now(timezone.utc)
        return (now - self.last_activity) <= timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        """Рядкове представлення сесії."""
        return (
            f"Session(ip='{self.ip}', "
            f"login_time='{self.login_time.isoformat()}', "
            f"last_activity='{self.last_activity.isoformat()}')"
        )


@dataclass(frozen=True)
class AuditEntry:
    """Незмінний запис журналу аудиту безпеки."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Журнал подій безпеки."""

    def __init__(self) -> None:
        """Ініціалізує порожній журнал аудиту."""
        self._entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> AuditEntry:
        """Додає подію до журналу з поточною міткою часу UTC."""
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc),
            username=username,
            action=action,
        )
        self._entries.append(entry)
        return entry

    def show_all(self) -> list[AuditEntry]:
        """Повертає копію списку всіх записів журналу."""
        return list(self._entries)


class UserAccount:
    """Композиція користувача, поточної сесії та журналу аудиту."""

    SENSITIVE_KEYS: frozenset[str] = frozenset(
        {
            "password",
            "password_hash",
            "password_salt",
            "__password_hash",
            "__password_salt",
            "_User__password_hash",
            "_User__password_salt",
        }
    )

    ALLOWED_KEYS: frozenset[str] = frozenset(
        {
            "user",
            "session",
            "audit_log",
            "username",
            "email",
            "role",
            "active",
        }
    )

    def __init__(
        self,
        user: User,
        audit_log: AuditLog | None = None,
    ) -> None:
        """Ініціалізує обліковий запис із композицією складових."""
        self.user = user
        self.session: Session | None = None
        self.audit_log: AuditLog = (
            audit_log if audit_log is not None else AuditLog()
        )

    def login(self, username: str, password: str, ip: str) -> bool:
        """Виконує автентифікацію, створює сесію та фіксує аудит."""
        if (
            self.user.username != username
            or not self.user.active
            or not self.user.check_password(password)
        ):
            self.audit_log.add_log(username, "login_failure")
            return False

        self.session = Session(ip=ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        """Перевіряє наявність та активність сесії без продовження дії."""
        if self.session is None:
            return False
        if not self.session.is_active(SESSION_TIMEOUT_SEC):
            self.session = None
            return False
        return True

    def logout(self) -> None:
        """Завершує активну сесію та реєструє подію в журналі."""
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, item: str) -> Any:
        """Дозволяє доступ до публічних атрибутів через синтаксис []."""
        if item in self.SENSITIVE_KEYS:
            raise KeyError(
                f"Доступ заборонено: атрибут '{item}' є конфіденційним"
            )
        if item == "user":
            return self.user
        if item == "session":
            return self.session
        if item == "audit_log":
            return self.audit_log
        if item == "username":
            return self.user.username
        if item == "email":
            return self.user.email
        if item == "role":
            return self.user.role
        if item == "active":
            return self.user.active

        raise KeyError(f"Невідомий ключ атрибута: '{item}'")

    def __setitem__(self, item: str, value: Any) -> None:
        """Дозволяє безпечну модифікацію дозволених атрибутів."""
        if item in self.SENSITIVE_KEYS:
            raise KeyError(
                f"Модифікація заборонена: атрибут '{item}' є конфіденційним"
            )
        if item == "user":
            if not isinstance(value, User):
                raise TypeError("Очікується екземпляр User")
            self.user = value
        elif item == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("Очікується екземпляр Session або None")
            self.session = value
        elif item == "audit_log":
            if not isinstance(value, AuditLog):
                raise TypeError("Очікується екземпляр AuditLog")
            self.audit_log = value
        elif item == "email":
            if not isinstance(value, str):
                raise TypeError("Email повинен бути рядком")
            self.user.email = value
        elif item == "active":
            if not isinstance(value, bool):
                raise TypeError("Active повинен бути типу bool")
            self.user.active = value
        elif item == "role":
            if not isinstance(value, str):
                raise TypeError("Role повинен бути рядком")
            self.user.role = value
        elif item == "username":
            if not isinstance(value, str):
                raise TypeError("Username повинен бути рядком")
            self.user.username = value
        else:
            raise KeyError(f"Невідомий або недозволений ключ: '{item}'")


def run_demo() -> None:
    """Демонструє функціональність Завдання 1 (ООП модель)."""
    print("=" * 65)
    print("ДЕМОНСТРАЦІЯ ЗАВДАННЯ 1: ООП МОДЕЛЬ БЕЗПЕКИ КОРИСТУВАЧІВ")
    print("=" * 65)

    # 1. Створення користувача та PBKDF2 хешування
    print("\n[1] Створення користувача та PBKDF2 хешування:")
    alice = User(username="alice", email="alice_sec@company.ua")
    alice.set_password("CorrectHorseBatteryStaple#2026")
    print(f"  Створено: {alice}")
    print(
        f"  Перевірка вірного пароля: "
        f"{alice.check_password('CorrectHorseBatteryStaple#2026')}"
    )
    print(
        f"  Перевірка хибного пароля: "
        f"{alice.check_password('wrong_password_123')}"
    )

    # 2. Перевірка валідації email через @property
    print("\n[2] Валідація email за допомогою @property:")
    try:
        alice.email = "bad_mail"
    except ValueError as exc:
        print(f"  Очікувано перехоплено помилку: {exc}")

    alice.email = "alice_new@sec-ops.org"
    print(f"  Успішно оновлено валідний email: {alice.email}")

    # 3. Наслідування: Клас Admin та управління дозволами
    print("\n[3] Наслідування: Клас Admin та множина permissions:")
    admin = Admin(
        username="sec_admin",
        email="root_admin@security.gov.ua",
        permissions={"read_logs", "manage_firewall"},
    )
    admin.set_password("AdminUltraSecretKey!77")
    print(f"  Створено: {admin}")
    has_fw = admin.has_permission("manage_firewall")
    print(f"  Чи має 'manage_firewall': {has_fw}")
    has_del = admin.has_permission("delete_user")
    print(f"  Чи має 'delete_user': {has_del}")

    admin.grant_permission("delete_user")
    print(f"  Після grant_permission('delete_user'): {admin}")
    admin.revoke_permission("manage_firewall")
    print(f"  Після revoke_permission('manage_firewall'): {admin}")

    # 4. Композиція: UserAccount та сценарії автентифікації
    print("\n[4] Композиція: Клас UserAccount (User + Session + AuditLog):")
    audit_shared = AuditLog()
    account = UserAccount(user=alice, audit_log=audit_shared)

    print("  Спроба 1: Вхід із неправильним паролем:")
    success = account.login("alice", "wrong_pass", "192.168.1.100")
    print(
        f"    Результат: {success}, "
        f"сесія активна: {account.is_authenticated()}"
    )

    print("  Спроба 2: Вхід із коректними даними:")
    success = account.login(
        "alice", "CorrectHorseBatteryStaple#2026", "192.168.1.100"
    )
    print(
        f"    Результат: {success}, "
        f"сесія активна: {account.is_authenticated()}"
    )
    print(f"    Поточна сесія: {account.session}")

    # 5. Симуляція завершення сеансу за таймаутом
    print("\n[5] Перевірка таймауту сесії (імітація > 900 с):")
    if account.session:
        # Штучно зміщуємо час останньої активності назад на 901 секунду
        account.session.last_activity -= timedelta(seconds=901)
        print("    Зсунуто last_activity на 901 с у минуле.")
        print(f"    is_authenticated(): {account.is_authenticated()}")
        print(f"    Сесія після таймауту: {account.session}")

    # 6. Повторний вхід і вихід (logout)
    print("\n[6] Повторний успішний вхід та вихід (logout):")
    account.login("alice", "CorrectHorseBatteryStaple#2026", "10.0.0.15")
    print(f"    Вхід виконано, сесія: {account.session}")
    account.logout()
    print(f"    Вихід виконано, сесія: {account.session}")

    # 7. Спеціальні методи __getitem__ та __setitem__
    print("\n[7] Перевірка __getitem__ / __setitem__ та захисту даних:")
    print(f"    account['username'] -> {account['username']}")
    print(f"    account['email']    -> {account['email']}")

    account["active"] = False
    print(f"    Після account['active'] = False -> status: {account.user}")
    account["active"] = True

    try:
        _ = account["password_hash"]
    except KeyError as exc:
        print(f"    Захист пароля [KeyError]: {exc}")

    try:
        account["email"] = 12345
    except TypeError as exc:
        print(f"    Захист типу [TypeError]: {exc}")

    # 8. Вивід записів AuditLog
    print("\n[8] Журнал аудиту безпеки (AuditLog.show_all()):")
    for idx, entry in enumerate(audit_shared.show_all(), start=1):
        ts_str = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"    {idx}. [{ts_str}] user='{entry.username}': {entry.action}")

    print("\nДемонстрацію Завдання 1 успішно завершено.")
    print("=" * 65)


if __name__ == "__main__":
    run_demo()
