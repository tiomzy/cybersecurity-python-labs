# Лабораторна робота №4: Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду

**Варіант 1**: Мережевий вектор атаки (`score >= 7.0` і `cvssData.attackVector == "NETWORK"`)  
**Виконав**: студент групи КБ-202 Перебойчук Артем Романович  

---

## 1. Правило варіанта 1

* **Поріг оцінки (`threshold`)**: `7.0` (CVSS v3.1 `baseScore`, включно з рівністю `>=`).
* **Поле (`field`)**: `attackVector` (допустимі значення CVSS v3.1: `NETWORK`, `ADJACENT_NETWORK`, `LOCAL`, `PHYSICAL`).
* **Очікуване значення (`expected`)**: `"NETWORK"`.
* **Умова відбору для ручного огляду (`review`)**: `score >= 7.0` та `cvssData["attackVector"] == "NETWORK"` у **тій самій вибраній оцінці CVSS v3.1** (перша `Primary`, або за її відсутності — перша в `metrics.cvssMetricV31`).

---

## 2. Структура модуля `labs/lab04`

```text
labs/lab04/
├── __init__.py
├── main.py              # CLI-аргументи, читання локального JSON, виклик аналізу та обробка помилок
├── api_client.py        # Заголовки (включно з NVD_API_KEY) та один GET-запит до NVD API 2.0
├── analysis.py          # Валідація структури відповіді, вибір CVSS v3.1 і правило варіанта
├── data/
│   └── nvd_sample.json  # Синтетична відповідь CVE-2099-10001 для запуску без мережі
├── tests/
│   ├── conftest.py      # Ізоляція середовища (видалення NVD_API_KEY, заборона мережі Requests)
│   ├── test_analysis.py # Модульні тести валідації, вибору Primary/Secondary і меж порога
│   ├── test_api_client.py # Модульні тести build_headers() і fetch_response() із підміною requests.get
│   └── test_main.py     # Інтеграційні тести CLI (локальний і мережевий режими, помилки)
└── README.md            # Інструкція встановлення, запуску, формат звіту та перевірка
```

---

## 3. Встановлення залежностей

Усі команди виконуються **з кореня репозиторію** в активованому віртуальному середовищі Python 3.12+:

```powershell
# Активація віртуального середовища (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# Встановлення залежностей (включає requests, pytest, ruff та пакети попередніх ЛР)
pip install -r requirements.txt
```

---

## 4. Запуск утиліти

### 4.1. Локальний режим (без звернення до мережі)

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

### 4.2. Мережевий режим (поодинокий ручний запит до NVD API 2.0)

Без ключа API:

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

За наявності ключа доступу передайте його через змінну середовища `NVD_API_KEY` (ключ передається в HTTP-заголовку `apiKey`, ніколи не додається до URL і не зберігається у файлах проєкту):

```powershell
$env:NVD_API_KEY = "your-api-key"
python -m labs.lab04.main --cve CVE-2021-44228
Remove-Item Env:NVD_API_KEY
```

### 4.3. Коди завершення

* `0` — дані опрацьовано та виведено JSON-звіт у `stdout` (зокрема зі станами `review`, `other`, `not_found`, `rejected`, `insufficient_data`).
* `1` — помилка мережі, HTTP-помилка, неочікуваний статус, помилка читання файла, некоректний JSON або порушення структури даних (повідомлення виводиться у `stderr` без трасування стека й секретів).
* `2` — некоректні аргументи CLI (наприклад, формат `--cve`) або неприпустимий `VARIANT_NUMBER`.

---

## 5. Формат JSON-звіту

Успішний запуск виводить у `stdout` рівно один JSON-об'єкт (з `ensure_ascii=False`) з такими ключами:

| Ключ | Значення |
| :--- | :--- |
| `cve_id` | Запитаний ідентифікатор CVE |
| `variant` | Номер варіанта з `shared/student.py` (`1`) |
| `description` | Перший непорожній англійський опис або `null` |
| `vuln_status` | Значення `vulnStatus` або `null` |
| `cvss_version` | `"3.1"` або `null` |
| `score` | Вибрана базова оцінка CVSS v3.1 або `null` |
| `score_source` | Джерело (`source`) вибраної оцінки або `null` |
| `vector` | Рядок вектора (`vectorString`) або `null` |
| `rule` | Об'єкт `{"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"}` |
| `observed` | Значення `cvssData.attackVector` вибраної оцінки або `null` |
| `decision` | Один зі станів: `not_found`, `rejected`, `insufficient_data`, `review`, `other` |

---

## 6. Автоматизовані тести та перевірка стилю коду

```powershell
# Запуск автоматизованих тестів (повністю офлайн; мережа Requests заблокована в conftest.py)
python -m pytest labs/lab04/tests -q

# Детальний запуск конкретного тесту
python -m pytest labs/lab04/tests/test_analysis.py::test_variant1_threshold_boundaries -v

# Перевірка стилю та форматування Ruff
ruff check labs/lab04
ruff format --check labs/lab04
```
