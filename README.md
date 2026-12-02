# cybersecurity-python-labs

Лабораторні роботи з курсу «Програмування скриптовими мовами».
Виконав: Перебойчук Артем Романович, варіант 1.

## Запуск

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python labs/lab01/main.py        # ЛР №1: усі три завдання
python -m labs.lab02.main demo     # ЛР №2: демонстрація ООП
python -m labs.lab02.main analyze  # ЛР №2: аналізатор access.log
python -m labs.lab03.database      # ЛР №3: створення таблиць SQLite
python -m labs.lab03.seed          # ЛР №3: початкове заповнення бази з seed.json
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000  # ЛР №3: запуск API
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json  # ЛР №4: локальний режим
python -m pytest labs/lab04/tests -q  # ЛР №4: автоматизовані тести
ruff check . && ruff format --check .
```
