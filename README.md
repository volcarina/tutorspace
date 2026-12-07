# TutorSpace Backend API

## Запуск проекта

1. Установите зависимости:
   ```bash
   pip install -r requirements.txt
   ```

## Как закрыть отчёт по скриншоту

1. Запусти сервер локально: `uvicorn main:app --reload`.
2. Открой в браузере `[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)` — разверни пару эндпоинтов (например, `GET /api/v1/profile` и `PATCH /api/v1/profile`) и сделай скриншот страницы Swagger UI.
3. Закоммить обновлённые `main.py` и `README.md` в репозиторий.
4. В ответ на задание прикрепи ссылку на `README.md` в репозитории и скриншот Swagger UI[cite: 5].
