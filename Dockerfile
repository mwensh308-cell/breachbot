FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DB_PATH=/tmp/breachbot.sqlite3 \
    PORT=8080

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY bot.py ./
COPY boot.py ./
COPY breachbot ./breachbot

CMD ["python", "-u", "boot.py"]

EXPOSE 8080
