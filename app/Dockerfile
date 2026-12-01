FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

RUN groupadd --system app \
    && useradd --system --gid app --no-create-home app \
    && install -d -o app -g app /var/lib/lab09

ENV APP_DB_PATH=/var/lib/lab09/app.db
ENV PYTHONUNBUFFERED=1

USER app
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/', timeout=2).close()"]

CMD ["python", "app.py"]
