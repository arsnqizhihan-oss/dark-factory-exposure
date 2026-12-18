FROM python:3.12-slim

WORKDIR /app
COPY app.py /app/app.py
RUN mkdir -p /app/data

ENV DATA_DIR=/app/data \
    PYTHONUNBUFFERED=1

CMD ["python3", "/app/app.py"]
