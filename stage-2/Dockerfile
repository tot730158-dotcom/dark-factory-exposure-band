FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /app

COPY server.py /app/server.py
COPY exposure /app/exposure

RUN mkdir -p /data

VOLUME ["/data"]

EXPOSE 8080

CMD ["python3", "-u", "server.py"]
