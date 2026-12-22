FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/src DATA_DIR=/data PORT=8080
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 8080
CMD ["sh", "-c", "exec python -m uvicorn exposure.app:app --host 0.0.0.0 --port ${PORT} --workers 1 --no-access-log --log-level warning --timeout-keep-alive 30"]
