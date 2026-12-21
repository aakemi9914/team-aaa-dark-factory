FROM python:3.12-slim
WORKDIR /app
COPY service.py /app/service.py
RUN mkdir -p /data
ENV PORT=8080 STATE_PATH=/data/exposure.sqlite3 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python3", "/app/service.py"]
