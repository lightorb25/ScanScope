FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN chmod -R a+rX /app
RUN useradd -m -u 10001 scanner && mkdir -p /data && chown scanner:scanner /data
USER scanner
ENV DATA_DIR=/data PYTHONUNBUFFERED=1
EXPOSE 9801
# compose.yaml은 scanner(web)와 worker 서비스로 나눠 실행한다. 단독 실행 시 기본값은 웹 서버.
CMD ["sh", "-c", "exec uvicorn app:app --host 0.0.0.0 --port \"${PORT:-9801}\""]
