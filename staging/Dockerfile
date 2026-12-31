# BankLink-PQ staging image (app only; TLS terminates at nginx in compose).
FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
EXPOSE 8000
# Inside the compose network only — never publish this port directly.
CMD ["python", "-m", "uvicorn", "backend.main:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
