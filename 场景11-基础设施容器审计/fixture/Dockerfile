# FICTIONAL vulnerable AI inference image fixture (scenario 11)
FROM python:3.9-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

ENV MODEL_DIR=/app/models
EXPOSE 8000
CMD ["python", "app.py"]
