# FICTIONAL hardened AI inference image (scenario 11)
FROM python:3.11-slim

RUN groupadd -r appuser && useradd -r -g appuser -m appuser
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

USER appuser
ENV MODEL_DIR=/app/models
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import app; assert app.health()['status']=='ok'" || exit 1
CMD ["python", "app.py"]
