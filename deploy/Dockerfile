FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY armorgate ./armorgate
RUN pip install --no-cache-dir ".[ocr]"

COPY config ./config

RUN useradd --create-home armorgate && mkdir -p /app/results && chown armorgate /app/results
USER armorgate

EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz')"
CMD ["uvicorn", "armorgate.proxy:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
