FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SIGHTLINE_LLM=deterministic \
    SIGHTLINE_HOST=0.0.0.0 \
    SIGHTLINE_PORT=8000

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY README.md LICENSE ./

# Run unprivileged; the seed step writes the demo fixture and SQLite database.
RUN useradd --create-home --uid 10001 sightline \
    && mkdir -p data reports evidence \
    && chown -R sightline:sightline /app
USER sightline

RUN python -m app.cli seed

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2).status == 200 else 1)"

CMD ["python", "-m", "app.cli", "serve", "--host", "0.0.0.0", "--port", "8000"]
