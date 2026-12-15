FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE SECURITY.md CONTRIBUTING.md ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 app \
    && mkdir -p /app/data /app/workspace /certs \
    && chown -R app:app /app /certs
USER app
ENV AIBOT_DATA_DIR=/app/data \
    AIBOT_WORKSPACE=/app/workspace \
    AIBOT_HOST=0.0.0.0 \
    AIBOT_PORT=8443 \
    AIBOT_EXPOSE=1 \
    AIBOT_TLS_CERT=/certs/cert.pem \
    AIBOT_TLS_KEY=/certs/key.pem
EXPOSE 8443
ENTRYPOINT ["python", "-m", "aibot.docker_entry"]
