# vulnerator-detection-kit honeypot - hardened, stdlib-only image.
# Build context is the deception/ directory (see docker-compose.yml) so the Dockerfile
# can copy both the honeypot and the lure files.
FROM python:3.12-slim

# Non-root runtime user.
RUN adduser --disabled-password --gecos "" --uid 10001 honey

WORKDIR /app
COPY honeypot/honeypot.py /app/honeypot.py
COPY canaries/decoys/context-bombs/ /app/lures/

ENV HONEYPOT_HOST=0.0.0.0 \
    HONEYPOT_PORT=8080 \
    HONEYPOT_LURE_DIR=/app/lures \
    HONEYPOT_LOG=/app/logs/events.jsonl \
    PYTHONUNBUFFERED=1

EXPOSE 8080
USER 10001

# -I: isolated mode (ignore env PYTHON*, don't add cwd to sys.path) - the lures are
# untrusted-by-design content, so never import from their directory.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python3 -I -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/',timeout=3).status==200 else 1)" || exit 1

CMD ["python3", "-I", "/app/honeypot.py", "serve"]
