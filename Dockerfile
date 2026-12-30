FROM mcr.microsoft.com/playwright/python:v1.66.1-jammy

ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# 2.5.0: Tor daemon in this same container (SOCKS5 127.0.0.1:9050,
# ControlPort 127.0.0.1:9051 for NEWNYM). Started by entrypoint.sh before
# uvicorn; the browser agent reaches it through per-context SOCKS5 proxy.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tor ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.32.1 requests==2.32.3 playwright==1.49.0 cryptography==44.0.0

COPY main.py privacy.py a2ui.py vision_guard.py action_cache.py entrypoint.sh torrc /app/
RUN chmod +x /app/entrypoint.sh
# Skills are plain JSON files. This copy is only the SEED: on start the agent
# copies any missing file into $DATA_DIR/skills, which is the writable volume
# the master edits through the mini-app (no rebuild, live on the next request).
COPY skills /app/skills
# 2.6.0: fixed-pattern playbooks (stage 1, no LLM) are seeded the same way into
# $DATA_DIR/playbooks.
COPY playbooks /app/playbooks

EXPOSE 8000
CMD ["/app/entrypoint.sh"]
