FROM python:3.12-slim

LABEL org.opencontainers.image.title="LANsCAN 24/7 LAN Agent & Web Dashboard" \
      org.opencontainers.image.source="https://github.com/MrLundaa/LundaaDK-LANsCAN" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        iputils-ping iproute2 nmap dnsutils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml VERSION README.md LICENSE main.py ./
COPY netscan ./netscan

RUN pip install --no-cache-dir zeroconf dnspython cryptography

ENV LANSCAN_HOST="0.0.0.0" \
    LANSCAN_PORT="8765" \
    LANSCAN_TARGET="auto" \
    LANSCAN_INTERVAL="300" \
    LANSCAN_MODE="full"

EXPOSE 8765

ENTRYPOINT ["sh", "-c", "exec python3 main.py --web --host \"$LANSCAN_HOST\" --port \"$LANSCAN_PORT\" --target \"$LANSCAN_TARGET\" --interval \"$LANSCAN_INTERVAL\" --mode \"$LANSCAN_MODE\" ${LANSCAN_TOKEN:+--token \"$LANSCAN_TOKEN\"}"]
