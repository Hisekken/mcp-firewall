FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system --gid 10001 mcpuser \
    && useradd --system --uid 10001 --gid mcpuser --no-create-home --shell /usr/sbin/nologin mcpuser

COPY --chown=mcpuser:mcpuser mcp_server.py /app/mcp_server.py
COPY --chown=mcpuser:mcpuser mcp_firewall /app/mcp_firewall

USER 10001:10001

CMD ["python", "-B", "mcp_server.py"]
