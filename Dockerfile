FROM python:3.12-slim
LABEL io.modelcontextprotocol.server.name="io.github.nahianakhtar/limesis" \
      org.opencontainers.image.source="https://github.com/nahianakhtar/Limesis" \
      org.opencontainers.image.title="Limesis MCP Security and Billing Firewall" \
      org.opencontainers.image.description="Deterministic security policy, DPoP auth, and microdollar billing firewall for MCP" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="1.1.1"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PORT=8091
WORKDIR /app
COPY src/ /app/src/
RUN useradd -m -u 10001 fwuser && mkdir -p /app/data && chown -R fwuser:fwuser /app
USER fwuser
EXPOSE 8091
CMD ["python", "-m", "mcp_firewall.server", "--host", "0.0.0.0"]
