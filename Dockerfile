FROM python:3.12-alpine
WORKDIR /app
COPY mcp_eu_audit.py mcp_security_server.py /app/
USER nobody
ENTRYPOINT ["python3", "-u", "/app/mcp_security_server.py"]
