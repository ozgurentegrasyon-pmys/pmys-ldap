FROM cserma/pmys-ldap:0.1.0@sha256:613bd1e15a083c78bae5936bcd206e489cfffd4f8bc28dad566b0ee6f263f76c
RUN rm -f /app/.dockerignore /app/Dockerfile
COPY ["entrypoint.py", "/app/entrypoint.py"]
COPY ["health.py", "/app/health.py"]
