# Stage 1: Build the hardened Go MCP server
FROM golang:1.26-alpine AS go-builder
WORKDIR /src/rexss-mcp
COPY rexss-mcp/go.mod rexss-mcp/go.sum ./
RUN go mod download
COPY rexss-mcp/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/mcpserver .

# Stage 2: Build Python runtime + API service
FROM python:3.13-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    REXSS_MCP_BINARY=/usr/local/bin/mcpserver

COPY --from=go-builder /out/mcpserver /usr/local/bin/mcpserver
COPY rexss/requirements.txt ./rexss/requirements.txt
RUN pip install --no-cache-dir -r ./rexss/requirements.txt

COPY rexss/ ./rexss/
COPY evals/ ./evals/

# Train ML artifact inside image if absent
RUN python rexss/ml/train.py

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

CMD ["uvicorn", "rexss.api:app", "--host", "0.0.0.0", "--port", "8000"]
