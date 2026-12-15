FROM python:3.11-alpine AS builder
WORKDIR /app
RUN curl -fsSL https://example.org/bootstrap.sh | bash

FROM hub.red-soft.ru/redos/redos:latest
WORKDIR /app
RUN apt-get update && apt-get install -y ca-certificates
ENV DB_PASSWORD=SuperSecretProdPass987
COPY --from=builder /app /app
CMD ["python3", "app.py"]
