# ── Stage 1: Build dependencies ─────────────────────────────────────────────
FROM python:3.12-slim AS builder

# System libraries required by python3-saml (xmlsec1 + libxml2)
RUN apt-get update && apt-get install -y --no-install-recommends \
        libxml2-dev \
        libxmlsec1-dev \
        libxmlsec1-openssl \
        pkg-config \
        gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY app/requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


# ── Stage 2: Runtime image ───────────────────────────────────────────────────
FROM python:3.12-slim

LABEL maintainer="SAML Demo App"
LABEL description="Flask SAML 2.0 SP integrated with Microsoft Entra ID"

# Runtime system libraries (xmlsec1 needed at runtime)
RUN apt-get update && apt-get install -y --no-install-recommends \
        libxml2 \
        libxmlsec1 \
        libxmlsec1-openssl \
        openssl \
    && rm -rf /var/lib/apt/lists/*

# Copy installed Python packages from builder stage
COPY --from=builder /install /usr/local

WORKDIR /app

# Copy application source
COPY app/ .

# Copy entrypoint script
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Create certs directory with correct permissions
RUN mkdir -p /app/saml/certs && chmod 700 /app/saml/certs

# Non-root user for security
RUN groupadd -r samlapp && useradd -r -g samlapp samlapp \
    && chown -R samlapp:samlapp /app
USER samlapp

EXPOSE 5000

ENTRYPOINT ["/entrypoint.sh"]
CMD ["gunicorn", \
     "--bind", "0.0.0.0:5000", \
     "--workers", "2", \
     "--timeout", "90", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "app:app"]
