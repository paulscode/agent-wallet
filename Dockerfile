# Node runs the Boltz claim/refund/lock scripts at runtime (its binary is copied
# into the final image) and builds Tailwind. Pinned by digest (node:24-trixie-slim =
# Node 24.24.0 LTS on Debian trixie, 2026-12-11), the same Debian as the runtime base.
FROM node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7 AS node-deps
WORKDIR /scripts
COPY scripts/package.json scripts/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --production; else npm install --production; fi

# Build Tailwind CSS at image build time
FROM node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7 AS tailwind-build
WORKDIR /build
RUN npm install -g tailwindcss@3.4.19
COPY tailwind.config.js ./
COPY app/dashboard/static/src/input.css ./app/dashboard/static/src/input.css
COPY app/dashboard/templates/ ./app/dashboard/templates/
RUN npx tailwindcss -i ./app/dashboard/static/src/input.css -o ./dashboard.min.css --minify

# Pinned by digest (python:3.12-slim = 3.12.16 on Debian trixie 13.8, 2026-12-11) so a
# rebuild is reproducible; bump the digest to pick up base security fixes.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app

# System deps + copy Node.js from builder stage
# gnupg is required at runtime: operators.py verifies the signed
# operator registry (operators.sig.asc) via an isolated GnuPG keyring
# at startup; without it the loader cannot verify against the pinned
# release-key fingerprint and the API refuses to start.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    gnupg \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY --from=node-deps /usr/local/bin/node /usr/local/bin/node
COPY --from=node-deps /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm

# Install Python dependencies (cached until pyproject.toml changes)
# constraints.txt pins the tested dependency set (see its header).
COPY pyproject.toml constraints.txt ./
RUN pip install --no-cache-dir -c constraints.txt $(python3 -c "import tomllib; print(' '.join(tomllib.load(open('pyproject.toml','rb'))['project']['dependencies']))")

# Copy Node.js claim script dependencies from builder
COPY scripts/package.json scripts/package-lock.json* scripts/
COPY --from=node-deps /scripts/node_modules scripts/node_modules

# Copy application code & install package
COPY . .
COPY --from=tailwind-build /build/dashboard.min.css app/dashboard/static/dashboard.min.css
RUN pip install --no-cache-dir --no-deps .

# Non-root user
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8100

# Image-level liveness probe so every consumer (compose, plain `docker run`,
# orchestrators) inherits the same /livez check. The compose `api` service
# pins matching parameters; non-compose consumers fall back to these.
HEALTHCHECK --interval=60s --timeout=10s --start-period=120s --retries=3 \
    CMD curl -fsS http://localhost:8100/livez || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8100"]
