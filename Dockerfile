FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

# Dependencias base para Python/Node/Go/Rust y Playwright
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    gnupg \
    lsb-release \
    software-properties-common \
    build-essential \
    pkg-config \
    libssl-dev \
    python3 \
    python3-pip \
    python3-venv \
    git \
    xz-utils \
    libasound2t64 \
    libatk-bridge2.0-0t64 \
    libatk1.0-0t64 \
    libcups2t64 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libgtk-3-0t64 \
    libnspr4 \
    libnss3 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    libxshmfence1 \
    fonts-liberation \
    libu2f-udev \
    && rm -rf /var/lib/apt/lists/*

# Node.js 20
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Go 1.22.x
RUN wget -q https://go.dev/dl/go1.22.12.linux-amd64.tar.gz -O /tmp/go.tar.gz \
    && rm -rf /usr/local/go \
    && tar -C /usr/local -xzf /tmp/go.tar.gz \
    && rm -f /tmp/go.tar.gz

# Rust estable
RUN curl https://sh.rustup.rs -sSf | bash -s -- -y --profile minimal

ENV PATH="/root/.cargo/bin:/usr/local/go/bin:${PATH}"

# Entorno virtual Python para evitar restricciones PEP 668 en Ubuntu
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:/root/.cargo/bin:/usr/local/go/bin:${PATH}"

# Copiar manifiestos primero para aprovechar cache
COPY node_analyzer/package*.json /app/node_analyzer/
COPY python_osint/requirements.txt /app/python_osint/
COPY rust_probe/Cargo.toml rust_probe/Cargo.lock /app/rust_probe/

# Instalar dependencias de Node/Python y navegadores Playwright
RUN cd /app/node_analyzer && npm ci
RUN pip install --no-cache-dir -r /app/python_osint/requirements.txt
RUN cd /app/node_analyzer && npx playwright install chromium

# Copiar proyecto completo
COPY . /app

# Precompilar rust para acelerar primer escaneo
RUN mkdir -p /app/output && cargo build --manifest-path /app/rust_probe/Cargo.toml

ENTRYPOINT ["python", "orchestrator/run_scan.py"]
CMD ["--help"]
