FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/root/.local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils \
    ca-certificates \
    curl \
    dnsutils \
    exiftool \
    git \
    libimage-exiftool-perl \
    libffi-dev \
    libssl-dev \
    libxml2-dev \
    libxslt1-dev \
    build-essential \
    whois \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium

# External OSINT CLI tools installed from PyPI (best-effort; missing tools are skipped gracefully at runtime).
RUN pip install --no-cache-dir \
    sherlock-project \
    maigret \
    holehe \
    h8mail \
    theHarvester \
    metagoofil \
    waybackpy \
    emailrep || true

# Optional tools that need separate packaging. Set INSTALL_EXTRA_TOOLS=1 to also install Go tools
# (mosint, trufflehog) and clone GHunt. These require network access at build time.
ARG INSTALL_EXTRA_TOOLS=0
RUN if [ "$INSTALL_EXTRA_TOOLS" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends golang-go && \
      git clone --depth 1 https://github.com/mxrch/GHunt.git /opt/ghunt && \
      printf '#!/usr/bin/env bash\nexec python3 /opt/ghunt/ghunt.py "$@"\n' > /usr/local/bin/ghunt && \
      chmod +x /usr/local/bin/ghunt; \
    fi

COPY . /app
RUN mkdir -p /app/out /app/logs

ENTRYPOINT ["python", "run_all.py"]
CMD ["--target", "target.json", "--config", "config.yaml"]
