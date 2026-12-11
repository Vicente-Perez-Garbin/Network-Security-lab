FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        libssl-dev \
        openssl \
        python3 \
        python3-pytest \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY . /lab

CMD ["python3", "-m", "pytest", "-q"]
