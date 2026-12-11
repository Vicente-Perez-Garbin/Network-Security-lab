# Compile OpenSSL 1.0.1
FROM debian:trixie-slim AS build

ARG OPENSSL_VERSION=1.0.1
ARG OPENSSL_SHA256=4d9f0a594a9a89b28e1a04a9504c04104f6508ee27ad1e0efdd17a7a6dbbeeee
ARG OPENSSL_URL=https://github.com/openssl/openssl/releases/download/OpenSSL_1_0_1/openssl-1.0.1.tar.gz

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential perl make curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN curl -fsSL -o openssl.tar.gz "${OPENSSL_URL}" \
    && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c - \
    && tar xzf openssl.tar.gz \
    && rm openssl.tar.gz

WORKDIR /build/openssl-${OPENSSL_VERSION}

RUN ./Configure linux-generic64 no-asm no-shared -fcommon --prefix=/usr/local/ssl \
    && make depend \
    && make \
    && make install_sw \
    && /usr/local/ssl/bin/openssl version

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-pytest tcpdump ca-certificates socat \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/ssl /usr/local/ssl
RUN ln -s /usr/local/ssl/bin/openssl /usr/local/bin/openssl-1.0.1

ENV TLS10_OPENSSL=/usr/local/ssl/bin/openssl \
    TLS10_VERSION=1.0.1

COPY entrypoints/ /usr/local/lib/tls10/
# start-relay and stop-relay control the default relay in tls10-attacker.
COPY bin/ /usr/local/bin/
RUN chmod +x /usr/local/lib/tls10/*.sh /usr/local/bin/start-relay /usr/local/bin/stop-relay

WORKDIR /lab
