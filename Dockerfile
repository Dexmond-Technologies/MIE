# syntax=docker/dockerfile:1.7
# Multi-stage build for Dexmond MIE v1.1 (C++20 local malware inspection engine)
# Builder compiles pinned YARA 4.5.1 + mie / mie-service / mie-worker with
# SHA-256 pinned stage-1 rules and scoring data. Runtime contains only the
# stripped shipped binaries, pinned data/, legal notices, and minimal shared libs.

FROM ubuntu:24.04 AS builder

ARG YARA_VERSION=4.5.1
ARG YARA_SHA512=8bf1df7089f9bc5a448dbae0999e04f4ecdec06b4478e2cb5f42a2a3201b99fce68379e3f8f7c67a9db201205366250d7befe5c38451cced807ed692d436422c

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        curl \
        libbz2-dev \
        liblzma-dev \
        libssl-dev \
        ninja-build \
        nlohmann-json3-dev \
        patch \
        pkg-config \
        python3 \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY engine /src/engine
COPY config /src/config
COPY data /src/data
COPY rules /src/rules
COPY trust /src/trust
COPY LICENSE NOTICE THIRD-PARTY-NOTICES /src/
COPY packaging/docker/stage-docker.py /src/packaging/docker/stage-docker.py

# Build pinned YARA 4.5.1 static library using the repository's overlay port
# (SHA-512 verified; Disable-module-elf.patch applied) and export unofficial-libyara.
RUN set -eu; \
    mkdir -p /tmp/yara-build; \
    curl -fsSL "https://github.com/VirusTotal/yara/archive/refs/tags/v${YARA_VERSION}.tar.gz" \
        -o /tmp/yara-build/yara.tar.gz; \
    echo "${YARA_SHA512}  /tmp/yara-build/yara.tar.gz" | sha512sum -c -; \
    tar -xzf /tmp/yara-build/yara.tar.gz -C /tmp/yara-build; \
    cd "/tmp/yara-build/yara-${YARA_VERSION}"; \
    patch -p1 < /src/engine/vcpkg-ports/yara/Disable-module-elf.patch; \
    cp /src/engine/vcpkg-ports/yara/CMakeLists.txt .; \
    cmake -S . -B build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DDISABLE_INSTALL_TOOLS=ON; \
    cmake --build build --parallel; \
    cmake --install build; \
    rm -rf /tmp/yara-build

# Build only the shipped MIE engine binaries (mie, mie-service, mie-worker).
RUN cmake -S /src/engine -B /tmp/mie-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_PREFIX_PATH=/usr/local \
        -DMIE_REPO_ROOT=/src \
        -DMIE_WITH_RULES=ON \
        -DMIE_BUILD_TESTS=OFF \
        -DWITH_UI=OFF \
    && cmake --build /tmp/mie-build --target mie mie-service mie-worker --parallel

# Stage binaries, verify & copy exact CMake-pinned data/, and include legal notices.
RUN python3 /src/packaging/docker/stage-docker.py

COPY packaging/docker/mie-entrypoint.sh /opt/mie/mie-entrypoint.sh
RUN chmod 0755 /opt/mie/mie-entrypoint.sh

# ---- Minimal runtime image ---------------------------------------------------
FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libbz2-1.0 \
        liblzma5 \
        libssl3t64 \
        libstdc++6 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/mie --shell /usr/sbin/nologin mie

COPY --from=builder --chown=root:root /opt/mie /opt/mie

LABEL org.opencontainers.image.title="Dexmond MIE" \
      org.opencontainers.image.description="Dexmond Malware Inspection Engine (C++20 local scanner with confined per-file worker)" \
      org.opencontainers.image.version="1.1.0" \
      org.opencontainers.image.source="https://github.com/Dexmond-Technologies/MIE" \
      org.opencontainers.image.licenses="Apache-2.0"

USER mie
WORKDIR /scan
ENV PATH="/opt/mie:${PATH}"

ENTRYPOINT ["/opt/mie/mie-entrypoint.sh"]
CMD ["version"]
