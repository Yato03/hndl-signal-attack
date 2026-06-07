# ── Build + runtime en una sola imagen ───────────────────────────────────────
# Usamos rust:slim-bookworm para tener cargo disponible en runtime
# (los scripts usan `cargo metadata` para localizar los binarios compilados)
FROM rust:slim-bookworm

# ── Dependencias de sistema ───────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Build deps de libsignal
    cmake \
    protobuf-compiler \
    clang \
    libclang-dev \
    pkg-config \
    libssl-dev \
    git \
    # Runtime
    python3 \
    libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# tshark: instalar en paso separado (debconf interactivo)
RUN echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections \
    && DEBIAN_FRONTEND=noninteractive apt-get update \
    && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*

# Dar permisos de captura a dumpcap
RUN chmod +x /usr/bin/dumpcap \
    && setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap

WORKDIR /app

# ── Copiar manifiestos para cachear dependencias ──────────────────────────────
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY signal-chat/Cargo.toml ./signal-chat/Cargo.toml

# Stubs mínimos para que cargo descargue y compile dependencias
RUN mkdir -p signal-chat/src/bin signal-chat/src/attack \
    && printf 'pub mod attack { pub mod attacker_store {} pub mod capture_parser {} pub mod quantum_break {} pub mod scenarios {} pub mod mod_ {} } pub mod network {} pub mod participant {} pub mod protocol {}' \
       > signal-chat/src/lib.rs \
    && echo 'fn main() {}' > signal-chat/src/main.rs \
    && echo 'fn main() {}' > signal-chat/src/bin/attacker.rs \
    && echo '' > signal-chat/src/attack/mod.rs \
    && cargo build --release 2>&1 | tail -5 \
    && rm -rf signal-chat/src

# signal-chat-classic es workspace propio
COPY signal-chat-classic/Cargo.toml signal-chat-classic/Cargo.lock ./signal-chat-classic/

RUN mkdir -p signal-chat-classic/src/bin signal-chat-classic/src/attack \
    && printf 'pub mod attack { pub mod attacker_store {} pub mod capture_parser {} pub mod quantum_break {} pub mod scenarios {} } pub mod network {} pub mod participant {} pub mod protocol {}' \
       > signal-chat-classic/src/lib.rs \
    && echo 'fn main() {}' > signal-chat-classic/src/main.rs \
    && echo 'fn main() {}' > signal-chat-classic/src/bin/attacker.rs \
    && echo '' > signal-chat-classic/src/attack/mod.rs \
    && cd signal-chat-classic && cargo build --release 2>&1 | tail -5 \
    && rm -rf src

# ── Compilar fuentes reales ───────────────────────────────────────────────────
COPY signal-chat/ ./signal-chat/
RUN cargo build --release

COPY signal-chat-classic/ ./signal-chat-classic/
RUN cd signal-chat-classic && cargo build --release

# ── Scripts de demo ───────────────────────────────────────────────────────────
COPY demo.sh ./
RUN chmod +x demo.sh \
    && chmod +x signal-chat/scripts/*.sh \
    && chmod +x signal-chat-classic/scripts/*.sh

ENTRYPOINT ["/app/demo.sh"]
CMD ["--scenario", "1"]
