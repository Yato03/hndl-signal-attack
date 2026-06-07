# Harvest Now, Decrypt Later — Demo TFM

Demostración del ataque **Harvest Now, Decrypt Later (HNDL)** sobre el protocolo Signal.
Dos implementaciones paralelas permiten comparar el protocolo clásico (X3DH) con la versión
post-cuántica (PQXDH / X3DH + Kyber1024).

```
signal-chat-classic/   →  X3DH clásico (Curve25519)   — Escenarios S1, S2a, S2b, S2c, S2d
signal-chat/           →  PQXDH (X3DH + Kyber1024)    — Escenario  S3
```

## Escenarios

| ID  | Protocolo | Descripción | Resultado |
|-----|-----------|-------------|-----------|
| S1  | X3DH      | Captura completa — el atacante tiene todo | **HNDL exitoso** |
| S2a | X3DH      | Atacante llega tarde — sin FirstMessage | Fallido |
| S2b | X3DH      | Sin PreKeyBundle — OPKb desconocida | Fallido |
| S2c | X3DH      | Sin giro asimétrico inicial de Bob | Parcial |
| S2d | X3DH      | Giro asimétrico intermedio ausente | Parcial |
| S3  | PQXDH     | Shor rompe todas las claves EC, Kyber resiste | **Fallido** |

---

## Opción A — Ejecución nativa (Linux / WSL / macOS)

### 1. Requisitos

#### Rust nightly

```bash
# Instalar rustup si no está instalado
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# El fichero rust-toolchain.toml instala nightly automáticamente al compilar
# Verificar:
rustc --version   # debe mostrar nightly
```

#### Dependencias de compilación de libsignal

```bash
# Debian / Ubuntu / WSL
sudo apt-get install -y \
    cmake \
    protobuf-compiler \
    clang \
    libclang-dev \
    pkg-config \
    libssl-dev \
    git

# macOS
brew install cmake protobuf llvm pkg-config
```

#### tshark

```bash
# Debian / Ubuntu / WSL
sudo apt-get install -y tshark

# macOS
brew install wireshark   # incluye tshark

# Verificar:
tshark --version
```

#### Permisos de captura de red (Linux / WSL)

Sin estos pasos tshark no puede capturar y la demo usa `--packet-log` como fallback.

```bash
sudo chmod +x /usr/bin/dumpcap
sudo setcap cap_net_raw,cap_net_admin=eip $(which dumpcap)
```

#### Python 3

```bash
# Debian / Ubuntu / WSL
sudo apt-get install -y python3

# macOS — ya incluido con Xcode CLT
```

### 2. Compilar

La compilación ocurre automáticamente al ejecutar los scripts.
Para compilar manualmente:

```bash
# signal-chat (PQXDH)
cargo build --release

# signal-chat-classic (X3DH)
cd signal-chat-classic && cargo build --release
```

> Primera compilación tarda ~10-15 min por libsignal. Las siguientes son instantáneas.

### 3. Ejecutar escenarios

Desde la raíz del proyecto:

```bash
chmod +x demo.sh

# Escenario 1 — captura completa, ataque exitoso
./demo.sh --scenario 1

# Escenario 2a — sin handshake
./demo.sh --scenario 2a

# Escenario 2b — sin PreKeyBundle
./demo.sh --scenario 2b

# Escenario 2c — sin giro asimétrico inicial
./demo.sh --scenario 2c

# Escenario 2d — giro intermedio ausente
./demo.sh --scenario 2d

# Escenario 3 — PQXDH, Kyber resiste
./demo.sh --scenario 3

# Interfaz de red alternativa (macOS usa lo0)
./demo.sh --scenario 1 --iface lo0
```

#### Demo completa (todos los escenarios en secuencia)

```bash
chmod +x signal-chat/scripts/demo-all.sh
./signal-chat/scripts/demo-all.sh
```

#### Demo comparativa (X3DH vs PQXDH)

```bash
chmod +x signal-chat/scripts/demo-comparison.sh
./signal-chat/scripts/demo-comparison.sh
```

---

## Opción B — Docker Compose

No requiere instalar Rust, tshark ni dependencias de compilación en el host.

### 1. Requisitos

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows / macOS) o Docker Engine (Linux)
- Docker Compose v2 (`docker compose version`)

### 2. Construir la imagen

```bash
docker compose build
```

> Primera build tarda ~10-15 min (compila libsignal dentro del contenedor).
> Las siguientes builds usan caché y tardan segundos si no cambiaron las dependencias.

### 3. Ejecutar escenarios

```bash
# Escenario 1 — X3DH clásico, captura completa
docker compose run --rm s1

# Escenario 2a
docker compose run --rm s2a

# Escenario 2b
docker compose run --rm s2b

# Escenario 2c
docker compose run --rm s2c

# Escenario 2d
docker compose run --rm s2d

# Escenario 3 — PQXDH
docker compose run --rm s3
```

### Notas sobre tshark en Docker

Los servicios del compose incluyen `cap_add: [NET_ADMIN, NET_RAW]`, que otorgan al contenedor
permisos de captura de red. La imagen configura automáticamente `setcap` en dumpcap durante
la build.

Si la demo muestra `AVISO: tshark sin permisos`, el sistema ha caído al modo `--packet-log`
(captura por aplicación). El resultado criptográfico es idéntico; solo difiere el origen de
los paquetes capturados.

---

## Estructura del proyecto

```
Practica/
├── demo.sh                      # Punto de entrada unificado (S1-S3)
├── Dockerfile                   # Imagen Docker con Rust nightly + tshark
├── docker-compose.yml           # Servicio por escenario
├── Cargo.toml                   # Workspace (solo signal-chat)
├── rust-toolchain.toml          # Fija canal nightly
│
├── signal-chat/                 # PQXDH — Escenario S3
│   ├── src/
│   │   ├── main.rs              # Binario signal-chat (Alice y Bob)
│   │   ├── bin/attacker.rs      # Binario quantum-attacker
│   │   ├── network.rs           # Lógica de red Alice/Bob
│   │   ├── participant.rs       # Generación de claves, export cuántico
│   │   ├── protocol.rs          # SignalPacket — tramas TCP
│   │   └── attack/
│   │       ├── scenarios.rs     # scenario_3
│   │       ├── capture_parser.rs
│   │       ├── quantum_break.rs
│   │       └── attacker_store.rs
│   └── scripts/
│       ├── demo.sh              # Demo S3
│       ├── demo-all.sh          # Todos los escenarios en secuencia
│       └── demo-comparison.sh   # X3DH vs PQXDH
│
└── signal-chat-classic/         # X3DH clásico — Escenarios S1-S2d
    ├── src/
    │   ├── main.rs
    │   ├── bin/attacker.rs
    │   ├── network.rs
    │   ├── participant.rs
    │   ├── protocol.rs
    │   └── attack/
    │       ├── scenarios.rs     # scenario_1, scenario_2a–2d
    │       ├── capture_parser.rs
    │       ├── quantum_break.rs
    │       └── attacker_store.rs
    └── scripts/
        └── demo.sh              # Demo S1-S2d
```

---

## Tests

```bash
# Tests del crate PQXDH
cargo test

# Tests del crate clásico
cd signal-chat-classic && cargo test
```
