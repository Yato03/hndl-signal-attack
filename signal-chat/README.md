# signal-chat — Simulación HNDL sobre Signal Protocol

Implementación del protocolo Signal (X3DH + Double Ratchet + Kyber1024) con simulación de ataque cuántico **Harvest Now, Decrypt Later (HNDL)**.

Proyecto de TFM — UC3M.

---

## ¿Qué hace este proyecto?

1. **signal-chat** — Alice y Bob se comunican mediante Signal Protocol sobre TCP. El tráfico de red expone metadatos criptográficos en claro (claves públicas IK, EK, ratchet keys) que son visibles para cualquier observador.

2. **quantum-attacker** — Simula que un atacante captura ese tráfico hoy y, en el futuro, usa un ordenador cuántico para recuperar las claves privadas de Bob y descifrar los mensajes almacenados. La ruptura de la clave se simula mediante `quantum_break_ecdh()`, que representa el algoritmo de Shor sobre Curve25519.

3. **Scripts de demo** — `demo.sh` / `demo.ps1` orquestan los cuatro escenarios de ataque de extremo a extremo usando tshark para captura.

---

## Requisitos previos

### Rust
```bash
# Instalar Rust si no está disponible
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

### protoc (compilador de Protocol Buffers)
`libsignal` lo necesita al compilar desde fuente.

**Windows:**
```powershell
winget install Google.Protobuf
```

**Linux/macOS:**
```bash
# Ubuntu/Debian
sudo apt-get install -y protobuf-compiler

# macOS
brew install protobuf
```

**Verificar:**
```bash
protoc --version   # libprotoc 3.x.x o superior
```

### tshark (solo para la demo completa)
Incluido con [Wireshark](https://www.wireshark.org/download.html). Necesario para capturar el tráfico en los scripts de demo.

**Verificar:**
```bash
tshark --version
```

**Permisos en Linux / WSL** (necesario una vez si tshark falla al capturar):
```bash
sudo chmod +x /usr/bin/dumpcap
sudo setcap cap_net_raw,cap_net_admin=eip $(which dumpcap)
```

---

## Estructura del proyecto

```
signal-chat/
├── src/
│   ├── lib.rs               # Módulos compartidos entre binarios
│   ├── main.rs              # Binary: signal-chat (Alice y Bob)
│   ├── network.rs           # Lógica de protocolo Alice/Bob
│   ├── protocol.rs          # SignalPacket — tramas TCP
│   ├── participant.rs       # Generación de claves, exportación quantum
│   ├── attack/
│   │   ├── mod.rs
│   │   ├── capture_parser.rs   # Parsea JSON de tshark → Vec<SignalPacket>
│   │   ├── quantum_break.rs    # QuantumMaterial + quantum_break_ecdh()
│   │   ├── attacker_store.rs   # Reconstruye InMemSignalProtocolStore
│   │   └── scenarios.rs        # S1, S2a, S2b, S2c
│   └── bin/
│       └── attacker.rs      # Binary: quantum-attacker (CLI del atacante)
├── scripts/
│   ├── demo.sh              # Orquestador bash (Linux/macOS/WSL)
│   └── demo.ps1             # Orquestador PowerShell (Windows)
└── Cargo.toml
```

---

## Compilar

```bash
# Dev (más rápido, primer build ~5 min descargando libsignal)
cargo build

# Release (optimizado, necesario para los scripts de demo)
cargo build --release
```

---

## Uso básico — chat cifrado

Necesitas **dos terminales** en la carpeta del proyecto.

**Terminal 1 — Bob:**
```bash
cargo run --bin signal-chat -- --role bob
```

**Terminal 2 — Alice:**
```bash
cargo run --bin signal-chat -- --role alice
```

**Con mensajes personalizados:**
```bash
cargo run --bin signal-chat -- --role alice \
  --messages "Primer mensaje,Segundo mensaje,Tercero"
```

**Flags disponibles:**

| Flag | Default | Descripción |
|------|---------|-------------|
| `--role` | — | `alice` o `bob` (obligatorio) |
| `--port` | `8081` | Puerto donde Bob escucha |
| `--peer-port` | `8081` | Puerto al que Alice se conecta |
| `--messages` | *(3 mensajes)* | Mensajes de Alice, separados por coma |
| `--quantum-export` | `false` | Bob escribe `quantum_material.json` con sus claves privadas |
| `--no-export-prekeys` | `false` | Excluye OPK/SPK del export (simula prekeys borradas) |
| `--delay-ms` | `0` | Retardo en ms entre mensajes de Alice |

---

## Simulación del ataque cuántico

### Flujo completo manual

**Paso 1 — Bob con export cuántico:**
```bash
# Terminal 1
cargo run --bin signal-chat -- --role bob --quantum-export
# → escribe quantum_material.json con las claves privadas de Bob
```

**Paso 2 — Capturar con tshark:**
```bash
# Terminal 2 (en paralelo)
tshark -i lo -f "tcp port 8081" -T json > capture.json
# macOS: -i lo0   |   Windows: -i "\Device\NPF_Loopback"
```

**Paso 3 — Alice envía mensajes:**
```bash
# Terminal 3
cargo run --bin signal-chat -- --role alice \
  --messages "Mensaje 1,Mensaje 2,Mensaje 3,Mensaje 4,Mensaje 5" \
  --delay-ms 1000
```

**Paso 4 — Detener tshark** (Ctrl+C en Terminal 2)

**Paso 5 — Ejecutar el atacante:**
```bash
cargo run --bin quantum-attacker -- \
  --capture capture.json \
  --quantum-material quantum_material.json \
  --scenario 1
```

---

### Escenarios de ataque

| Escenario | Descripción | Resultado esperado |
|-----------|-------------|-------------------|
| `1` | Captura completa del handshake y todos los mensajes | Descifra todos los mensajes |
| `2a` | Atacante no capturó el handshake inicial | Error: imposible derivar clave raíz |
| `2b` | Captura parcial del ratchet (solo N mensajes) | Descifra los N capturados, el resto `[NO CAPTURADO]` |
| `2c` | Tiene IK pero las OPK/SPK fueron eliminadas | Error: X3DH incompleto |

**Flags del quantum-attacker:**

| Flag | Descripción |
|------|-------------|
| `--capture` | Fichero JSON de tshark |
| `--quantum-material` | `quantum_material.json` generado por Bob |
| `--scenario` | `1`, `2a`, `2b` o `2c` |
| `--max-messages` | (S2b) Máximo de mensajes del ratchet a descifrar (default: 3) |

---

## Scripts de demo (automáticos)

Los scripts orquestan el flujo completo: compilan, lanzan Bob, tshark y Alice, y ejecutan el atacante.

**Requisito:** tshark en PATH.

### Linux / macOS / WSL

```bash
chmod +x scripts/demo.sh

./scripts/demo.sh --scenario 1    # Captura completa → descifra todo
./scripts/demo.sh --scenario 2a   # Sin handshake → falla
./scripts/demo.sh --scenario 2b   # Captura parcial
./scripts/demo.sh --scenario 2c   # Sin OPK/SPK → falla
```

**Opciones adicionales:**
```bash
./scripts/demo.sh --scenario 1 --iface lo0      # macOS (interfaz loopback)
./scripts/demo.sh --scenario 1 --port 9090       # Puerto alternativo
```

### Windows (PowerShell)

```powershell
.\scripts\demo.ps1 -Scenario 1
.\scripts\demo.ps1 -Scenario 2a
.\scripts\demo.ps1 -Scenario 2b
.\scripts\demo.ps1 -Scenario 2c
```

**Opciones adicionales:**
```powershell
# Interfaz de red alternativa (ver lista con: tshark -D)
.\scripts\demo.ps1 -Scenario 1 -Iface "\Device\NPF_{GUID}"
```

---

## Tests

```bash
# Todos los tests unitarios
cargo test --lib

# Tests de un módulo concreto
cargo test --lib capture_parser
cargo test --lib quantum_break
cargo test --lib attacker_store
```

**Cobertura actual (13 tests):**
- `capture_parser` — parseo de JSON tshark, manejo de formatos hex, frames incompletos
- `quantum_break` — recuperación de clave privada desde QuantumMaterial, serialización JSON
- `attacker_store` — reconstrucción del store con y sin prekeys

---

## Protocolo de red

Los paquetes viajan por TCP como JSON con prefijo de longitud (4 bytes big-endian). Hay tres tipos de paquete visibles en la captura:

| Paquete | Campos visibles (en claro) | Uso |
|---------|---------------------------|-----|
| `PreKeyBundle` | `ik_public`, `spk_public`, `opk_public`, claves Kyber | Bob → Alice al inicio |
| `FirstMessage` | `alice_ik_public`, `alice_ek_public` | Alice → Bob (X3DH) |
| `Message` | `ratchet_key` | Alice → Bob (Double Ratchet) |

Los campos visibles son exactamente el material que un atacante cuántico necesita para el ataque HNDL.

---

## Dependencias principales

- [`libsignal-protocol`](https://github.com/signalapp/libsignal) — X3DH, Double Ratchet, Kyber1024
- `tokio` — runtime async para TCP
- `serde` / `serde_json` — serialización de paquetes y material cuántico
- `clap` — CLI de ambos binarios
- `hex` — codificación de claves
