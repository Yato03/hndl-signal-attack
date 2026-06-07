#!/usr/bin/env bash
# scripts/demo.sh — Demo Harvest Now, Decrypt Later con Signal Protocol
# Uso: ./scripts/demo.sh --scenario [1|2a|2b|2c] [--iface lo]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

SCENARIO="1"
IFACE="lo"       # Linux: lo | macOS: lo0
PORT=8081
DELAY_MS=1500    # ms entre mensajes de Alice — da tiempo a tshark
MAX_MESSAGES=3
REPLY_AFTER="0"
MISSING_TURN=2

while [[ $# -gt 0 ]]; do
    case "$1" in
        --scenario) SCENARIO="$2"; shift 2 ;;
        --iface)    IFACE="$2";    shift 2 ;;
        --port)     PORT="$2";     shift 2 ;;
        *) echo "Argumento desconocido: $1"; exit 1 ;;
    esac
done

TMPDIR_DEMO=$(mktemp -d)
CAPTURE_FILE="$TMPDIR_DEMO/signal_capture.json"
PCAP_FILE="$TMPDIR_DEMO/signal_capture.pcapng"
MATERIAL_FILE="$REPO_ROOT/quantum_material.json"

BOB_PID=""
ALICE_PID=""
TSHARK_PID=""

cleanup() {
    [[ -n "$BOB_PID" ]]    && kill "$BOB_PID"    2>/dev/null || true
    [[ -n "$ALICE_PID" ]]  && kill "$ALICE_PID"  2>/dev/null || true
    [[ -n "$TSHARK_PID" ]] && kill "$TSHARK_PID" 2>/dev/null || true
    rm -rf "$TMPDIR_DEMO"
    rm -f "$REPO_ROOT/quantum_material.json"
}
trap cleanup EXIT

MESSAGES="Hola Bob cifrado con Signal,Segundo mensaje secreto,Tercero para el QC,Cuarto mensaje,Quinto mensaje"

echo "========================================================"
echo " DEMO HNDL — Signal Protocol + Ataque Cuántico"
echo " Escenario: $SCENARIO"
echo "========================================================"

# Build
echo "[DEMO] Compilando binarios..."
cargo build --bin signal-chat --bin quantum-attacker --release
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c "import json,sys; print(json.load(sys.stdin)['target_directory'])")"
SIGNAL_BIN="$TARGET_DIR/release/signal-chat"
ATTACKER_BIN="$TARGET_DIR/release/quantum-attacker"

EXPORT_PREKEYS=true
case "$SCENARIO" in
    "1")  echo "[DEMO] S1: captura completa → descifrar todo" ;;
    "2a") echo "[DEMO] S2a: sin handshake → imposible derivar clave raíz" ;;
    "2b") echo "[DEMO] S2b: sin PreKeyBundle → DH4 incalculable, X3DH irreconstruible"
          EXPORT_PREKEYS=false ;;
    "2c") echo "[DEMO] S2c: sin giro asimétrico inicial de Bob → forward secrecy, éxito parcial" ;;
    "2d") echo "[DEMO] S2d: giro asimétrico intermedio ausente — forward secrecy verificada"
          REPLY_AFTER="1,2,3"
          MISSING_TURN=2 ;;
    *)    echo "Escenario desconocido: $SCENARIO. Usa: 1, 2a, 2b, 2c, 2d"; exit 1 ;;
esac

# Detectar si tshark tiene permisos
USE_PACKET_LOG=false
TSHARK_CHECK=$(timeout 2 tshark -i "$IFACE" -c 1 2>&1 || true)
if echo "$TSHARK_CHECK" | grep -q "Permission denied"; then
    USE_PACKET_LOG=true
    echo "[DEMO] AVISO: tshark sin permisos. Usando --packet-log (captura por aplicación)."
    echo "[DEMO]        Para usar tshark real: sudo setcap cap_net_raw,cap_net_admin=eip \$(which dumpcap)"
fi

# Start Bob
echo "[DEMO] Iniciando Bob (puerto $PORT)..."
BOB_FLAGS=(--role bob --port "$PORT" --quantum-export)
[[ "$EXPORT_PREKEYS" == "false" ]] && BOB_FLAGS+=(--no-export-prekeys)
[[ "$USE_PACKET_LOG" == "true" ]]  && BOB_FLAGS+=(--packet-log "$CAPTURE_FILE")
[[ "$SCENARIO" == "2c" ]]          && BOB_FLAGS+=(--reply-after "$MAX_MESSAGES")
[[ "$REPLY_AFTER" != "0" ]]        && BOB_FLAGS+=(--reply-after "$REPLY_AFTER")
"$SIGNAL_BIN" "${BOB_FLAGS[@]}" &
BOB_PID=$!
sleep 0.5

# Start tshark (S2a skips capture — attacker arrived too late)
if [[ "$SCENARIO" == "2a" ]]; then
    echo "[DEMO] S2a: el atacante llega tarde — no captura nada (captura vacía)"
    echo "[]" > "$CAPTURE_FILE"
elif [[ "$USE_PACKET_LOG" == "false" ]]; then
    echo "[DEMO] Iniciando captura de tráfico (tshark)..."
    tshark -q -i "$IFACE" -f "tcp port $PORT" -w "$PCAP_FILE" &
    TSHARK_PID=$!
    sleep 0.5
fi

# Start Alice
echo "[DEMO] Alice enviando mensajes..."
ALICE_FLAGS=(--role alice --peer-port "$PORT" --messages "$MESSAGES" --delay-ms "$DELAY_MS")
[[ "$SCENARIO" == "2c" ]] && ALICE_FLAGS+=(--reply-after "$MAX_MESSAGES")
[[ "$REPLY_AFTER" != "0" ]] && ALICE_FLAGS+=(--reply-after "$REPLY_AFTER")
"$SIGNAL_BIN" "${ALICE_FLAGS[@]}" &
ALICE_PID=$!

# Wait for Alice to finish
wait "$ALICE_PID" 2>/dev/null || true
sleep 1

# Stop tshark y exportar (solo si se usó tshark)
if [[ -n "$TSHARK_PID" ]]; then
    kill "$TSHARK_PID" 2>/dev/null || true
    wait "$TSHARK_PID" 2>/dev/null || true
    sleep 0.5
    echo "[DEMO] Exportando captura tshark a JSON..."
    tshark -r "$PCAP_FILE" -T json > "$CAPTURE_FILE" || true
fi

PKT_COUNT=$(python3 -c "
import json, sys
try:
    data = json.load(open('$CAPTURE_FILE'))
    print(len(data))
except Exception:
    print('?')
" 2>/dev/null)
echo "[DEMO] Paquetes Signal en captura: $PKT_COUNT"

# Run quantum-attacker
echo ""
echo "[DEMO] Lanzando quantum-attacker (escenario $SCENARIO)..."
echo "--------------------------------------------------------"

ATTACKER_FLAGS=(--capture "$CAPTURE_FILE" --quantum-material "$MATERIAL_FILE" --scenario "$SCENARIO")
[[ "$SCENARIO" == "2c" ]] && ATTACKER_FLAGS+=(--max-messages "$MAX_MESSAGES")
[[ "$SCENARIO" == "2d" ]] && ATTACKER_FLAGS+=(--missing-turn "$MISSING_TURN")

"$ATTACKER_BIN" "${ATTACKER_FLAGS[@]}"

echo "========================================================"
echo " Demo completada."
echo "========================================================"
