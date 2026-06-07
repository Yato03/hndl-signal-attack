#!/usr/bin/env bash
# scripts/demo.sh — Demo PQXDH (X3DH + Kyber1024)
# Solo acepta S3. Para S1-S2d usa el demo.sh raíz del workspace.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

SCENARIO="3"
IFACE="lo"
PORT=8081
DELAY_MS=1500

while [[ $# -gt 0 ]]; do
    case "$1" in
        --scenario) SCENARIO="$2"; shift 2 ;;
        --iface)    IFACE="$2";    shift 2 ;;
        --port)     PORT="$2";     shift 2 ;;
        *) echo "Argumento desconocido: $1"; exit 1 ;;
    esac
done

if [[ "$SCENARIO" != "3" ]]; then
    echo "ERROR: este script solo ejecuta S3 (PQXDH)."
    echo "  S1-S2d pertenecen a X3DH clásico — usa el demo.sh raíz del workspace."
    exit 1
fi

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
echo " DEMO HNDL — PQXDH (X3DH + Kyber1024)"
echo " Escenario: S3 — Shor rompe EC pero no Kyber"
echo "========================================================"

echo "[DEMO] Compilando binarios PQXDH..."
cargo build --bin signal-chat --bin quantum-attacker --release
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c "import json,sys; print(json.load(sys.stdin)['target_directory'])")"
SIGNAL_BIN="$TARGET_DIR/release/signal-chat"
ATTACKER_BIN="$TARGET_DIR/release/quantum-attacker"

# S3: prekeys exportadas, Kyber NO exportado (Shor rompe EC pero no puede con Kyber)
echo "[DEMO] S3: Shor rompe EC pero no Kyber → PQXDH protege"

USE_PACKET_LOG=false
TSHARK_CHECK=$(timeout 2 tshark -i "$IFACE" -c 1 2>&1 || true)
if echo "$TSHARK_CHECK" | grep -q "Permission denied"; then
    USE_PACKET_LOG=true
    echo "[DEMO] AVISO: tshark sin permisos. Usando --packet-log (captura por aplicación)."
    echo "[DEMO]        Para usar tshark real: sudo setcap cap_net_raw,cap_net_admin=eip \$(which dumpcap)"
fi

echo "[DEMO] Iniciando Bob (puerto $PORT)..."
BOB_FLAGS=(--role bob --port "$PORT" --quantum-export --no-export-kyber)
[[ "$USE_PACKET_LOG" == "true" ]] && BOB_FLAGS+=(--packet-log "$CAPTURE_FILE")
"$SIGNAL_BIN" "${BOB_FLAGS[@]}" &
BOB_PID=$!
sleep 0.5

if [[ "$USE_PACKET_LOG" == "false" ]]; then
    echo "[DEMO] Iniciando captura de tráfico (tshark)..."
    tshark -q -i "$IFACE" -f "tcp port $PORT" -w "$PCAP_FILE" &
    TSHARK_PID=$!
    sleep 0.5
fi

echo "[DEMO] Alice enviando mensajes..."
ALICE_FLAGS=(--role alice --peer-port "$PORT" --messages "$MESSAGES" --delay-ms "$DELAY_MS")
"$SIGNAL_BIN" "${ALICE_FLAGS[@]}" &
ALICE_PID=$!

wait "$ALICE_PID" 2>/dev/null || true
sleep 1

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

echo ""
echo "[DEMO] Lanzando quantum-attacker (S3)..."
echo "--------------------------------------------------------"
"$ATTACKER_BIN" --capture "$CAPTURE_FILE" --quantum-material "$MATERIAL_FILE" --scenario 3

echo "========================================================"
echo " Demo completada."
echo "========================================================"
