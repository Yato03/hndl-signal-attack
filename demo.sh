#!/usr/bin/env bash
# demo.sh — Demo Harvest Now, Decrypt Later
# Punto de entrada unificado. El escenario determina el protocolo automáticamente.
#
# Uso:
#   ./demo.sh --scenario 1
#   ./demo.sh --scenario 2d --iface lo
#   ./demo.sh --scenario 3
#
# S1, S2a, S2b, S2c, S2d → X3DH clásico (signal-chat-classic)
# S3                      → PQXDH (X3DH + Kyber1024)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SCENARIO=""
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --scenario) SCENARIO="$2"; shift 2 ;;
        *)          EXTRA_ARGS+=("$1"); shift ;;
    esac
done

if [[ -z "$SCENARIO" ]]; then
    echo "ERROR: --scenario es obligatorio."
    echo ""
    echo "  S1  — Captura completa             → X3DH clásico"
    echo "  S2a — Sin FirstMessage             → X3DH clásico"
    echo "  S2b — Sin PreKeyBundle             → X3DH clásico"
    echo "  S2c — Sin giro asimétrico inicial  → X3DH clásico"
    echo "  S2d — Giro intermedio ausente      → X3DH clásico"
    echo "  S3  — PQXDH: Kyber resiste a Shor → PQXDH"
    echo ""
    echo "Uso: ./demo.sh --scenario [1|2a|2b|2c|2d|3] [--iface IFACE]"
    exit 1
fi

case "$SCENARIO" in
    "1"|"2a"|"2b"|"2c"|"2d")
        echo "========================================================"
        echo " Protocolo : X3DH clásico (sin PQXDH / sin Kyber)"
        echo " Escenario : S$( echo "$SCENARIO" | tr '[:lower:]' '[:upper:]' )"
        echo "========================================================"
        exec "$SCRIPT_DIR/signal-chat-classic/scripts/demo.sh" \
            --scenario "$SCENARIO" "${EXTRA_ARGS[@]}"
        ;;
    "3")
        echo "========================================================"
        echo " Protocolo : PQXDH (X3DH + Kyber1024)"
        echo " Escenario : S3"
        echo "========================================================"
        exec "$SCRIPT_DIR/signal-chat/scripts/demo.sh" \
            --scenario "$SCENARIO" "${EXTRA_ARGS[@]}"
        ;;
    *)
        echo "ERROR: escenario '$SCENARIO' desconocido."
        echo "  Válidos: 1 | 2a | 2b | 2c | 2d | 3"
        exit 1
        ;;
esac
