#!/usr/bin/env bash
# scripts/demo-all.sh
# Ejecuta todos los escenarios HNDL en orden usando el demo.sh raíz del workspace.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEMO_SH="$(cd "$SCRIPT_DIR/../.." && pwd)/demo.sh"
IFACE="${1:-lo}"

RESULTS=()

separator() {
    echo ""
    echo "════════════════════════════════════════════════════════════════"
    echo "  $1"
    echo "════════════════════════════════════════════════════════════════"
}

run_block() {
    local num="$1"
    local total="$2"
    local label="$3"
    local scenario="$4"
    local expected="$5"   # "exitoso" | "fallido" | "parcial"

    separator "BLOQUE $num/$total — $label"
    "$DEMO_SH" --scenario "$scenario" --iface "$IFACE"
    echo ""
    case "$expected" in
        "exitoso") echo "  ✓ Resultado esperado: HNDL EXITOSO" ;;
        "parcial") echo "  ~ Resultado esperado: HNDL PARCIAL (éxito limitado)" ;;
        "fallido") echo "  ✗ Resultado esperado: HNDL FALLIDO (protección activa)" ;;
    esac
    RESULTS+=("$num|$label|$expected")
    read -r -p "  Pulsa ENTER para continuar..."
}

# ─── Intro ───────────────────────────────────────────────────────────────────
echo "════════════════════════════════════════════════════════════════"
echo "  DEMO COMPLETA: Harvest Now, Decrypt Later — Todos los escenarios"
echo "  Interfaz de red: $IFACE"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "  X3DH CLÁSICO (sin PQXDH) — signal-chat-classic"
echo "  ─────────────────────────────────────────────────────────"
echo "  [1] S1  — Captura completa              → HNDL EXITOSO"
echo "  [2] S2a — Sin FirstMessage              → HNDL FALLIDO"
echo "  [3] S2b — Sin PreKeyBundle capturado    → HNDL FALLIDO"
echo "  [4] S2c — Sin giro asimétrico inicial   → HNDL PARCIAL"
echo "  [5] S2d — Giro asimétrico intermedio    → HNDL PARCIAL"
echo ""
echo "  PQXDH (X3DH + Kyber1024) — signal-chat"
echo "  ─────────────────────────────────────────────────────────"
echo "  [6] S3  — Shor rompe EC, Kyber resiste  → HNDL FALLIDO"
echo ""
read -r -p "  Pulsa ENTER para comenzar..."

# ─── Bloque 1: S1 ────────────────────────────────────────────────────────────
run_block 1 6 "X3DH — S1: Captura completa" "1" "exitoso"

# ─── Bloque 2: S2a ───────────────────────────────────────────────────────────
run_block 2 6 "X3DH — S2a: Sin FirstMessage (atacante llegó tarde)" "2a" "fallido"

# ─── Bloque 3: S2b ───────────────────────────────────────────────────────────
run_block 3 6 "X3DH — S2b: Sin PreKeyBundle capturado (OPKb desconocida)" "2b" "fallido"

# ─── Bloque 4: S2c ───────────────────────────────────────────────────────────
run_block 4 6 "X3DH — S2c: Sin giro asimétrico inicial de Bob" "2c" "parcial"

# ─── Bloque 5: S2d ───────────────────────────────────────────────────────────
run_block 5 6 "X3DH — S2d: Giro asimétrico intermedio ausente" "2d" "parcial"

# ─── Bloque 6: S3 ────────────────────────────────────────────────────────────
separator "BLOQUE 6/6 — PQXDH — S3: Shor rompe EC, Kyber resiste"
"$DEMO_SH" --scenario 3 --iface "$IFACE"
echo ""
echo "  ✗ Resultado esperado: HNDL FALLIDO — PQXDH protege"
RESULTS+=("6|PQXDH — S3: Kyber resiste a Shor|fallido")

# ─── Resumen ─────────────────────────────────────────────────────────────────
separator "RESUMEN — Todos los escenarios"
echo ""
printf "  %-5s %-50s %s\n" "Nº" "Escenario" "Resultado"
echo "  ──────────────────────────────────────────────────────────────────"
for entry in "${RESULTS[@]}"; do
    IFS='|' read -r num label expected <<< "$entry"
    case "$expected" in
        "exitoso") printf "  %-5s %-50s %s\n" "[$num]" "$label" "EXITOSO ✓" ;;
        "parcial") printf "  %-5s %-50s %s\n" "[$num]" "$label" "PARCIAL ~" ;;
        "fallido") printf "  %-5s %-50s %s\n" "[$num]" "$label" "FALLIDO ✗" ;;
    esac
done
echo ""
echo "  Conclusión TFM:"
echo "  · X3DH clásico (Curve25519) es completamente vulnerable a Shor."
echo "  · La captura parcial (S2c/S2d) limita el daño gracias al Double Ratchet."
echo "  · PQXDH blinda el protocolo: sin la clave Kyber privada el ataque"
echo "    HNDL es computacionalmente inviable aunque haya QC disponible."
echo ""
echo "════════════════════════════════════════════════════════════════"
