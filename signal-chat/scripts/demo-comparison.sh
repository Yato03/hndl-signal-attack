#!/usr/bin/env bash
# scripts/demo-comparison.sh
# Comparación HNDL: Signal clásico (X3DH) vs Signal con PQXDH
# Ejecuta 3 bloques en secuencia y contrasta resultados.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_PQXDH="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_CLASSIC="$(cd "$REPO_PQXDH/../signal-chat-classic" && pwd)"
IFACE="${1:-lo}"

separator() {
    echo ""
    echo "════════════════════════════════════════════════════════════════"
    echo "  $1"
    echo "════════════════════════════════════════════════════════════════"
}

echo "════════════════════════════════════════════════════════════════"
echo "  DEMO COMPARATIVA: HNDL — X3DH Clásico vs PQXDH"
echo "  Interfaz de red: $IFACE"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "  Este demo ejecuta 3 escenarios en orden:"
echo ""
echo "  [1] signal-chat-classic  S1  — X3DH puro, sin Kyber"
echo "      Shor rompe IKb+SPKb+OPKb (Curve25519) → HNDL exitoso"
echo ""
echo "  [2] signal-chat          S1  — PQXDH activo, Kyber exportado"
echo "      Kyber disponible (simulando compromiso total) → HNDL exitoso"
echo ""
echo "  [3] signal-chat          S3  — PQXDH activo, Kyber NO disponible"
echo "      Shor solo rompe EC, Kyber resiste → HNDL FALLIDO"
echo ""
read -r -p "  Pulsa ENTER para comenzar..."

# ─── BLOQUE 1: signal-chat-classic S1 ──────────────────────────────────────
separator "BLOQUE 1/3 — Signal Clásico (X3DH sin PQXDH) — Escenario S1"
echo "[COMP] Ejecutando signal-chat-classic --scenario 1"
echo "[COMP] X3DH clásico: Shor rompe IKb+SPKb+OPKb → reconstruye SK → descifra todo"
echo ""
"$REPO_CLASSIC/scripts/demo.sh" --scenario 1 --iface "$IFACE"

echo ""
echo "  ✓ RESULTADO BLOQUE 1: HNDL exitoso contra Signal clásico (X3DH puro)."
echo "    Conclusión: Curve25519 es vulnerable a algoritmo de Shor."
read -r -p "  Pulsa ENTER para continuar..."

# ─── BLOQUE 2: signal-chat S1 (PQXDH con Kyber disponible) ─────────────────
separator "BLOQUE 2/3 — Signal PQXDH — Escenario S1 (Kyber exportado)"
echo "[COMP] Ejecutando signal-chat --scenario 1 (con Kyber en quantum_material)"
echo "[COMP] PQXDH activo: Kyber disponible porque se capturó/exportó el registro completo"
echo ""
"$REPO_PQXDH/scripts/demo.sh" --scenario 1 --iface "$IFACE"

echo ""
echo "  ✓ RESULTADO BLOQUE 2: HNDL exitoso — pero solo porque Kyber fue exportado."
echo "    El ataque requiere el registro Kyber completo, no solo las claves EC."
read -r -p "  Pulsa ENTER para continuar..."

# ─── BLOQUE 3: signal-chat S3 (PQXDH, Shor solo rompe EC) ──────────────────
separator "BLOQUE 3/3 — Signal PQXDH — Escenario S3 (Shor solo, sin Kyber)"
echo "[COMP] Ejecutando signal-chat --scenario 3 (solo claves EC en quantum_material)"
echo "[COMP] Shor rompe IKb+SPKb+OPKb pero NO puede romper Kyber1024 (ML-KEM, NIST PQC)"
echo ""
"$REPO_PQXDH/scripts/demo.sh" --scenario 3 --iface "$IFACE"

echo ""
echo "  ✓ RESULTADO BLOQUE 3: HNDL FALLIDO — PQXDH protege."
echo "    Kyber1024 (ML-KEM) es resistente a computación cuántica."

# ─── RESUMEN ────────────────────────────────────────────────────────────────
separator "RESUMEN COMPARATIVO"
echo ""
echo "  Escenario                        Resultado    Lección"
echo "  ──────────────────────────────────────────────────────────────"
echo "  Classic S1 (X3DH puro)           EXITOSO  ←  Curve25519 vulnerable a Shor"
echo "  PQXDH   S1 (Kyber disponible)    EXITOSO  ←  Compromiso total → descifra"
echo "  PQXDH   S3 (solo EC, no Kyber)   FALLIDO  ←  PQXDH resiste HNDL cuántico"
echo ""
echo "  Conclusión TFM:"
echo "  Signal pre-PQXDH es vulnerable a Harvest Now, Decrypt Later."
echo "  PQXDH (X3DH + Kyber1024) hace el ataque computacionalmente inviable"
echo "  siempre que el atacante no pueda también exfiltrar la clave Kyber privada."
echo ""
echo "════════════════════════════════════════════════════════════════"
