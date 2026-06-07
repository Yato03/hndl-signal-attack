# scripts/demo.ps1 — Demo Harvest Now, Decrypt Later (Windows PowerShell)
# Uso: .\scripts\demo.ps1 -Scenario 1
# Requiere: tshark instalado y en PATH (incluido con Wireshark)
param(
    [ValidateSet("1","2a","2b","2c")]
    [string]$Scenario = "1",
    [string]$Iface = "\Device\NPF_Loopback",
    [int]$Port = 8081,
    [int]$DelayMs = 1500,
    [int]$MaxMessages = 3
)

$ErrorActionPreference = "Stop"
$TempDir = Join-Path $env:TEMP "signal-demo-$(Get-Random)"
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

$CaptureFile = Join-Path $TempDir "signal_capture.json"
$PcapFile    = Join-Path $TempDir "signal_capture.pcapng"
$MaterialFile = "quantum_material.json"

$Messages = "Hola Bob cifrado con Signal,Segundo mensaje secreto,Tercero para el QC,Cuarto mensaje,Quinto mensaje"
$SignalBin   = ".\target\release\signal-chat.exe"
$AttackerBin = ".\target\release\quantum-attacker.exe"

function Cleanup {
    param($BobProc, $AliceProc, $TsharkProc)
    if ($BobProc -and -not $BobProc.HasExited)    { Stop-Process -Id $BobProc.Id    -Force -ErrorAction SilentlyContinue }
    if ($AliceProc -and -not $AliceProc.HasExited) { Stop-Process -Id $AliceProc.Id  -Force -ErrorAction SilentlyContinue }
    if ($TsharkProc -and -not $TsharkProc.HasExited) { Stop-Process -Id $TsharkProc.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
}

Write-Host "========================================================"
Write-Host " DEMO HNDL — Signal Protocol + Ataque Cuántico"
Write-Host " Escenario: $Scenario"
Write-Host "========================================================"

# Build
Write-Host "[DEMO] Compilando binarios..."
cargo build --bin signal-chat --bin quantum-attacker --release 2>$null
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$ExportPrekeys = $true
switch ($Scenario) {
    "1"  { Write-Host "[DEMO] S1: captura completa → descifrar todo" }
    "2a" { Write-Host "[DEMO] S2a: sin handshake → imposible derivar clave raíz" }
    "2b" { Write-Host "[DEMO] S2b: captura parcial → solo descifra mensajes capturados" }
    "2c" { Write-Host "[DEMO] S2c: sin OPK/SPK → X3DH incompleto"; $ExportPrekeys = $false }
}

# Start Bob
Write-Host "[DEMO] Iniciando Bob (puerto $Port)..."
$BobArgs = "--role bob --port $Port --quantum-export"
if (-not $ExportPrekeys) { $BobArgs += " --no-export-prekeys" }
$BobProc = Start-Process -FilePath $SignalBin -ArgumentList ($BobArgs -split ' ') -PassThru -NoNewWindow
Start-Sleep -Milliseconds 500

# Start tshark
Write-Host "[DEMO] Iniciando captura de tráfico..."
$TsharkArgs = @("-i", $Iface, "-f", "tcp port $Port", "-w", $PcapFile)
$TsharkProc = $null

if ($Scenario -eq "2a") {
    $HandshakeWait = [int]($DelayMs * 2 / 1000) + 2
    Write-Host "[DEMO] S2a: esperando ${HandshakeWait}s antes de capturar..."
    Start-Sleep -Seconds $HandshakeWait
}

$TsharkProc = Start-Process -FilePath "tshark" -ArgumentList $TsharkArgs -PassThru -NoNewWindow -RedirectStandardError $null
if ($Scenario -ne "2a") { Start-Sleep -Milliseconds 500 }

# Start Alice
Write-Host "[DEMO] Alice enviando mensajes..."
$AliceArgs = @("--role", "alice", "--peer-port", "$Port", "--messages", $Messages, "--delay-ms", "$DelayMs")
$AliceProc = Start-Process -FilePath $SignalBin -ArgumentList $AliceArgs -PassThru -NoNewWindow

# S2b: stop tshark after partial capture
if ($Scenario -eq "2b") {
    $PartialWait = [int](($MaxMessages + 1) * $DelayMs / 1000) + 2
    Write-Host "[DEMO] S2b: deteniendo tshark tras ~$MaxMessages mensajes (espera ${PartialWait}s)..."
    Start-Sleep -Seconds $PartialWait
    if ($TsharkProc -and -not $TsharkProc.HasExited) {
        Stop-Process -Id $TsharkProc.Id -Force -ErrorAction SilentlyContinue
    }
}

# Wait for Alice
$AliceProc.WaitForExit(30000) | Out-Null
Start-Sleep -Milliseconds 1000

# Stop tshark
if ($TsharkProc -and -not $TsharkProc.HasExited) {
    Stop-Process -Id $TsharkProc.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 500

# Export capture to JSON
Write-Host "[DEMO] Exportando captura a JSON..."
$tsharkOutput = & tshark -r $PcapFile -T json 2>$null
$tsharkOutput | Out-File -FilePath $CaptureFile -Encoding utf8

# Run quantum-attacker
Write-Host ""
Write-Host "[DEMO] Lanzando quantum-attacker (escenario $Scenario)..."
Write-Host "--------------------------------------------------------"

$AttackerArgs = @("--capture", $CaptureFile, "--quantum-material", $MaterialFile, "--scenario", $Scenario)
if ($Scenario -eq "2b") { $AttackerArgs += @("--max-messages", "$MaxMessages") }

& $AttackerBin @AttackerArgs

Write-Host "========================================================"
Write-Host " Demo completada."
Write-Host "========================================================"

Cleanup -BobProc $BobProc -AliceProc $AliceProc -TsharkProc $TsharkProc
