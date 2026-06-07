# Plan de prueba — signal-chat

## Requisitos previos

### 1. Instalar `protoc` (Protocol Buffers compiler)

`libsignal` lo necesita internamente al compilar desde fuente.

**Opción A — winget (recomendado):**
```powershell
winget install Google.Protobuf
```

**Opción B — descarga manual:**
1. Ir a https://github.com/protocolbuffers/protobuf/releases
2. Descargar `protoc-XX.X-win64.zip`
3. Extraer y añadir la carpeta `bin/` al PATH del sistema

**Verificar instalación:**
```powershell
protoc --version
# Debe mostrar: libprotoc 3.x.x o superior
```

> Si usas WSL, instalar también dentro de WSL:
> ```bash
> sudo apt-get install -y protobuf-compiler
> ```

---

## Compilar el proyecto

Desde la carpeta `signal-chat/`:

```powershell
cargo build
```

La primera vez tarda varios minutos — descarga y compila `libsignal` completo desde GitHub.

**Resultado esperado:**
```
Compiling signal-chat v0.1.0
Finished `dev` profile [unoptimized + debuginfo] target(s)
```

---

## Ejecutar la prueba

Necesitas **dos terminales** abiertas en la carpeta `signal-chat/`.

### Terminal 1 — arrancar Bob

```powershell
cargo run -- --role bob --port 8081
```

Bob se queda escuchando:
```
[Bob] Escuchando en puerto 8081...
```

### Terminal 2 — arrancar Alice

```powershell
cargo run -- --role alice --peer-port 8081
```

Alice se conecta a Bob y envía los tres mensajes por defecto.

---

## Salida esperada

**Terminal Bob:**
```
[Bob] Escuchando en puerto 8081...
[Bob] Conexión de 127.0.0.1:XXXXX
[Bob] PreKeyBundle enviado
[Bob]   IK Bob  : 05abc123...
[Bob] FirstMessage recibido
[Bob]   IK Alice: 05def456...
[Bob]   EK Alice: 05ghi789...
[Bob] Descifrado: "Hola Bob! Este mensaje esta cifrado con Signal"
[Bob] Message de 'alice' (ratchet_key: 05jkl...)
[Bob] Descifrado: "Segundo mensaje secreto"
[Bob] Message de 'alice' (ratchet_key: 05mno...)
[Bob] Descifrado: "Tercer mensaje: el QC lo descifra todo"
[Bob] Conexión cerrada: ...
```

**Terminal Alice:**
```
[Alice] Conectada a Bob en puerto 8081
[Alice] PreKeyBundle de Bob recibido
[Alice]   IK Bob  : 05abc123...
[Alice] Sesión X3DH establecida con Bob
[Alice] Mensaje 1 (PreKey) enviado: "Hola Bob! Este mensaje esta cifrado con Signal"
[Alice]   EK Alice: 05ghi789...
[Alice] Mensaje 2 (Signal) enviado: "Segundo mensaje secreto"
[Alice] Mensaje 3 (Signal) enviado: "Tercer mensaje: el QC lo descifra todo"
[Alice] Conversación completada.
```

---

## Captura del tráfico con Wireshark (opcional)

Para verificar que los metadatos viajan en claro por la red:

1. Abrir **Wireshark** como Administrador
2. Seleccionar interfaz **Loopback (lo)** o **Npcap Loopback Adapter**
3. Filtro de captura: `tcp port 8081`
4. Iniciar captura → ejecutar Bob y Alice → detener captura
5. Click derecho en un paquete → *Follow → TCP Stream*

En el stream se verán los JSON con los campos `ik_public`, `alice_ek_public`, `ratchet_key`, etc. en texto legible — exactamente lo que un atacante cuántico necesitaría para el ataque Harvest Now Decrypt Later.

**Guardar captura:**
```
Archivo → Guardar como → captura.pcapng
```

Este `.pcapng` es el fichero de entrada que usará el binario `quantum-attacker`.

---

## Enviar mensajes personalizados

```powershell
cargo run -- --role alice --peer-port 8081 --messages "Mensaje uno,Mensaje dos,Mensaje tres"
```

Los mensajes van separados por coma. El primero siempre se envía como `PreKeySignalMessage` (X3DH), el resto como `SignalMessage` (Double Ratchet).
