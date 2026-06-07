use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

/// Paquetes que viajan por la red entre Alice y Bob.
/// Cada campo visible es lo que un atacante (tshark) puede capturar en claro.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SignalPacket {
    /// PreKeyBundle de Bob — datos públicos, cualquiera puede descargarlo.
    /// El atacante cuántico lo necesita para rederivcar el SK del X3DH.
    PreKeyBundle {
        registration_id: u32,
        device_id: u32,
        ik_public: String,              // hex — VISIBLE PARA EVE
        spk_public: String,             // hex — VISIBLE PARA EVE
        spk_signature: String,          // hex — VISIBLE PARA EVE
        opk_public: String,             // hex — VISIBLE PARA EVE
        opk_id: u32,
        spk_id: u32,
        kyber_pre_key_id: u32,
        kyber_pre_key_public: String,   // hex — VISIBLE PARA EVE
        kyber_pre_key_signature: String, // hex — VISIBLE PARA EVE
    },
    /// Primer mensaje de Alice → Bob (PreKeySignalMessage / X3DH + primer ratchet).
    /// El header contiene las claves públicas de Alice que viajan en claro.
    FirstMessage {
        alice_ik_public: String,  // hex — VISIBLE PARA EVE (header X3DH)
        alice_ek_public: String,  // hex — VISIBLE PARA EVE (header X3DH)
        pre_key_id: u32,
        signed_pre_key_id: u32,
        ciphertext_hex: String,   // hex del PreKeySignalMessage serializado completo
    },
    /// Mensajes subsiguientes (SignalMessage / Double Ratchet).
    Message {
        sender: String,
        ratchet_key: String,    // hex — VISIBLE PARA EVE (header Double Ratchet)
        ciphertext_hex: String, // hex del SignalMessage serializado completo
    },
}

impl SignalPacket {
    /// Serializa a bytes con longitud prefijada (4 bytes big-endian + JSON payload).
    pub fn to_framed(&self) -> Vec<u8> {
        let json = serde_json::to_vec(self).expect("serialización JSON falló");
        let len = json.len() as u32;
        let mut buf = len.to_be_bytes().to_vec();
        buf.extend(json);
        buf
    }

    /// Lee un paquete de un stream TCP (longitud prefijada).
    pub async fn read_framed(
        stream: &mut tokio::net::TcpStream,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    }
}
