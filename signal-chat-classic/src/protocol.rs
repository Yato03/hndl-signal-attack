use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

/// Paquetes que viajan por la red entre Alice y Bob.
/// Versión clásica (X3DH sin PQXDH): sin Kyber pre key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SignalPacket {
    /// PreKeyBundle de Bob — datos públicos, cualquiera puede descargarlo.
    PreKeyBundle {
        registration_id: u32,
        device_id: u32,
        ik_public: String,       // hex — VISIBLE PARA EVE
        spk_public: String,      // hex — VISIBLE PARA EVE
        spk_signature: String,   // hex — VISIBLE PARA EVE
        opk_public: String,      // hex — VISIBLE PARA EVE
        opk_id: u32,
        spk_id: u32,
    },
    /// Primer mensaje de Alice → Bob (PreKeySignalMessage / X3DH + primer ratchet).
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
    pub fn to_framed(&self) -> Vec<u8> {
        let json = serde_json::to_vec(self).expect("serialización JSON falló");
        let len = json.len() as u32;
        let mut buf = len.to_be_bytes().to_vec();
        buf.extend(json);
        buf
    }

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
