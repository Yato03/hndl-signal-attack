use libsignal_protocol::PrivateKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct QuantumMaterial {
    /// IK public key de Bob (hex) — visible en la red
    pub ik_public: String,
    /// IK private key de Bob (hex) — resultado del ataque cuántico (Shor sobre Curve25519)
    pub ik_private: String,
    /// SPK public key (hex) — None si --no-export-prekeys
    pub spk_public: Option<String>,
    /// SPK private key (hex) — None si --no-export-prekeys
    pub spk_private: Option<String>,
    /// Firma SPK con IK privada (hex) — None si --no-export-prekeys
    pub spk_sig: Option<String>,
    /// OPK public key (hex) — None si --no-export-prekeys
    pub opk_public: Option<String>,
    /// OPK private key (hex) — None si --no-export-prekeys
    pub opk_private: Option<String>,
    pub registration_id: u32,
    // Sin kyber_record: X3DH clásico no usa Kyber
}

/// Simula el ataque cuántico (Shor sobre Curve25519).
/// En un ataque real, derivaría ik_private de ik_public resolviendo el ECDLP.
/// Aquí usamos el resultado pre-calculado almacenado en QuantumMaterial.
pub fn quantum_break_ecdh(
    material: &QuantumMaterial,
) -> Result<PrivateKey, Box<dyn std::error::Error + Send + Sync>> {
    let bytes = hex::decode(&material.ik_private)?;
    let key = PrivateKey::deserialize(&bytes)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::IdentityKeyPair;

    #[test]
    fn test_quantum_break_recovers_ik_private_key() {
        let mut rng = rand::thread_rng();
        let ik_pair = IdentityKeyPair::generate(&mut rng);

        let material = QuantumMaterial {
            ik_public: hex::encode(ik_pair.identity_key().public_key().serialize()),
            ik_private: hex::encode(ik_pair.private_key().serialize()),
            spk_public: None,
            spk_private: None,
            spk_sig: None,
            opk_public: None,
            opk_private: None,
            registration_id: 1,
        };

        let recovered = quantum_break_ecdh(&material).unwrap();
        assert_eq!(recovered.serialize(), ik_pair.private_key().serialize());
    }

    #[test]
    fn test_quantum_material_roundtrip_json() {
        let material = QuantumMaterial {
            ik_public: "aabb".to_string(),
            ik_private: "ccdd".to_string(),
            spk_public: None,
            spk_private: None,
            spk_sig: None,
            opk_public: None,
            opk_private: None,
            registration_id: 42,
        };
        let json = serde_json::to_string(&material).unwrap();
        let back: QuantumMaterial = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ik_public, "aabb");
        assert_eq!(back.registration_id, 42);
        assert!(back.spk_public.is_none());
    }
}
