use libsignal_protocol::PrivateKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct QuantumMaterial {
    /// IK public key of Bob (hex) — visible on the network
    pub ik_public: String,
    /// IK private key of Bob (hex) — result of quantum attack (Shor on Curve25519)
    pub ik_private: String,
    /// SPK public key (hex) — None if --no-export-prekeys
    pub spk_public: Option<String>,
    /// SPK private key (hex) — None if --no-export-prekeys
    pub spk_private: Option<String>,
    /// SPK signature with IK private (hex) — None if --no-export-prekeys
    pub spk_sig: Option<String>,
    /// OPK public key (hex) — None if --no-export-prekeys
    pub opk_public: Option<String>,
    /// OPK private key (hex) — None if --no-export-prekeys
    pub opk_private: Option<String>,
    /// KyberPreKeyRecord serialized (hex) — None if --no-export-prekeys
    pub kyber_record: Option<String>,
    pub registration_id: u32,
}

/// Simulates quantum break of ECDH (Shor's algorithm on Curve25519).
/// In a real attack, this would derive ik_private from ik_public by solving
/// the discrete logarithm problem on the elliptic curve. Here we use the
/// pre-computed result stored in QuantumMaterial.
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
        let mut rng = rand::rng();
        let ik_pair = IdentityKeyPair::generate(&mut rng);

        let material = QuantumMaterial {
            ik_public: hex::encode(ik_pair.identity_key().public_key().serialize()),
            ik_private: hex::encode(ik_pair.private_key().serialize()),
            spk_public: None,
            spk_private: None,
            spk_sig: None,
            opk_public: None,
            opk_private: None,
            kyber_record: None,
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
            kyber_record: None,
            registration_id: 42,
        };
        let json = serde_json::to_string(&material).unwrap();
        let back: QuantumMaterial = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ik_public, "aabb");
        assert_eq!(back.registration_id, 42);
        assert!(back.spk_public.is_none());
    }
}
