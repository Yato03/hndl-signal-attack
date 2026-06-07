use libsignal_protocol::*;
use rand::{CryptoRng, RngCore};

use crate::protocol::SignalPacket;

/// Participante Signal clásico (X3DH sin Kyber/PQXDH).
pub struct Participant {
    pub address: ProtocolAddress,
    pub store: InMemSignalProtocolStore,
    pub ik_pair: IdentityKeyPair,
    pub spk_pair: KeyPair,
    pub spk_sig: Box<[u8]>,
    pub opk_pair: KeyPair,
    pub registration_id: u32,
}

impl Participant {
    pub async fn new<R: RngCore + CryptoRng>(
        name: &str,
        csprng: &mut R,
    ) -> Result<Self, SignalProtocolError> {
        let ik_pair = IdentityKeyPair::generate(csprng);
        let registration_id: u32 = rand::random::<u16>() as u32;
        let mut store = InMemSignalProtocolStore::new(ik_pair, registration_id)?;

        let opk_pair = KeyPair::generate(csprng);
        store
            .save_pre_key(
                PreKeyId::from(1u32),
                &PreKeyRecord::new(PreKeyId::from(1u32), &opk_pair),
                None,
            )
            .await?;

        let spk_pair = KeyPair::generate(csprng);
        let spk_sig = ik_pair
            .private_key()
            .calculate_signature(&spk_pair.public_key.serialize(), csprng)?;
        store
            .save_signed_pre_key(
                SignedPreKeyId::from(1u32),
                &SignedPreKeyRecord::new(
                    SignedPreKeyId::from(1u32),
                    0u64,
                    &spk_pair,
                    &spk_sig,
                ),
                None,
            )
            .await?;

        Ok(Self {
            address: ProtocolAddress::new(name.to_owned(), DeviceId::from(1u32)),
            store,
            ik_pair,
            spk_pair,
            spk_sig,
            opk_pair,
            registration_id,
        })
    }

    pub fn to_quantum_material(
        &self,
        include_prekeys: bool,
    ) -> Result<crate::attack::quantum_break::QuantumMaterial, Box<dyn std::error::Error + Send + Sync>> {
        use crate::attack::quantum_break::QuantumMaterial;

        Ok(QuantumMaterial {
            ik_public: hex::encode(self.ik_pair.identity_key().public_key().serialize()),
            ik_private: hex::encode(self.ik_pair.private_key().serialize()),
            spk_public: if include_prekeys {
                Some(hex::encode(self.spk_pair.public_key.serialize()))
            } else {
                None
            },
            spk_private: if include_prekeys {
                Some(hex::encode(self.spk_pair.private_key.serialize()))
            } else {
                None
            },
            spk_sig: if include_prekeys {
                Some(hex::encode(&*self.spk_sig))
            } else {
                None
            },
            opk_public: if include_prekeys {
                Some(hex::encode(self.opk_pair.public_key.serialize()))
            } else {
                None
            },
            opk_private: if include_prekeys {
                Some(hex::encode(self.opk_pair.private_key.serialize()))
            } else {
                None
            },
            registration_id: self.registration_id,
        })
    }

    pub fn bundle_packet(&self) -> SignalPacket {
        SignalPacket::PreKeyBundle {
            registration_id: self.registration_id,
            device_id: 1,
            ik_public: hex::encode(self.ik_pair.identity_key().public_key().serialize()),
            spk_public: hex::encode(self.spk_pair.public_key.serialize()),
            spk_signature: hex::encode(&*self.spk_sig),
            opk_public: hex::encode(self.opk_pair.public_key.serialize()),
            opk_id: 1,
            spk_id: 1,
        }
    }
}
