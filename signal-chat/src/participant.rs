use libsignal_protocol::*;
use rand::{CryptoRng, RngCore};

use crate::protocol::SignalPacket;

/// Representa a un participante de Signal con su store completo y pares de claves.
pub struct Participant {
    pub address: ProtocolAddress,
    pub store: InMemSignalProtocolStore,
    /// Par de claves de identidad (IK). La privada la "recupera" el atacante cuántico.
    pub ik_pair: IdentityKeyPair,
    /// Par de claves signed prekey (SPK).
    pub spk_pair: KeyPair,
    /// Firma de Bob sobre su SPK con su IK privada.
    pub spk_sig: Box<[u8]>,
    /// Par de claves one-time prekey (OPK).
    pub opk_pair: KeyPair,
    pub registration_id: u32,
    /// Kyber pre key record (post-quantum).
    pub kyber_record: KyberPreKeyRecord,
}

impl Participant {
    /// Genera una identidad completa: IK, SPK firmado, OPK y Kyber pre key.
    pub async fn new<R: RngCore + CryptoRng>(
        name: &str,
        csprng: &mut R,
    ) -> Result<Self, SignalProtocolError> {
        let ik_pair = IdentityKeyPair::generate(csprng);
        let registration_id: u32 = rand::random::<u16>() as u32;
        let mut store = InMemSignalProtocolStore::new(ik_pair, registration_id)?;

        // One-time prekey (OPK)
        let opk_pair = KeyPair::generate(csprng);
        store
            .save_pre_key(
                PreKeyId::from(1u32),
                &PreKeyRecord::new(PreKeyId::from(1u32), &opk_pair),
            )
            .await?;

        // Signed prekey (SPK): firmado con la IK privada
        let spk_pair = KeyPair::generate(csprng);
        let spk_sig = ik_pair
            .private_key()
            .calculate_signature(&spk_pair.public_key.serialize(), csprng)?;
        store
            .save_signed_pre_key(
                SignedPreKeyId::from(1u32),
                &SignedPreKeyRecord::new(
                    SignedPreKeyId::from(1u32),
                    Timestamp::from_epoch_millis(0),
                    &spk_pair,
                    &spk_sig,
                ),
            )
            .await?;

        // Kyber pre key (post-quantum)
        let kyber_record = KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            KyberPreKeyId::from(1u32),
            ik_pair.private_key(),
        )?;
        store
            .save_kyber_pre_key(KyberPreKeyId::from(1u32), &kyber_record)
            .await?;

        Ok(Self {
            address: ProtocolAddress::new(name.to_owned(), DeviceId::new(1).unwrap()),
            store,
            ik_pair,
            spk_pair,
            spk_sig,
            opk_pair,
            registration_id,
            kyber_record,
        })
    }

    /// Exporta el material criptográfico de Bob para el ataque cuántico simulado.
    pub fn to_quantum_material(
        &self,
        include_prekeys: bool,
        include_kyber: bool,
    ) -> Result<crate::attack::quantum_break::QuantumMaterial, Box<dyn std::error::Error + Send + Sync>> {
        use crate::attack::quantum_break::QuantumMaterial;

        let kyber_bytes = if include_prekeys && include_kyber {
            Some(hex::encode(self.kyber_record.serialize()?))
        } else {
            None
        };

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
            kyber_record: kyber_bytes,
            registration_id: self.registration_id,
        })
    }

    /// Construye el paquete PreKeyBundle para enviarlo por la red.
    /// Todos los campos son públicos — visibles para cualquier observador de red.
    pub fn bundle_packet(&self) -> SignalPacket {
        let kyber_pub = self.kyber_record.public_key().expect("kyber public key");
        let kyber_sig = self.kyber_record.signature().expect("kyber signature");
        SignalPacket::PreKeyBundle {
            registration_id: self.registration_id,
            device_id: 1,
            ik_public: hex::encode(self.ik_pair.identity_key().public_key().serialize()),
            spk_public: hex::encode(self.spk_pair.public_key.serialize()),
            spk_signature: hex::encode(&*self.spk_sig),
            opk_public: hex::encode(self.opk_pair.public_key.serialize()),
            opk_id: 1,
            spk_id: 1,
            kyber_pre_key_id: 1,
            kyber_pre_key_public: hex::encode(&*kyber_pub.serialize()),
            kyber_pre_key_signature: hex::encode(&kyber_sig),
        }
    }
}
