use crate::attack::quantum_break::QuantumMaterial;
use libsignal_protocol::*;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Reconstruye el InMemSignalProtocolStore de Bob a partir del material cuántico recuperado.
/// El atacante usa este store para llamar a message_decrypt_prekey / message_decrypt_signal
/// exactamente como lo haría Bob — pero con las claves recuperadas por computación cuántica.
pub async fn build_attacker_store(material: &QuantumMaterial) -> Result<InMemSignalProtocolStore> {
    // 1. Reconstruir Identity Key Pair
    let ik_priv_bytes = hex::decode(&material.ik_private)?;
    let ik_pub_bytes = hex::decode(&material.ik_public)?;
    let ik_priv = PrivateKey::deserialize(&ik_priv_bytes)?;
    let ik_pub = PublicKey::deserialize(&ik_pub_bytes)?;
    let identity_key = IdentityKey::new(ik_pub);
    let ik_pair = IdentityKeyPair::new(identity_key, ik_priv);

    let mut store = InMemSignalProtocolStore::new(ik_pair, material.registration_id)?;

    // 2. Reconstruir Signed Pre Key (SPK) si está disponible
    if let (Some(spk_pub_hex), Some(spk_priv_hex), Some(spk_sig_hex)) = (
        &material.spk_public,
        &material.spk_private,
        &material.spk_sig,
    ) {
        let spk_pub = PublicKey::deserialize(&hex::decode(spk_pub_hex)?)?;
        let spk_priv = PrivateKey::deserialize(&hex::decode(spk_priv_hex)?)?;
        let spk_pair = KeyPair::new(spk_pub, spk_priv);
        let spk_sig = hex::decode(spk_sig_hex)?;

        // API vieja: SignedPreKeyRecord::new toma u64 directamente (no Timestamp)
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
    }

    // 3. Reconstruir One-Time Pre Key (OPK) si está disponible
    if let (Some(opk_pub_hex), Some(opk_priv_hex)) =
        (&material.opk_public, &material.opk_private)
    {
        let opk_pub = PublicKey::deserialize(&hex::decode(opk_pub_hex)?)?;
        let opk_priv = PrivateKey::deserialize(&hex::decode(opk_priv_hex)?)?;
        let opk_pair = KeyPair::new(opk_pub, opk_priv);

        store
            .save_pre_key(
                PreKeyId::from(1u32),
                &PreKeyRecord::new(PreKeyId::from(1u32), &opk_pair),
                None,
            )
            .await?;
    }

    // Sin Kyber: X3DH clásico no tiene KyberPreKeyStore

    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::participant::Participant;

    async fn make_material(include_prekeys: bool) -> QuantumMaterial {
        let mut rng = rand::thread_rng();
        let bob = Participant::new("bob", &mut rng).await.unwrap();
        bob.to_quantum_material(include_prekeys).unwrap()
    }

    #[tokio::test]
    async fn test_build_store_has_correct_identity_key() {
        let material = make_material(true).await;
        let store = build_attacker_store(&material).await.unwrap();

        let stored_ik = store.get_identity_key_pair(None).await.unwrap();
        assert_eq!(
            stored_ik.identity_key().public_key().serialize().as_ref(),
            hex::decode(&material.ik_public).unwrap().as_slice()
        );
    }

    #[tokio::test]
    async fn test_build_store_with_prekeys_has_signed_prekey() {
        let material = make_material(true).await;
        let store = build_attacker_store(&material).await.unwrap();

        let spk = store
            .get_signed_pre_key(SignedPreKeyId::from(1u32), None)
            .await
            .unwrap();
        assert_eq!(
            spk.public_key().unwrap().serialize().as_ref(),
            hex::decode(material.spk_public.unwrap()).unwrap().as_slice()
        );
    }

    #[tokio::test]
    async fn test_build_store_without_prekeys_has_no_signed_prekey() {
        let material = make_material(false).await;
        let store = build_attacker_store(&material).await.unwrap();

        let result = store.get_signed_pre_key(SignedPreKeyId::from(1u32), None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_build_store_without_prekeys_has_correct_identity() {
        let material = make_material(false).await;
        let store = build_attacker_store(&material).await.unwrap();

        let stored_ik = store.get_identity_key_pair(None).await.unwrap();
        assert_eq!(
            stored_ik.identity_key().public_key().serialize().as_ref(),
            hex::decode(&material.ik_public).unwrap().as_slice()
        );
    }
}
