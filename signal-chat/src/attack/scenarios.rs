use crate::attack::attacker_store::build_attacker_store;
use crate::attack::quantum_break::QuantumMaterial;
use crate::protocol::SignalPacket;
use libsignal_protocol::*;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// S3: IKb + SPKb + OPKb privadas disponibles (--no-export-kyber).
/// Shor recuperó todas las claves EC del bundle, pero Kyber1024 es resistente a Shor.
/// Falla en la decapsulación KEM — PQXDH neutraliza HNDL incluso con todo EC comprometido.
pub async fn scenario_3(packets: &[SignalPacket], material: &QuantumMaterial) -> Result<()> {
    println!("\n=== ESCENARIO 3: EC completo (Shor), sin Kyber — fallo en KEM ===");

    if material.spk_private.is_none() {
        println!("[QC] Advertencia: el material NO contiene SPK/OPK.");
        println!("[QC]   Para S3 usa --no-export-kyber (sin --no-export-prekeys).");
        return Ok(());
    }
    if material.kyber_record.is_some() {
        println!("[QC] Advertencia: el material SÍ contiene clave Kyber.");
        println!("[QC]   Para S3 usa --no-export-kyber.");
        return Ok(());
    }

    println!("[QC] Material disponible tras Shor sobre todas las claves EC del bundle:");
    println!("[QC]   IKb  privada: {}... (Shor sobre Curve25519)", &material.ik_private[..16]);
    if let Some(spk) = &material.spk_private {
        println!("[QC]   SPKb privada: {}... (Shor sobre Curve25519)", &spk[..16]);
    }
    if let Some(opk) = &material.opk_private {
        println!("[QC]   OPKb privada: {}... (Shor sobre Curve25519)", &opk[..16]);
    }
    println!("[QC]   Kyber1024 privada: NO DISPONIBLE (resistente a algoritmo de Shor)");

    let mut store = build_attacker_store(material).await?;
    let mut csprng = rand::rng();
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::new(1).unwrap());
    let bob_address = ProtocolAddress::new("bob".to_owned(), DeviceId::new(1).unwrap());

    for pkt in packets {
        if let SignalPacket::FirstMessage { ciphertext_hex, .. } = pkt {
            println!("[QC] FirstMessage capturado.");
            println!("[QC] Ejecutando X3DH con claves EC recuperadas por Shor:");
            println!("[QC]   DH1 = ECDH(IKa,  SPKb) ✓  SPKb privada disponible");
            println!("[QC]   DH2 = ECDH(EKa,  IKb)  ✓  IKb  privada disponible");
            println!("[QC]   DH3 = ECDH(EKa,  SPKb) ✓  SPKb privada disponible");
            println!("[QC]   DH4 = ECDH(EKa,  OPKb) ✓  OPKb privada disponible");
            println!("[QC]   KEM = Decap(Kyber_ct, Kyber_priv) ✗  Kyber privada AUSENTE");

            let bytes = hex::decode(ciphertext_hex)?;
            let prekey_msg = PreKeySignalMessage::try_from(bytes.as_slice())?;

            let result = message_decrypt_prekey(
                &prekey_msg,
                &alice_address,
                &bob_address,
                &mut store.session_store,
                &mut store.identity_store,
                &mut store.pre_key_store,
                &store.signed_pre_key_store,
                &mut store.kyber_pre_key_store,
                &mut csprng,
            )
            .await;

            match result {
                Ok(_) => {
                    println!("[QC] ERROR INESPERADO: descifrado exitoso sin clave Kyber.");
                }
                Err(e) => {
                    println!("\n[QC] FALLO en la decapsulación KEM — {}", e);
                    println!("[QC] Las cuatro componentes EC del X3DH están disponibles (Shor),");
                    println!("[QC] pero la decapsulación Kyber requiere Kyber_priv.");
                    println!("[QC] Sin ella, SS (secreto post-cuántico) es incalculable.");
                    println!("[QC] SK = KDF(DH1 || DH2 || DH3 || DH4 || KEM) → bloqueado en KEM.");
                    println!("\n[QC] RESULTADO S3: 0 mensajes descifrados. Ataque FALLIDO.");
                    println!("[QC] LECCIÓN: PQXDH exige romper Kyber1024 (ML-KEM, NIST PQC).");
                    println!("[QC]          Shor rompe todo EC del bundle, pero Kyber es resistente.");
                    println!("[QC]          Comprometer las claves EC no es suficiente con PQXDH.");
                }
            }
            return Ok(());
        }
    }

    println!("[QC] No se encontró FirstMessage en la captura.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::participant::Participant;

    #[tokio::test]
    async fn test_scenario_3_requires_no_kyber_in_material() {
        let mut rng = rand::rng();
        let bob = Participant::new("bob", &mut rng).await.unwrap();
        // kyber present → early-return Ok (wrong material for S3)
        let material = bob.to_quantum_material(true, true).unwrap();
        assert!(material.kyber_record.is_some());
        let packets = vec![];
        let result = scenario_3(&packets, &material).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_scenario_3_without_kyber_returns_ok_on_empty_packets() {
        let mut rng = rand::rng();
        let bob = Participant::new("bob", &mut rng).await.unwrap();
        // correct S3 material: prekeys present, kyber absent → proceeds, empty packets → Ok
        let material = bob.to_quantum_material(true, false).unwrap();
        assert!(material.kyber_record.is_none());
        assert!(material.spk_private.is_some());
        let packets = vec![];
        let result = scenario_3(&packets, &material).await;
        assert!(result.is_ok());
    }
}
