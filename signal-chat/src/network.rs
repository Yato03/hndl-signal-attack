use std::time::SystemTime;

use libsignal_protocol::*;
use tokio::io::AsyncWriteExt;

use crate::participant::Participant;
use crate::protocol::SignalPacket;

// ─── ALICE ──────────────────────────────────────────────────────────────────

pub async fn run_alice(
    peer_port: u16,
    messages: &str,
    delay_ms: u64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut csprng = rand::rng();
    let mut alice = Participant::new("alice", &mut csprng).await?;

    let mut stream =
        tokio::net::TcpStream::connect(format!("127.0.0.1:{}", peer_port)).await?;
    println!("[Alice] Conectada a Bob en puerto {}", peer_port);

    // 1. Recibir PreKeyBundle de Bob (datos públicos — tshark los ve)
    let bundle_pkt = SignalPacket::read_framed(&mut stream).await?;
    let bob_bundle = parse_prekey_bundle(&bundle_pkt)?;
    let bob_address = ProtocolAddress::new("bob".to_owned(), DeviceId::new(1).unwrap());
    println!("[Alice] PreKeyBundle de Bob recibido");
    println!("[Alice]   IK Bob  : {}", extract_ik_hex(&bundle_pkt));

    // 2. X3DH + PQXDH: procesar bundle → establece sesión
    process_prekey_bundle(
        &bob_address,
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        &bob_bundle,
        SystemTime::now(),
        &mut csprng,
    )
    .await?;
    println!("[Alice] Sesión X3DH/PQXDH establecida con Bob");

    // 3. Cifrar y enviar mensajes
    let msgs: Vec<&str> = messages.split(',').collect();
    for (i, msg) in msgs.iter().enumerate() {
        let plaintext = msg.as_bytes();
        let ct = message_encrypt(
            plaintext,
            &bob_address,
            &alice.address,
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            SystemTime::now(),
            &mut csprng,
        )
        .await?;

        let ct_bytes = ct.serialize().to_vec();
        let pkt = match ct {
            CiphertextMessage::PreKeySignalMessage(ref pkm) => {
                let pkt = SignalPacket::FirstMessage {
                    alice_ik_public: hex::encode(
                        alice.ik_pair.identity_key().public_key().serialize(),
                    ),
                    alice_ek_public: hex::encode(pkm.base_key().serialize()),
                    pre_key_id: pkm.pre_key_id().map(u32::from).unwrap_or(0),
                    signed_pre_key_id: u32::from(pkm.signed_pre_key_id()),
                    ciphertext_hex: hex::encode(&ct_bytes),
                };
                println!("[Alice] Mensaje {} (PreKey) enviado: \"{}\"", i + 1, msg);
                println!("[Alice]   EK Alice: {}", hex::encode(pkm.base_key().serialize()));
                pkt
            }
            CiphertextMessage::SignalMessage(ref sm) => {
                let pkt = SignalPacket::Message {
                    sender: "alice".to_string(),
                    ratchet_key: hex::encode(sm.sender_ratchet_key().serialize()),
                    ciphertext_hex: hex::encode(&ct_bytes),
                };
                println!("[Alice] Mensaje {} (Signal/Ratchet) enviado: \"{}\"", i + 1, msg);
                pkt
            }
            _ => return Err("Tipo de mensaje inesperado".into()),
        };

        stream.write_all(&pkt.to_framed()).await?;

        if delay_ms > 0 {
            tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
        }
    }

    println!("[Alice] Conversación completada.");
    Ok(())
}

// ─── BOB ────────────────────────────────────────────────────────────────────

fn write_packet_log(path: &str, packets: &[SignalPacket]) {
    if let Ok(json) = serde_json::to_string_pretty(packets) {
        let _ = std::fs::write(path, json);
    }
}

pub async fn run_bob(
    port: u16,
    quantum_export: bool,
    no_export_kyber: bool,
    packet_log: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut csprng = rand::rng();
    let mut bob = Participant::new("bob", &mut csprng).await?;
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::new(1).unwrap());

    if quantum_export {
        let material = bob.to_quantum_material(true, !no_export_kyber)?;
        let json = serde_json::to_string_pretty(&material)?;
        std::fs::write("quantum_material.json", &json)?;
        println!(
            "[Bob] quantum_material.json written (kyber: {})",
            !no_export_kyber
        );
    }

    let listener =
        tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
    println!("[Bob] Escuchando en puerto {}...", port);

    let (mut stream, addr) = listener.accept().await?;
    println!("[Bob] Conexión de {}", addr);

    // 1. Enviar PreKeyBundle a Alice
    let bundle_pkt = bob.bundle_packet();
    stream.write_all(&bundle_pkt.to_framed()).await?;
    println!(
        "[Bob] PreKeyBundle enviado — IK: {}",
        hex::encode(bob.ik_pair.identity_key().public_key().serialize())
    );

    let mut logged: Vec<SignalPacket> = Vec::new();
    if let Some(ref log_path) = packet_log {
        logged.push(bundle_pkt);
        write_packet_log(log_path, &logged);
    }

    // 2. Recibir y descifrar mensajes de Alice
    loop {
        let pkt = match SignalPacket::read_framed(&mut stream).await {
            Ok(p) => p,
            Err(e) => {
                println!("[Bob] Conexión cerrada: {}", e);
                break;
            }
        };

        if let Some(ref log_path) = packet_log {
            logged.push(pkt.clone());
            write_packet_log(log_path, &logged);
        }

        match pkt {
            SignalPacket::FirstMessage {
                ref alice_ik_public,
                ref alice_ek_public,
                ref ciphertext_hex,
                ..
            } => {
                println!("[Bob] FirstMessage recibido");
                println!("[Bob]   IK Alice: {}", alice_ik_public);
                println!("[Bob]   EK Alice: {}", alice_ek_public);

                let bytes = hex::decode(ciphertext_hex)?;
                let prekey_msg = PreKeySignalMessage::try_from(bytes.as_slice())?;
                let plain = message_decrypt_prekey(
                    &prekey_msg,
                    &alice_address,
                    &bob.address,
                    &mut bob.store.session_store,
                    &mut bob.store.identity_store,
                    &mut bob.store.pre_key_store,
                    &bob.store.signed_pre_key_store,
                    &mut bob.store.kyber_pre_key_store,
                    &mut csprng,
                )
                .await?;
                println!("[Bob] Descifrado: \"{}\"", String::from_utf8_lossy(&plain));
            }

            SignalPacket::Message {
                ref sender,
                ref ratchet_key,
                ref ciphertext_hex,
            } => {
                println!(
                    "[Bob] Message de '{}' (ratchet: {}...)",
                    sender,
                    &ratchet_key[..16]
                );
                let bytes = hex::decode(ciphertext_hex)?;
                let signal_msg = SignalMessage::try_from(bytes.as_slice())?;
                let plain = message_decrypt_signal(
                    &signal_msg,
                    &alice_address,
                    &mut bob.store.session_store,
                    &mut bob.store.identity_store,
                    &mut csprng,
                )
                .await?;
                println!("[Bob] Descifrado: \"{}\"", String::from_utf8_lossy(&plain));
            }

            _ => {}
        }
    }

    Ok(())
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn parse_prekey_bundle(
    pkt: &SignalPacket,
) -> Result<PreKeyBundle, Box<dyn std::error::Error + Send + Sync>> {
    if let SignalPacket::PreKeyBundle {
        registration_id,
        device_id,
        ik_public,
        spk_public,
        spk_signature,
        opk_public,
        opk_id,
        spk_id,
        kyber_pre_key_id,
        kyber_pre_key_public,
        kyber_pre_key_signature,
    } = pkt
    {
        let ik_bytes = hex::decode(ik_public)?;
        let spk_bytes = hex::decode(spk_public)?;
        let sig_bytes = hex::decode(spk_signature)?;
        let opk_bytes = hex::decode(opk_public)?;
        let kyber_pub_bytes = hex::decode(kyber_pre_key_public)?;
        let kyber_sig_bytes = hex::decode(kyber_pre_key_signature)?;

        let ik = IdentityKey::decode(&ik_bytes)?;
        let spk = PublicKey::deserialize(&spk_bytes)?;
        let opk = PublicKey::deserialize(&opk_bytes)?;
        let kyber_pub = kem::PublicKey::deserialize(&kyber_pub_bytes)?;

        Ok(PreKeyBundle::new(
            *registration_id,
            DeviceId::new(*device_id as u8).unwrap(),
            Some((PreKeyId::from(*opk_id), opk)),
            SignedPreKeyId::from(*spk_id),
            spk,
            sig_bytes,
            KyberPreKeyId::from(*kyber_pre_key_id),
            kyber_pub,
            kyber_sig_bytes,
            ik,
        )?)
    } else {
        Err("Se esperaba un paquete PreKeyBundle".into())
    }
}

fn extract_ik_hex(pkt: &SignalPacket) -> &str {
    if let SignalPacket::PreKeyBundle { ik_public, .. } = pkt {
        ik_public.as_str()
    } else {
        "<desconocido>"
    }
}
