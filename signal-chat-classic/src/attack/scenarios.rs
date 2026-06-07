use crate::attack::attacker_store::build_attacker_store;
use crate::attack::quantum_break::QuantumMaterial;
use crate::protocol::SignalPacket;
use libsignal_protocol::*;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// S1: Captura completa → descifrar todo.
/// Demuestra HNDL exitoso contra X3DH clásico (sin PQXDH).
/// Shor quiebra IKb, SPKb y OPKb (todos EC/Curve25519) → SK reconstruido.
pub async fn scenario_1(packets: &[SignalPacket], material: &QuantumMaterial) -> Result<()> {
    println!("\n=== ESCENARIO 1: Captura completa (X3DH clásico) ===");
    println!("[QC] Quebrando claves EC de Bob con algoritmo de Shor...");
    println!("[QC]   IKb  privada recuperada: {}...", &material.ik_private[..16]);
    if let Some(spk) = &material.spk_private {
        println!("[QC]   SPKb privada recuperada: {}...", &spk[..16]);
    }
    if let Some(opk) = &material.opk_private {
        println!("[QC]   OPKb privada recuperada: {}...", &opk[..16]);
    }
    println!("[QC] Shor aplicado a 3 claves EC. Sin Kyber — X3DH clásico puro.");

    let mut store = build_attacker_store(material).await?;
    let mut csprng = rand::thread_rng();
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::from(1u32));

    let mut msg_count = 0;

    for pkt in packets {
        match pkt {
            SignalPacket::PreKeyBundle { .. } => {
                println!("[QC] PreKeyBundle capturado — IKb, SPKb, OPKb visibles en red");
            }
            SignalPacket::FirstMessage {
                alice_ik_public,
                alice_ek_public,
                ciphertext_hex,
                ..
            } => {
                println!("[QC] FirstMessage (X3DH) capturado");
                println!("[QC]   IKa: {}...", &alice_ik_public[..16]);
                println!("[QC]   EKa: {}...", &alice_ek_public[..16]);

                let bytes = hex::decode(ciphertext_hex)?;
                let prekey_msg = PreKeySignalMessage::try_from(bytes.as_slice())?;
                // API vieja: sin local_address, sin kyber_pre_key_store, ctx al final
                let plain = message_decrypt_prekey(
                    &prekey_msg,
                    &alice_address,
                    &mut store.session_store,
                    &mut store.identity_store,
                    &mut store.pre_key_store,
                    &mut store.signed_pre_key_store,
                    &mut csprng,
                    None,
                )
                .await?;
                msg_count += 1;
                println!(
                    "[QC] Mensaje {} descifrado: \"{}\"",
                    msg_count,
                    String::from_utf8_lossy(&plain)
                );
            }
            SignalPacket::Message {
                sender,
                ratchet_key,
                ciphertext_hex,
            } => {
                if sender == "bob" {
                    continue; // respuesta de Bob al ratchet — no es un mensaje de Alice
                }
                println!(
                    "[QC] Message capturado (ratchet: {}...)",
                    &ratchet_key[..16]
                );
                let bytes = hex::decode(ciphertext_hex)?;
                let signal_msg = SignalMessage::try_from(bytes.as_slice())?;
                // API vieja: ctx al final
                let plain = message_decrypt_signal(
                    &signal_msg,
                    &alice_address,
                    &mut store.session_store,
                    &mut store.identity_store,
                    &mut csprng,
                    None,
                )
                .await?;
                msg_count += 1;
                println!(
                    "[QC] Mensaje {} descifrado: \"{}\"",
                    msg_count,
                    String::from_utf8_lossy(&plain)
                );
            }
        }
    }

    println!(
        "\n[QC] RESULTADO S1: {} mensajes descifrados. Ataque exitoso.",
        msg_count
    );
    println!("[QC] X3DH clásico (Curve25519) es vulnerable a Shor. PQXDH es la solución.");
    Ok(())
}

/// S2a: Sin FirstMessage — atacante no capturó el handshake inicial.
/// Sin EKa e IKa (contenidos en el FirstMessage) es imposible calcular
/// DH2, DH3 y DH4, por lo que SK no puede reconstruirse aunque se tenga IKb privada.
pub async fn scenario_2a(packets: &[SignalPacket], _material: &QuantumMaterial) -> Result<()> {
    println!("\n=== ESCENARIO 2A: Sin FirstMessage ===");
    println!("[QC] El atacante no capturó el FirstMessage de Alice.");
    println!("[QC] Sin EKa e IKa (transmitidos en el FirstMessage), no puede calcular");
    println!("[QC] DH2 = ECDH(EKa, IKb), DH3 = ECDH(EKa, SPKb), DH4 = ECDH(EKa, OPKb).");

    let has_first_message = packets
        .iter()
        .any(|p| matches!(p, SignalPacket::FirstMessage { .. }));
    let message_count = packets
        .iter()
        .filter(|p| matches!(p, SignalPacket::Message { sender, .. } if sender != "bob"))
        .count();

    println!(
        "[QC] Paquetes capturados: {} mensajes Signal (sin FirstMessage)",
        message_count
    );

    if !has_first_message {
        println!("\n[QC] ERROR: Imposible descifrar. Sin EKa e IKa del FirstMessage");
        println!("[QC]        no se pueden derivar DH2, DH3 ni DH4 → SK irreconstruible.");
        println!("\n[QC] RESULTADO S2A: 0 mensajes descifrados. Ataque FALLIDO.");
        println!("[QC] LECCIÓN: Para HNDL se debe capturar el FirstMessage desde el inicio.");
    } else {
        println!("[QC] Advertencia: la captura SÍ incluye FirstMessage. Usa --scenario 1.");
    }

    Ok(())
}

/// S2b: Sin PreKeyBundle capturado — atacante no interceptó la descarga del bundle.
/// En Signal, Alice descarga el PreKeyBundle de Bob del servidor; esa descarga contiene
/// la OPKb usada en X3DH. Sin ella, DH4 = ECDH(EKa, OPKb) es incalculable → SK falla.
pub async fn scenario_2b(packets: &[SignalPacket], material: &QuantumMaterial) -> Result<()> {
    println!("\n=== ESCENARIO 2B: PreKeyBundle no capturado ===");
    println!("[QC] El atacante tiene: IK privada de Bob (Shor), FirstMessage, mensajes del ratchet.");
    println!("[QC] El atacante NO tiene: la descarga del PreKeyBundle que Alice hizo al servidor.");
    println!("[QC] Cada descarga entrega una OPKb distinta (one-time). Sin ese paquete,");
    println!("[QC] no se sabe qué OPKb usó Alice → DH4 incalculable → X3DH irreconstruible.");

    if material.spk_private.is_some() || material.opk_private.is_some() {
        println!("[QC] Advertencia: el material SÍ tiene OPK/SPK. Para S2b usa --no-export-prekeys");
        println!("[QC] (simula que el atacante no capturó la descarga del PreKeyBundle).");
        return Ok(());
    }

    let mut store = build_attacker_store(material).await?;
    let mut csprng = rand::thread_rng();
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::from(1u32));

    for pkt in packets {
        if let SignalPacket::FirstMessage { ciphertext_hex, .. } = pkt {
            let bytes = hex::decode(ciphertext_hex)?;
            let prekey_msg = PreKeySignalMessage::try_from(bytes.as_slice())?;
            let result = message_decrypt_prekey(
                &prekey_msg,
                &alice_address,
                &mut store.session_store,
                &mut store.identity_store,
                &mut store.pre_key_store,
                &mut store.signed_pre_key_store,
                &mut csprng,
                None,
            )
            .await;

            match result {
                Ok(_) => {
                    println!("[QC] ERROR INESPERADO: descifrado exitoso sin OPK/SPK");
                }
                Err(e) => {
                    println!("\n[QC] ERROR: X3DH incompleto — {}", e);
                    println!("[QC] Sin OPKb no se puede completar DH4 = ECDH(EKa, OPKb) del X3DH.");
                    println!("\n[QC] RESULTADO S2B: 0 mensajes descifrados. Ataque FALLIDO.");
                    println!("[QC] LECCIÓN: Capturar solo el tráfico cifrado no basta.");
                    println!("[QC]          La descarga del PreKeyBundle (Alice→servidor) es");
                    println!("[QC]          imprescindible: contiene la OPKb concreta usada.");
                    println!("[QC]          Sin ella, X3DH es irreconstruible aunque se tenga IK.");
                }
            }
            return Ok(());
        }
    }

    println!("[QC] No se encontró FirstMessage en la captura.");
    Ok(())
}

/// S2c: Sin giro asimétrico inicial de Bob (éxito parcial).
/// El atacante capturó el handshake completo y los primeros mensajes de Alice,
/// pero no la respuesta de Bob con su nueva clave de ratchet DHpub,B.
/// Sin esa clave efímera, Shor no puede recuperar la nueva RK → cadena rota.
/// Solo los mensajes anteriores al primer giro de Bob son descifrables.
pub async fn scenario_2c(
    packets: &[SignalPacket],
    material: &QuantumMaterial,
    max_messages: usize,
) -> Result<()> {
    println!("\n=== ESCENARIO 2C: Sin giro asimétrico inicial de Bob ===");
    println!(
        "[QC] Ventana de captura: {} primeros mensajes de Alice (antes del giro de Bob).",
        max_messages
    );
    println!("[QC] Propiedad a verificar: mensajes post-rotación son indescifrables");
    println!("[QC] (forward secrecy — claves efímeras del ratchet eliminadas tras uso).");

    let mut store = build_attacker_store(material).await?;
    let mut csprng = rand::thread_rng();
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::from(1u32));

    let mut alice_count = 0usize;
    let mut decrypted = 0usize;
    let mut failed_as_expected = 0usize;

    for pkt in packets {
        match pkt {
            SignalPacket::PreKeyBundle { .. } => {}

            // Bob's reply — attacker can't simulate this send, so ratchet state diverges
            SignalPacket::Message { sender, ratchet_key, .. } if sender == "bob" => {
                println!(
                    "[QC] [Bob→Alice] ratchet {}... — clave efímera DH NOT disponible (forward secrecy)",
                    &ratchet_key[..16]
                );
                println!("[QC]   El atacante NO puede simular el envío de este mensaje.");
                println!("[QC]   Alice derivó su nueva clave de ratchet de esta clave efímera.");
            }

            SignalPacket::FirstMessage {
                alice_ik_public,
                ciphertext_hex,
                ..
            } => {
                alice_count += 1;
                println!(
                    "[QC] Alice Msg #{} (PreKeySignalMessage) IKa: {}...",
                    alice_count,
                    &alice_ik_public[..16]
                );

                let bytes = hex::decode(ciphertext_hex)?;
                let prekey_msg = PreKeySignalMessage::try_from(bytes.as_slice())?;

                if alice_count <= max_messages {
                    let plain = message_decrypt_prekey(
                        &prekey_msg,
                        &alice_address,
                        &mut store.session_store,
                        &mut store.identity_store,
                        &mut store.pre_key_store,
                        &mut store.signed_pre_key_store,
                        &mut csprng,
                        None,
                    )
                    .await?;
                    decrypted += 1;
                    println!(
                        "[QC]   ✓ Descifrado (en ventana): \"{}\"",
                        String::from_utf8_lossy(&plain)
                    );
                } else {
                    let result = message_decrypt_prekey(
                        &prekey_msg,
                        &alice_address,
                        &mut store.session_store,
                        &mut store.identity_store,
                        &mut store.pre_key_store,
                        &mut store.signed_pre_key_store,
                        &mut csprng,
                        None,
                    )
                    .await;
                    match result {
                        Err(e) => {
                            failed_as_expected += 1;
                            println!("[QC]   ✗ INDESCIFRABLE (forward secrecy verificada): {}", e);
                        }
                        Ok(_) => {
                            println!("[QC]   ADVERTENCIA: descifrado inesperado fuera de ventana (ratchet no rotó)");
                        }
                    }
                }
            }

            // Alice's SignalMessage after ratchet rotation
            SignalPacket::Message {
                ratchet_key,
                ciphertext_hex,
                ..
            } => {
                alice_count += 1;
                println!(
                    "[QC] Alice Msg #{} (SignalMessage, post-rotación) ratchet {}...",
                    alice_count,
                    &ratchet_key[..16]
                );

                let bytes = hex::decode(ciphertext_hex)?;
                let signal_msg = SignalMessage::try_from(bytes.as_slice())?;

                if alice_count <= max_messages {
                    let plain = message_decrypt_signal(
                        &signal_msg,
                        &alice_address,
                        &mut store.session_store,
                        &mut store.identity_store,
                        &mut csprng,
                        None,
                    )
                    .await?;
                    decrypted += 1;
                    println!(
                        "[QC]   ✓ Descifrado (en ventana): \"{}\"",
                        String::from_utf8_lossy(&plain)
                    );
                } else {
                    let result = message_decrypt_signal(
                        &signal_msg,
                        &alice_address,
                        &mut store.session_store,
                        &mut store.identity_store,
                        &mut csprng,
                        None,
                    )
                    .await;
                    match result {
                        Err(e) => {
                            failed_as_expected += 1;
                            println!("[QC]   ✗ INDESCIFRABLE (forward secrecy verificada): {}", e);
                            println!("[QC]     Alice usó una clave de ratchet derivada de DHpub,B.");
                            println!("[QC]     DHpub,B fue generada por Bob al enviar su respuesta.");
                            println!("[QC]     El atacante no tiene DHpub,B — Shor solo rompe claves estáticas.");
                        }
                        Ok(_) => {
                            println!("[QC]   ADVERTENCIA: descifrado inesperado fuera de ventana");
                        }
                    }
                }
            }
        }
    }

    println!("\n[QC] RESULTADO S2C:");
    println!(
        "[QC]   En ventana ({} msgs): {} descifrados ✓",
        max_messages, decrypted
    );
    println!(
        "[QC]   Fuera de ventana: {} indescifrables ✓ (forward secrecy verificada)",
        failed_as_expected
    );
    if failed_as_expected > 0 {
        println!("[QC] LECCIÓN: El Double Ratchet preserva forward secrecy.");
        println!("[QC]          Shor rompe IKb/SPKb/OPKb (claves estáticas del bundle),");
        println!("[QC]          pero NO las claves efímeras generadas durante la sesión.");
        println!("[QC]          Un QC solo descifra mensajes cuyas claves de sesión están disponibles.");
    }
    Ok(())
}

/// S2d: Giro asimétrico intermedio ausente (X3DH clásico).
/// El atacante tiene el handshake completo pero le falta un giro de Bob.
/// Forward secrecy impide descifrar los tramos posteriores al giro ausente.
pub async fn scenario_2d(
    packets: &[SignalPacket],
    material: &QuantumMaterial,
    missing_turn: usize,
) -> Result<()> {
    println!("\n=== ESCENARIO 2D: Giro asimétrico intermedio ausente (X3DH clásico) ===");
    println!("[QC] Giro ausente de la captura: {}.", missing_turn);
    println!("[QC] IK Bob (Shor): {}...", &material.ik_private[..16]);
    println!("[QC] Las claves efímeras del ratchet NUNCA se transmiten por la red.");
    println!("[QC] Shor rompe IK/SPK/OPK (estáticas), no las claves efímeras del ratchet.");

    let mut store = build_attacker_store(material).await?;
    let mut csprng = rand::thread_rng();
    let alice_address = ProtocolAddress::new("alice".to_owned(), DeviceId::from(1u32));

    let mut bob_reply_num = 0usize;
    let mut decrypted = 0usize;
    let mut failed = 0usize;

    for pkt in packets {
        match pkt {
            SignalPacket::PreKeyBundle { .. } => {
                println!("[QC] PreKeyBundle capturado.");
            }

            SignalPacket::FirstMessage {
                alice_ik_public,
                alice_ek_public,
                ciphertext_hex,
                ..
            } => {
                println!("[QC] [Tramo 0] FirstMessage — cadena X3DH inicial.");
                println!("[QC]   IK Alice: {}...", &alice_ik_public[..16]);
                println!("[QC]   EK Alice: {}...", &alice_ek_public[..16]);
                let bytes = hex::decode(ciphertext_hex)?;
                let prekey_msg = PreKeySignalMessage::try_from(bytes.as_slice())?;
                let plain = message_decrypt_prekey(
                    &prekey_msg,
                    &alice_address,
                    &mut store.session_store,
                    &mut store.identity_store,
                    &mut store.pre_key_store,
                    &mut store.signed_pre_key_store,
                    &mut csprng,
                    None,
                )
                .await?;
                decrypted += 1;
                println!("[QC]   ✓ Descifrado: \"{}\"", String::from_utf8_lossy(&plain));
            }

            SignalPacket::Message { sender, ratchet_key, ciphertext_hex } => {
                if sender == "bob" {
                    bob_reply_num += 1;
                    if bob_reply_num == missing_turn {
                        println!(
                            "[QC] Giro {}: AUSENTE de la captura — ruptura de cadena aquí.",
                            bob_reply_num
                        );
                    } else if bob_reply_num < missing_turn {
                        println!(
                            "[QC] Giro {} capturado (ratchet: {}...) — clave privada efímera NO disponible.",
                            bob_reply_num,
                            &ratchet_key[..16]
                        );
                    } else {
                        println!(
                            "[QC] Giro {} capturado — clave pública: {}... INÚTIL (cadena rota en giro {}).",
                            bob_reply_num,
                            &ratchet_key[..16],
                            missing_turn
                        );
                    }
                } else {
                    let tramo = bob_reply_num;
                    let bytes = hex::decode(ciphertext_hex)?;
                    let signal_msg = SignalMessage::try_from(bytes.as_slice())?;

                    if bob_reply_num == 0 {
                        let plain = message_decrypt_signal(
                            &signal_msg,
                            &alice_address,
                            &mut store.session_store,
                            &mut store.identity_store,
                            &mut csprng,
                            None,
                        )
                        .await?;
                        decrypted += 1;
                        println!(
                            "[QC]   ✓ [Tramo 0] Descifrado: \"{}\"",
                            String::from_utf8_lossy(&plain)
                        );
                    } else {
                        let result = message_decrypt_signal(
                            &signal_msg,
                            &alice_address,
                            &mut store.session_store,
                            &mut store.identity_store,
                            &mut csprng,
                            None,
                        )
                        .await;
                        match result {
                            Ok(plain) => {
                                println!(
                                    "[QC]   ADVERTENCIA [Tramo {}]: descifrado inesperado: \"{}\"",
                                    tramo,
                                    String::from_utf8_lossy(&plain)
                                );
                            }
                            Err(e) => {
                                failed += 1;
                                let reason = if tramo < missing_turn {
                                    "forward secrecy — BRK efímera no disponible"
                                } else if tramo == missing_turn {
                                    "giro faltante + forward secrecy"
                                } else {
                                    "cadena rota desde el giro faltante"
                                };
                                println!(
                                    "[QC]   ✗ [Tramo {}] INDESCIFRABLE ({}): {}",
                                    tramo, reason, e
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    println!(
        "\n[QC] RESULTADO S2D: {} descifrados (tramo 0), {} indescifrables (tramos 1+).",
        decrypted, failed
    );
    println!("[QC] LECCIÓN: Las claves efímeras del ratchet NUNCA viajan por la red.");
    println!("[QC]          Shor rompe IK/SPK/OPK pero no las claves efímeras de cada giro.");
    println!(
        "[QC]          Sin la clave privada del giro {}, toda la cadena posterior es irreconstruible.",
        missing_turn
    );
    println!("[QC]          Los giros capturados después del hueco son inútiles: la cadena ya está rota.");

    Ok(())
}
