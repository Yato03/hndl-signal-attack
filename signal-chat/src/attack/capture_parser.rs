use crate::protocol::SignalPacket;
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Parses either:
///   - Native packet log format: plain `[{"type":"PreKeyBundle",...}, ...]`
///   - tshark `-T json` output: standard Wireshark JSON export
pub fn parse_capture(tshark_json: &[u8]) -> Result<Vec<SignalPacket>> {
    // Auto-detect native packet log (direct Vec<SignalPacket> JSON array)
    if let Ok(packets) = serde_json::from_slice::<Vec<SignalPacket>>(tshark_json) {
        return Ok(packets);
    }

    let root: Value = serde_json::from_slice(tshark_json)?;
    let packets_json = root.as_array().ok_or("tshark JSON must be an array")?;

    let mut buffer: Vec<u8> = Vec::new();

    for packet in packets_json {
        // Try both field locations tshark uses depending on version/mode
        let hex = packet
            .pointer("/_source/layers/data/data.data")
            .or_else(|| packet.pointer("/_source/layers/tcp/tcp.payload"))
            .and_then(|v| v.as_str());

        if let Some(hex_str) = hex {
            // tshark sometimes uses ":" as separator — strip non-hex chars
            let clean: String = hex_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if let Ok(bytes) = hex::decode(&clean) {
                buffer.extend_from_slice(&bytes);
            }
        }
    }

    // Parse buffer as stream of framed packets: 4-byte BE length + JSON payload
    let mut packets = Vec::new();
    let mut pos = 0;

    while pos + 4 <= buffer.len() {
        let len = u32::from_be_bytes([
            buffer[pos],
            buffer[pos + 1],
            buffer[pos + 2],
            buffer[pos + 3],
        ]) as usize;
        pos += 4;

        if pos + len > buffer.len() {
            break; // incomplete frame — capture was cut short
        }

        if let Ok(pkt) = serde_json::from_slice::<SignalPacket>(&buffer[pos..pos + len]) {
            packets.push(pkt);
        }
        pos += len;
    }

    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tshark_json(packets: &[SignalPacket]) -> String {
        let entries: Vec<String> = packets
            .iter()
            .map(|pkt| {
                let framed = pkt.to_framed();
                let hex_data = hex::encode(&framed);
                format!(
                    r#"{{"_source":{{"layers":{{"data":{{"data.data":"{}"}}}}}}}}"#,
                    hex_data
                )
            })
            .collect();
        format!("[{}]", entries.join(","))
    }

    #[test]
    fn test_parse_empty_capture() {
        let result = parse_capture(b"[]").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_single_prekey_bundle() {
        let pkt = SignalPacket::PreKeyBundle {
            registration_id: 1,
            device_id: 1,
            ik_public: "aabb".to_string(),
            spk_public: "ccdd".to_string(),
            spk_signature: "eeff".to_string(),
            opk_public: "1122".to_string(),
            opk_id: 1,
            spk_id: 1,
            kyber_pre_key_id: 1,
            kyber_pre_key_public: "3344".to_string(),
            kyber_pre_key_signature: "5566".to_string(),
        };
        let json = make_tshark_json(&[pkt]);
        let result = parse_capture(json.as_bytes()).unwrap();
        assert_eq!(result.len(), 1);
        assert!(matches!(result[0], SignalPacket::PreKeyBundle { .. }));
    }

    #[test]
    fn test_parse_ignores_packets_without_data_layer() {
        // TCP control packets (SYN, ACK) have no data layer
        let json = r#"[{"_source":{"layers":{"tcp":{"tcp.flags":"0x002"}}}}]"#;
        let result = parse_capture(json.as_bytes()).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_multiple_packets() {
        let pkts = vec![
            SignalPacket::PreKeyBundle {
                registration_id: 1,
                device_id: 1,
                ik_public: "aa".to_string(),
                spk_public: "bb".to_string(),
                spk_signature: "cc".to_string(),
                opk_public: "dd".to_string(),
                opk_id: 1,
                spk_id: 1,
                kyber_pre_key_id: 1,
                kyber_pre_key_public: "ee".to_string(),
                kyber_pre_key_signature: "ff".to_string(),
            },
            SignalPacket::Message {
                sender: "alice".to_string(),
                ratchet_key: "0102".to_string(),
                ciphertext_hex: "abcd".to_string(),
            },
        ];
        let json = make_tshark_json(&pkts);
        let result = parse_capture(json.as_bytes()).unwrap();
        assert_eq!(result.len(), 2);
        assert!(matches!(result[0], SignalPacket::PreKeyBundle { .. }));
        assert!(matches!(result[1], SignalPacket::Message { .. }));
    }

    #[test]
    fn test_parse_handles_colon_separated_hex() {
        // Some tshark versions use "0a:1b:2c" format
        let pkt = SignalPacket::Message {
            sender: "alice".to_string(),
            ratchet_key: "1234".to_string(),
            ciphertext_hex: "5678".to_string(),
        };
        let framed = pkt.to_framed();
        // Insert colons between every byte
        let hex_with_colons: String = framed
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":");
        let json = format!(
            r#"[{{"_source":{{"layers":{{"data":{{"data.data":"{}"}}}}}}}}]"#,
            hex_with_colons
        );
        let result = parse_capture(json.as_bytes()).unwrap();
        assert_eq!(result.len(), 1);
        assert!(matches!(result[0], SignalPacket::Message { .. }));
    }

    #[test]
    fn test_parse_incomplete_frame_at_end() {
        // Simulate a capture that was cut short mid-frame
        let pkt = SignalPacket::Message {
            sender: "alice".to_string(),
            ratchet_key: "1234".to_string(),
            ciphertext_hex: "5678".to_string(),
        };
        let mut framed = pkt.to_framed();
        // Truncate the payload (keep only half)
        let len = framed.len();
        framed.truncate(len / 2 + 4); // keep length prefix + half payload
        let hex_data = hex::encode(&framed);
        let json = format!(
            r#"[{{"_source":{{"layers":{{"data":{{"data.data":"{}"}}}}}}}}]"#,
            hex_data
        );
        // Should not panic, should return empty (incomplete frame)
        let result = parse_capture(json.as_bytes()).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_tcp_payload_fallback_field() {
        // Some tshark modes expose data under tcp.payload instead of data.data
        let pkt = SignalPacket::Message {
            sender: "alice".to_string(),
            ratchet_key: "aabb".to_string(),
            ciphertext_hex: "ccdd".to_string(),
        };
        let hex_data = hex::encode(pkt.to_framed());
        let json = format!(
            r#"[{{"_source":{{"layers":{{"tcp":{{"tcp.payload":"{}"}}}}}}}}]"#,
            hex_data
        );
        let result = parse_capture(json.as_bytes()).unwrap();
        assert_eq!(result.len(), 1);
        assert!(matches!(result[0], SignalPacket::Message { .. }));
    }
}
