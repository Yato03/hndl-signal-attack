use clap::Parser;
use signal_chat_classic::attack::capture_parser::parse_capture;
use signal_chat_classic::attack::quantum_break::QuantumMaterial;
use signal_chat_classic::attack::scenarios::{scenario_1, scenario_2a, scenario_2b, scenario_2c, scenario_2d};

#[derive(Parser)]
#[command(
    name = "quantum-attacker",
    about = "Simulación de ataque cuántico HNDL sobre Signal Protocol clásico (X3DH sin PQXDH)"
)]
struct Args {
    #[arg(long)]
    capture: String,

    #[arg(long)]
    quantum_material: String,

    /// Escenario: 1 | 2a | 2b | 2c | 2d
    #[arg(long)]
    scenario: String,

    /// S2c: número máximo de mensajes del ratchet a descifrar (default: 3)
    #[arg(long, default_value = "3")]
    max_messages: usize,

    /// S2d: giro asimétrico a marcar como ausente de la captura (1-indexed, default: 2)
    #[arg(long, default_value = "2")]
    missing_turn: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    let capture_bytes = std::fs::read(&args.capture)
        .map_err(|e| format!("No se puede leer {}: {}", args.capture, e))?;
    let packets = parse_capture(&capture_bytes)
        .map_err(|e| format!("Error parseando captura: {}", e))?;

    println!(
        "[QC] Captura cargada: {} paquetes Signal extraídos",
        packets.len()
    );

    let material_str = std::fs::read_to_string(&args.quantum_material)
        .map_err(|e| format!("No se puede leer {}: {}", args.quantum_material, e))?;
    let material: QuantumMaterial = serde_json::from_str(&material_str)
        .map_err(|e| format!("Error parseando quantum_material.json: {}", e))?;

    println!(
        "[QC] Material cuántico cargado — IK Bob: {}...",
        &material.ik_public[..16]
    );

    match args.scenario.as_str() {
        "1" => scenario_1(&packets, &material).await?,
        "2a" => scenario_2a(&packets, &material).await?,
        "2b" => scenario_2b(&packets, &material).await?,
        "2c" => scenario_2c(&packets, &material, args.max_messages).await?,
        "2d" => scenario_2d(&packets, &material, args.missing_turn).await?,
        other => {
            eprintln!(
                "Escenario desconocido: '{}'. Usa: 1, 2a, 2b, 2c, 2d",
                other
            );
            std::process::exit(1);
        }
    }

    Ok(())
}
