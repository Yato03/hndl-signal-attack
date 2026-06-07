use clap::Parser;
use signal_chat::attack::capture_parser::parse_capture;
use signal_chat::attack::quantum_break::QuantumMaterial;
use signal_chat::attack::scenarios::scenario_3;

#[derive(Parser)]
#[command(
    name = "quantum-attacker",
    about = "Simulación de ataque cuántico Harvest Now, Decrypt Later sobre Signal Protocol"
)]
struct Args {
    /// Fichero JSON exportado por tshark (-T json)
    #[arg(long)]
    capture: String,

    /// Fichero JSON con claves privadas de Bob (escrito por signal-chat --quantum-export)
    #[arg(long)]
    quantum_material: String,

    /// Escenario: 3
    #[arg(long)]
    scenario: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    // Read tshark capture
    let capture_bytes = std::fs::read(&args.capture)
        .map_err(|e| format!("No se puede leer {}: {}", args.capture, e))?;
    let packets = parse_capture(&capture_bytes)
        .map_err(|e| format!("Error parseando captura: {}", e))?;

    println!(
        "[QC] Captura cargada: {} paquetes Signal extraídos",
        packets.len()
    );

    // Read quantum material (Bob's recovered private keys)
    let material_str = std::fs::read_to_string(&args.quantum_material)
        .map_err(|e| format!("No se puede leer {}: {}", args.quantum_material, e))?;
    let material: QuantumMaterial = serde_json::from_str(&material_str)
        .map_err(|e| format!("Error parseando quantum_material.json: {}", e))?;

    println!(
        "[QC] Material cuántico cargado — IK Bob: {}...",
        &material.ik_public[..16]
    );

    // Route to scenario
    match args.scenario.as_str() {
        "3" => scenario_3(&packets, &material).await?,
        other => {
            eprintln!("Escenario desconocido: '{}'. Usa: 3", other);
            std::process::exit(1);
        }
    }

    Ok(())
}
