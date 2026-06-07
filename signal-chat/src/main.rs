use signal_chat::network::{run_alice, run_bob};
use clap::Parser;

#[derive(Parser)]
#[command(name = "signal-chat", about = "Demo Signal Protocol — TFM Harvest Now Decrypt Later")]
struct Args {
    #[arg(long)]
    role: String,

    #[arg(long, default_value = "8081")]
    port: u16,

    #[arg(long, default_value = "8081")]
    peer_port: u16,

    #[arg(
        long,
        default_value = "Hola Bob! Este mensaje esta cifrado con Signal,Segundo mensaje secreto,Tercer mensaje: el QC lo descifra todo"
    )]
    messages: String,

    /// Exporta claves privadas de Bob a quantum_material.json
    #[arg(long, default_value = "false")]
    quantum_export: bool,

    /// Excluye Kyber del export (simula S3: Shor rompe EC pero no Kyber)
    #[arg(long, default_value = "false")]
    no_export_kyber: bool,

    /// Retardo en ms entre mensajes de Alice
    #[arg(long, default_value = "0")]
    delay_ms: u64,

    /// Escribe los paquetes Signal a fichero JSON (alternativa a tshark)
    #[arg(long)]
    packet_log: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    match args.role.as_str() {
        "bob" => run_bob(args.port, args.quantum_export, args.no_export_kyber, args.packet_log).await?,
        "alice" => run_alice(args.peer_port, &args.messages, args.delay_ms).await?,
        other => {
            eprintln!("Rol desconocido: '{}'. Usa 'alice' o 'bob'.", other);
            std::process::exit(1);
        }
    }

    Ok(())
}
