use signal_chat_classic::network::{run_alice, run_bob};
use clap::Parser;

#[derive(Parser)]
#[command(name = "signal-chat", about = "Demo Signal Protocol Clásico (X3DH sin PQXDH) — TFM Harvest Now Decrypt Later")]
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

    /// Excluye OPK/SPK del export (simula prekeys no capturadas)
    #[arg(long, default_value = "false")]
    no_export_prekeys: bool,

    /// Retardo en ms entre mensajes de Alice
    #[arg(long, default_value = "0")]
    delay_ms: u64,

    /// Escribe los paquetes Signal a fichero JSON (alternativa a tshark)
    #[arg(long)]
    packet_log: Option<String>,

    /// S2b/S2d: Bob envía respuestas tras recibir estos mensajes (comma-separated, e.g. "3,6")
    #[arg(long, default_value = "0")]
    reply_after: String,
}

fn parse_reply_after(s: &str) -> Vec<usize> {
    s.split(',')
        .filter_map(|x| x.trim().parse::<usize>().ok())
        .filter(|&x| x > 0)
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    let reply_points = parse_reply_after(&args.reply_after);
    match args.role.as_str() {
        "bob" => run_bob(args.port, args.quantum_export, args.no_export_prekeys, args.packet_log, reply_points).await?,
        "alice" => run_alice(args.peer_port, &args.messages, args.delay_ms, reply_points).await?,
        other => {
            eprintln!("Rol desconocido: '{}'. Usa 'alice' o 'bob'.", other);
            std::process::exit(1);
        }
    }

    Ok(())
}
