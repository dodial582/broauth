use std::collections::HashMap;
use std::io::Read;

use clap::{Parser, Subcommand};
use rand_core::RngCore;

use broauth_cli::BroAuthError;
use broauth_cli::state::DevState;

const DEMO_HTM: &str = "GET";
const DEMO_HTU: &str = "https://broauth.local/demo-resource";

#[derive(Parser)]
#[command(name = "broauth")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a new account. Reads the password from stdin.
    Register {
        #[arg(long)]
        email: String,
    },
    /// Log in with an existing account. Reads the password from stdin,
    /// prints a DPoP proof token to stdout on success.
    Login {
        #[arg(long)]
        email: String,
    },
    /// Verify a DPoP proof token against an expected URL.
    Verify {
        #[arg(long)]
        token: String,
        #[arg(long)]
        url: String,
    },
}

fn read_password_from_stdin() -> Result<String, BroAuthError> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    Ok(input.trim_end_matches(['\n', '\r']).to_string())
}

fn cmd_register(email: &str) -> Result<(), BroAuthError> {
    let password = read_password_from_stdin()?;
    let mut opaque_rng = rand::rngs::OsRng;

    let server_config = broauth_opaque::ServerConfig::generate(&mut opaque_rng);
    let (request, client_state) =
        broauth_opaque::client_register_start(&mut opaque_rng, password.as_bytes())?;
    let response =
        broauth_opaque::server_register_start(&server_config, &request, email.as_bytes())?;
    let (upload, export_key) = broauth_opaque::client_register_finish(
        &mut opaque_rng,
        client_state,
        password.as_bytes(),
        &response,
    )?;
    let opaque_record = broauth_opaque::server_register_finish(&upload)?;

    let mut device_seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut device_seed);
    let device_keypair = broauth_cli::derive_device_keypair(&export_key, &device_seed)?;
    let device_pk = device_keypair.verifying_key().to_bytes();

    let mut claims: HashMap<String, serde_json::Value> = HashMap::new();
    claims.insert("email".to_string(), serde_json::json!(email));

    let (stored_state, _credential) =
        broauth_cli::complete_registration(opaque_record, device_pk, claims)?;

    let dev_state = DevState {
        server_config: server_config.serialize(),
        device_seed,
        stored: stored_state,
    };
    broauth_cli::state::save(&dev_state)?; // DEV ONLY — replace with server HTTP in v0.2

    println!("registered {email}; credential issued and saved to ~/.broauth/dev-state.json");
    Ok(())
}

fn cmd_login(email: &str) -> Result<(), BroAuthError> {
    let password = read_password_from_stdin()?;
    let dev_state = broauth_cli::state::load()?;

    let server_config = broauth_opaque::ServerConfig::deserialize(&dev_state.server_config)?;
    let opaque_record =
        broauth_opaque::OpaqueRecord::from_bytes(dev_state.stored.opaque_record.clone());

    let export_key = broauth_cli::authenticate(
        &server_config,
        &opaque_record,
        email.as_bytes(),
        password.as_bytes(),
    )?;

    let device_keypair = broauth_cli::derive_device_keypair(&export_key, &dev_state.device_seed)?;

    let dpop_token = broauth_cli::generate_dpop_proof(&device_keypair, DEMO_HTM, DEMO_HTU);
    println!("{dpop_token}");
    Ok(())
}

fn cmd_verify(token: &str, url: &str) -> Result<(), BroAuthError> {
    let dev_state = broauth_cli::state::load()?;

    let public_key_bytes: [u8; 32] = dev_state.stored.device_pk;
    let public_key = match ed25519_dalek::VerifyingKey::from_bytes(&public_key_bytes) {
        Ok(key) => key,
        Err(_) => {
            println!("INVALID");
            return Ok(());
        }
    };

    let verifier =
        broauth_token::Verifier::new(broauth_token::BoundKey::Ed25519 { public: public_key });

    match verifier.verify(token) {
        Ok(payload) => {
            let htu_matches = payload.get("htu").and_then(|v| v.as_str()) == Some(url);
            if htu_matches {
                println!("VALID");
            } else {
                println!("INVALID");
            }
        }
        Err(_) => println!("INVALID"),
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Register { email } => cmd_register(email),
        Command::Login { email } => cmd_login(email),
        Command::Verify { token, url } => cmd_verify(token, url),
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
