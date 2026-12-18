//! Fetches a URL and prints the status, framing, content coding and body size.
//!
//! `cargo run -p https --example fetch -- <https-url> [<PEM file or directory of CAs>]`
//!
//! Without a trust store argument, Android's system store is used; on macOS pass
//! `/etc/ssl/cert.pem`.

use std::path::Path;
use std::process::ExitCode;

use https::{Client, HTTPError, Options, TrustStore, URL};

/// The example's command line.
struct Fetch;

impl Fetch {
    /// The largest body the example accepts.
    const BODY_LIMIT: u64 = 16 * 1024 * 1024;

    fn trust(argument: Option<&str>) -> Result<TrustStore, HTTPError> {
        match argument {
            None => TrustStore::android_system(),
            Some(path) if Path::new(path).is_dir() => TrustStore::from_directory(Path::new(path)),
            Some(path) => TrustStore::from_pem(&std::fs::read(path)?),
        }
    }

    fn run(arguments: &[String]) -> Result<(), HTTPError> {
        let url = URL::parse(arguments.first().map(String::as_str).unwrap_or_default())?;
        let client = Client::new(&Fetch::trust(arguments.get(1).map(String::as_str))?, Options::default())?;
        let response = client.get(&url, Fetch::BODY_LIMIT)?;
        println!("status: {}", response.head.status);
        println!("framing: {:?}", response.framing);
        println!("content encoding: {:?}", response.head.content_encoding());
        println!("body: {} bytes", response.body.len());
        Ok(())
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match Fetch::run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
