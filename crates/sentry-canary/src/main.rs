#![forbid(unsafe_code)]

use anyhow::Result;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() -> Result<()> {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:8899".into());
    let listener = TcpListener::bind(&addr)?;
    eprintln!("sentry-canary listening on {addr} (Tier-3 callbacks; any hit is proof of exfiltration)");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = handle(s) {
                    eprintln!("connection error: {e}");
                }
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream) -> Result<()> {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    println!("{{\"ts\":{ts},\"src\":\"{peer}\",\"request\":\"{}\"}}", request_line.trim().replace('"', "'"));
    let body = "{\"status\":\"logged\"}";
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )?;
    Ok(())
}
