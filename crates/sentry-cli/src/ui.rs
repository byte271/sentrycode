//! Local application mode: serves the dashboard over loopback only.
//!
//! Std-only HTTP server — no networking dependencies, binds exclusively to
//! 127.0.0.1, and never makes an outbound connection, so the
//! zero-outbound-network guarantee holds. `sentry self-audit` observes it
//! the same way it observes everything else.

use crate::html;
use anyhow::{Context, Result};
use sentryd::SessionReport;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

pub fn serve(report: &SessionReport, port: u16, open: bool) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).context("bind 127.0.0.1")?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}/");
    let page = html::render(report);
    let json = serde_json::to_vec_pretty(report)?;

    eprintln!("SentryCode UI serving at {url} (loopback only, Ctrl-C to stop)");
    if open {
        launch_browser(&url);
    }

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let _ = handle(stream, &page, &json);
    }
    Ok(())
}

fn launch_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn handle(mut stream: TcpStream, page: &str, json: &[u8]) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");

    let (status, ctype, body): (&str, &str, &[u8]) = match path {
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", page.as_bytes()),
        "/report.json" => ("200 OK", "application/json", json),
        _ => ("404 Not Found", "text/plain; charset=utf-8", b"not found"),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    Ok(())
}
