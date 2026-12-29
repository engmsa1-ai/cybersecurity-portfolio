use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::env;

const MAX_REQUEST_BYTES: usize = 8192;

fn main() -> std::io::Result<()> {
    let address = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let listener = TcpListener::bind(&address)?;
    println!("Rust std-only server listening on http://{address}");
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if let Err(error) = handle(stream) {
                    eprintln!("connection error: {error}");
                }
            }
            Err(error) => eprintln!("accept error: {error}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut buffer = [0_u8; MAX_REQUEST_BYTES];
    let count = stream.read(&mut buffer)?;
    let request = String::from_utf8_lossy(&buffer[..count]);
    let first_line = request.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let (status, content_type, body) = route(method, path);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn route(method: &str, path: &str) -> (&'static str, &'static str, String) {
    if method != "GET" && method != "HEAD" {
        return ("405 Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed".into());
    }
    match path {
        "/" => ("200 OK", "text/html; charset=utf-8", page()),
        "/health/live" => ("200 OK", "text/plain; charset=utf-8", "ok".into()),
        _ => ("404 Not Found", "text/plain; charset=utf-8", "Not found".into()),
    }
}

fn page() -> String {
    String::from(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Rust Standard Library Server</title><style>body{font:16px system-ui;background:#0b1220;color:#e8eefc;margin:0;display:grid;min-height:100vh;place-items:center}.card{max-width:680px;padding:3rem;border:1px solid #263754;border-radius:18px;background:#111c30}h1{color:#73b7ff}code{color:#9be2c0}</style></head><body><main class=\"card\"><h1>Pure Rust Runtime</h1><p>This server uses only the Rust standard library.</p><p>No JavaScript, TypeScript, Node.js, Vite, WebAssembly, or third-party Cargo crates.</p><p>Health endpoint: <code>/health/live</code></p></main></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_home_page() {
        let (status, content_type, body) = route("GET", "/");
        assert_eq!(status, "200 OK");
        assert!(content_type.starts_with("text/html"));
        assert!(body.contains("Pure Rust Runtime"));
        assert!(!body.contains("<script"));
    }

    #[test]
    fn serves_health_endpoint() {
        let (status, _, body) = route("GET", "/health/live");
        assert_eq!(status, "200 OK");
        assert_eq!(body, "ok");
    }

    #[test]
    fn rejects_non_get_methods() {
        let (status, _, _) = route("POST", "/");
        assert_eq!(status, "405 Method Not Allowed");
    }

    #[test]
    fn returns_not_found() {
        let (status, _, _) = route("GET", "/missing");
        assert_eq!(status, "404 Not Found");
    }
}
