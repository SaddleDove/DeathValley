use deathvalley_core::webui::{App, HttpRequest};
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_HEADER_LINES: usize = 64;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_LINE_BYTES: usize = 4 * 1024;
// A restored backup is pasted as a hex blob, so the body is about twice the size
// of the vault itself. The cap has to leave room for a vault this console can
// actually produce, or the app cannot restore its own download.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Total time one connection may spend delivering its request.
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        408 => "Request Timeout",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn reply_plain(stream: &mut TcpStream, status: u16, message: &str) {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason(status),
        message.len(),
        message
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn read_line(reader: &mut BufReader<TcpStream>, limit: usize) -> std::io::Result<Option<String>> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => {
                if buffer.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if buffer.len() >= limit {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "header line too long",
                    ));
                }
                buffer.push(byte[0]);
            }
            Err(error) => return Err(error),
        }
    }
    while matches!(buffer.last(), Some(b'\r')) {
        buffer.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buffer).to_string()))
}

fn handle_connection(mut stream: TcpStream, app: Arc<Mutex<App>>) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    // The read timeout applies per read, so a client that dribbles one byte at a
    // time could hold a slot for hours. The whole request must arrive inside one
    // deadline instead.
    let deadline = std::time::Instant::now() + REQUEST_DEADLINE;
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    });

    if std::time::Instant::now() >= deadline {
        reply_plain(&mut stream, 408, "Request took too long.");
        return;
    }
    let request_line = match read_line(&mut reader, MAX_LINE_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => return,
        Err(_) => {
            reply_plain(&mut stream, 400, "Malformed request line.");
            return;
        }
    };
    let mut parts = request_line.split_whitespace();
    let raw_method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        reply_plain(&mut stream, 400, "This server speaks HTTP/1.1.");
        return;
    }
    let head_only = raw_method == "HEAD";
    let method = if head_only {
        "GET".to_string()
    } else {
        raw_method.clone()
    };
    if !matches!(method.as_str(), "GET" | "POST") {
        reply_plain(&mut stream, 405, "Only GET, HEAD, and POST are supported.");
        return;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            reply_plain(&mut stream, 408, "Request took too long.");
            return;
        }
        // Each read is bounded by what is left of the deadline, not by the idle
        // timeout, so dribbling one byte at a time cannot extend the hold.
        let _ = reader.get_ref().set_read_timeout(Some(left.min(IO_TIMEOUT)));
        let line = match read_line(&mut reader, MAX_LINE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                reply_plain(&mut stream, 400, "Header line too long.");
                return;
            }
        };
        if line.is_empty() {
            break;
        }
        header_bytes += line.len() + 2;
        if header_bytes > MAX_HEADER_BYTES || headers.len() >= MAX_HEADER_LINES {
            reply_plain(&mut stream, 400, "Request headers are too large.");
            return;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name.is_empty()
                || value
                    .chars()
                    .any(|character| character == '\r' || character == '\n' || character == '\0')
            {
                reply_plain(&mut stream, 400, "Malformed header.");
                return;
            }
            headers.push((name, value.to_string()));
        }
    }

    if headers
        .iter()
        .any(|(name, _)| name == "transfer-encoding")
    {
        reply_plain(&mut stream, 400, "Transfer-Encoding is not supported.");
        return;
    }
    let lengths: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name == "content-length")
        .map(|(_, value)| value.as_str())
        .collect();
    if lengths.len() > 1 {
        reply_plain(&mut stream, 400, "Duplicate Content-Length headers.");
        return;
    }
    let content_length = match lengths.first() {
        Some(value) => match value.parse::<usize>() {
            Ok(value) => value,
            Err(_) => {
                reply_plain(&mut stream, 400, "Content-Length is not a number.");
                return;
            }
        },
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        reply_plain(&mut stream, 413, "Request body too large.");
        return;
    }

    if std::time::Instant::now() >= deadline {
        reply_plain(&mut stream, 408, "Request took too long.");
        return;
    }
    let mut body = vec![0u8; content_length];
    let mut filled = 0usize;
    while filled < body.len() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            reply_plain(&mut stream, 408, "Request took too long.");
            return;
        }
        let _ = reader.get_ref().set_read_timeout(Some(left.min(IO_TIMEOUT)));
        match reader.read(&mut body[filled..]) {
            Ok(0) => {
                reply_plain(&mut stream, 400, "Request body ended early.");
                return;
            }
            Ok(read) => filled += read,
            Err(_) => {
                reply_plain(&mut stream, 400, "Request body ended early.");
                return;
            }
        }
    }

    let request = HttpRequest {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    };

    let response = match app.lock() {
        Ok(mut guard) => guard.handle(&request),
        Err(_) => {
            reply_plain(&mut stream, 500, "The wallet state is unavailable.");
            return;
        }
    };

    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, reason(response.status));
    for (name, value) in &response.headers {
        head.push_str(&format!("{}: {}\r\n", name, value));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    ));

    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(response.body.as_bytes());
    }
    let _ = stream.flush();
}

fn main() {
    let mut path = PathBuf::from("wallet.dv");
    let mut port: u16 = 8787;

    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--file" => {
                if let Some(value) = args.next() {
                    path = PathBuf::from(value);
                }
            }
            "--port" => {
                if let Some(value) = args.next() {
                    port = value.parse().unwrap_or(8787);
                }
            }
            "--help" | "-h" => {
                println!("deathvalley wallet console");
                println!("  --file <path>   encrypted vault file (default wallet.dv)");
                println!("  --port <port>   loopback port (default 8787)");
                return;
            }
            other => {
                eprintln!("unknown argument: {}", other);
                std::process::exit(2);
            }
        }
    }

    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("cannot bind 127.0.0.1:{}: {}", port, error);
            std::process::exit(1);
        }
    };

    let app = Arc::new(Mutex::new(App::new(path.clone()).with_port(port)));
    println!("DeathValley wallet console");
    println!("  vault: {}", path.display());
    println!("  url:   http://127.0.0.1:{}/", port);
    println!("  the interface has no CSS and no JavaScript; stop with Ctrl+C");

    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        if ACTIVE.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            ACTIVE.fetch_sub(1, Ordering::SeqCst);
            reply_plain(&mut stream, 503, "Too many open connections.");
            continue;
        }
        let app = Arc::clone(&app);
        std::thread::spawn(move || {
            handle_connection(stream, app);
            ACTIVE.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
