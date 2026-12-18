//! The HTTP proxy plugins go through: `CONNECT host:port` for TLS and absolute-form requests
//! (`GET http://host/path`) for plain HTTP. It resolves the host itself, checks the plugin's
//! policy against the addresses, and connects to the address it checked, so DNS cannot
//! change the answer between the check and the connection.

use std::{net::SocketAddr, sync::Arc};

use base64::Engine;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
};

use super::Egress;

/// Longest request head the proxy reads.
const MAX_HEAD: usize = 16 * 1024;

/// In-process clients and Seatbelt children: who they are comes from the proxy password.
pub async fn serve_tcp(listener: TcpListener, egress: Arc<Egress>) {
    loop {
        let Ok((conn, _)) = listener.accept().await else { continue };
        let egress = egress.clone();
        tokio::spawn(async move { handle(conn, &egress, None).await });
    }
}

/// One plugin's jailed children: the socket says who they are.
pub async fn serve_unix(listener: UnixListener, egress: Arc<Egress>, plugin: String) {
    loop {
        let Ok((conn, _)) = listener.accept().await else { continue };
        let (egress, plugin) = (egress.clone(), plugin.clone());
        tokio::spawn(async move { handle(conn, &egress, Some(plugin)).await });
    }
}

struct Head {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    /// Bytes read past the head: the start of the body or of the tunnel.
    rest: Vec<u8>,
}

async fn read_head(conn: &mut (impl AsyncRead + Unpin)) -> Option<Head> {
    let mut buf = Vec::with_capacity(1024);
    let end = loop {
        let mut chunk = [0u8; 2048];
        let n = conn.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
    };
    let text = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    let headers =
        lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    Some(Head {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
        rest: buf[end + 4..].to_vec(),
    })
}

async fn reply(conn: &mut (impl AsyncWrite + Unpin), status: &str, why: &str) {
    let msg = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{why}",
        why.len() + 1
    );
    let _ = conn.write_all(format!("{msg}\n").as_bytes()).await;
}

/// The plugin a TCP client names with its proxy password (`http://plugin:password@…`).
fn plugin_from(head: &Head, egress: &Egress) -> Option<String> {
    let value = head.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))?.1.as_str();
    let encoded = value.strip_prefix("Basic ").or_else(|| value.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded.trim()).ok()?;
    let (name, password) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    egress.plugin_of(password).filter(|p| p == name)
}

async fn handle<C: AsyncRead + AsyncWrite + Unpin>(mut conn: C, egress: &Egress, plugin: Option<String>) {
    let Some(head) = read_head(&mut conn).await else { return };
    let Some(plugin) = plugin.or_else(|| plugin_from(&head, egress)) else {
        let msg = "HTTP/1.1 407 Proxy Authentication Required\r\nproxy-authenticate: Basic realm=\"composer\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
        let _ = conn.write_all(msg.as_bytes()).await;
        return;
    };
    let connect = head.method.eq_ignore_ascii_case("CONNECT");
    let (host, port, path) = if connect {
        match split_host_port(&head.target, 443) {
            Some((h, p)) => (h, p, String::new()),
            None => return reply(&mut conn, "400 Bad Request", "CONNECT needs host:port").await,
        }
    } else {
        match reqwest::Url::parse(&head.target) {
            Ok(u) if u.scheme() == "http" && u.host_str().is_some() => {
                let path = match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_string(),
                };
                (
                    u.host_str().unwrap_or_default().trim_matches(['[', ']']).to_ascii_lowercase(),
                    u.port_or_known_default().unwrap_or(80),
                    path,
                )
            }
            _ => return reply(&mut conn, "400 Bad Request", "use CONNECT, or an absolute http:// URL").await,
        }
    };
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(a) => a.collect(),
        Err(e) => {
            egress.record(&plugin, &host, port, Some("does not resolve"));
            return reply(&mut conn, "502 Bad Gateway", &format!("{host} does not resolve: {e}")).await;
        }
    };
    let ips: Vec<_> = addrs.iter().map(SocketAddr::ip).collect();
    let (policy, lan) = egress.policy_of(&plugin);
    if let Err(why) = policy.decide(&lan, &host, port, &ips) {
        tracing::info!("egress: refused {plugin} -> {host}:{port}: {why}");
        egress.record(&plugin, &host, port, Some(&why));
        return reply(&mut conn, "403 Forbidden", &format!("composer: {why}")).await;
    }
    let mut upstream = None;
    for a in &addrs {
        if let Ok(s) = TcpStream::connect(a).await {
            upstream = Some(s);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        egress.record(&plugin, &host, port, None);
        return reply(&mut conn, "502 Bad Gateway", &format!("cannot reach {host}:{port}")).await;
    };
    egress.record(&plugin, &host, port, None);
    if connect {
        if conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
            return;
        }
    } else {
        // One request per connection: a second one could name another host.
        let mut out = format!("{} {} {}\r\n", head.method, path, head.version);
        for (k, v) in &head.headers {
            let k_low = k.to_ascii_lowercase();
            if !k_low.starts_with("proxy-") && k_low != "connection" && k_low != "keep-alive" {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        out.push_str("Connection: close\r\n\r\n");
        if upstream.write_all(out.as_bytes()).await.is_err() {
            return;
        }
    }
    if !head.rest.is_empty() && upstream.write_all(&head.rest).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut conn, &mut upstream).await;
}

/// `host:port` or `[v6]:port`; the default port when none is given.
fn split_host_port(target: &str, default: u16) -> Option<(String, u16)> {
    let (host, port) = match target.strip_prefix('[') {
        Some(rest) => {
            let (h, after) = rest.split_once(']')?;
            (h, after.strip_prefix(':').map_or(Some(default), |p| p.parse().ok())?)
        }
        None => match target.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (target, default),
        },
    };
    let host = host.to_ascii_lowercase();
    (!host.is_empty()).then_some((host, port))
}
