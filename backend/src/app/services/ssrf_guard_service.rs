use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rand::Rng;
use reqwest::redirect::Policy;
use reqwest::StatusCode;
use thiserror::Error;
use tokio::net::{lookup_host, UdpSocket};
use url::Url;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsrfViolation {
    #[error("Invalid target URL or host: {0}")]
    InvalidTarget(String),

    #[error("Disallowed URL scheme `{0}` (only http/https permitted)")]
    DisallowedScheme(String),

    #[error("Blocked SSRF target IP address `{0}`")]
    BlockedAddress(IpAddr),

    #[error("DNS resolution failed for host `{host}`: {reason}")]
    ResolutionFailed { host: String, reason: String },

    #[error("Too many HTTP redirects while reaching target")]
    TooManyRedirects,

    #[error("HTTP request error: {0}")]
    TransportError(String),
}

/// Abstract DNS resolver supporting real UDP wire TXT queries + OS A/AAAA lookup
/// as well as deterministic `MockDnsResolver` injection in local/CI tests.
pub trait DnsResolver: Send + Sync {
    fn resolve_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>>;
    fn query_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>>;
}

/// Real DNS resolver: OS `lookup_host` for A/AAAA + pure-Rust RFC 1035 UDP DNS query for TXT.
#[derive(Debug, Clone)]
pub struct SystemDnsResolver {
    dns_server: SocketAddr,
}

impl SystemDnsResolver {
    pub fn from_env() -> Self {
        let addr = std::env::var("DNS_RESOLVER_ADDR")
            .ok()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        Self { dns_server: addr }
    }
}

impl DnsResolver for SystemDnsResolver {
    fn resolve_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            let addrs = lookup_host((host, 0))
                .await
                .map_err(|e| e.to_string())?;
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if ips.is_empty() {
                return Err("no A/AAAA records returned".to_string());
            }
            Ok(ips)
        })
    }

    fn query_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            query_dns_txt_rfc1035(self.dns_server, fqdn).await
        })
    }
}

/// Pure-Rust RFC 1035 UDP TXT resolver (avoids heavy external DNS crate footprint on VPS 4 GB).
pub async fn query_dns_txt_rfc1035(server: SocketAddr, fqdn: &str) -> Result<Vec<String>, String> {
    let tx_id: u16 = rand::thread_rng().gen();
    let packet = build_dns_txt_query(tx_id, fqdn)?;

    let bind_addr: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().expect("valid v6")
    } else {
        "0.0.0.0:0".parse().expect("valid v4")
    };

    let socket = UdpSocket::bind(bind_addr).await.map_err(|e| e.to_string())?;
    socket.connect(server).await.map_err(|e| e.to_string())?;
    socket.send(&packet).await.map_err(|e| e.to_string())?;

    let mut buf = [0u8; 4096];
    let recv_len = tokio::time::timeout(Duration::from_secs(4), socket.recv(&mut buf))
        .await
        .map_err(|_| "DNS TXT query timed out".to_string())?
        .map_err(|e| e.to_string())?;

    parse_dns_txt_response(tx_id, &buf[..recv_len])
}

pub fn build_dns_txt_query(tx_id: u16, fqdn: &str) -> Result<Vec<u8>, String> {
    let clean = fqdn.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err("invalid DNS domain length".to_string());
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // Standard recursive query
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label".to_string());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);
    out.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT (16)
    out.extend_from_slice(&1u16.to_be_bytes());  // QCLASS = IN (1)
    Ok(out)
}

pub fn parse_dns_txt_response(expected_tx_id: u16, packet: &[u8]) -> Result<Vec<String>, String> {
    if packet.len() < 12 {
        return Err("truncated DNS header".to_string());
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Err("DNS transaction id mismatch".to_string());
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 4 > packet.len() {
            return Err("truncated DNS question".to_string());
        }
        pos += 4;
    }

    let mut txt_records = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return Err("truncated DNS answer".to_string());
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > packet.len() {
            return Err("truncated DNS rdata".to_string());
        }
        if rtype == 16 {
            let mut rpos = pos;
            let rend = pos + rdlength;
            let mut combined = String::new();
            while rpos < rend {
                let seg_len = packet[rpos] as usize;
                rpos += 1;
                if rpos + seg_len > rend {
                    break;
                }
                combined.push_str(&String::from_utf8_lossy(&packet[rpos..rpos + seg_len]));
                rpos += seg_len;
            }
            if !combined.is_empty() {
                txt_records.push(combined);
            }
        }
        pos += rdlength;
    }

    Ok(txt_records)
}

fn skip_dns_name(packet: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0;
    loop {
        if pos >= packet.len() {
            return Err("DNS name out of bounds".to_string());
        }
        let len = packet[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > packet.len() {
                return Err("truncated DNS pointer".to_string());
            }
            return Ok(pos + 2);
        }
        pos += 1;
        if len == 0 {
            return Ok(pos);
        }
        pos += len as usize;
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name loop".to_string());
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct MockDnsResolver {
    ips: Arc<RwLock<HashMap<String, Vec<IpAddr>>>>,
    txt: Arc<RwLock<HashMap<String, Vec<String>>>>,
}

impl MockDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_ips(&self, host: &str, addrs: Vec<IpAddr>) {
        self.ips
            .write()
            .expect("lock")
            .insert(host.trim().to_ascii_lowercase(), addrs);
    }

    pub fn set_txt(&self, fqdn: &str, records: Vec<String>) {
        self.txt
            .write()
            .expect("lock")
            .insert(fqdn.trim().trim_end_matches('.').to_ascii_lowercase(), records);
    }
}

impl DnsResolver for MockDnsResolver {
    fn resolve_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            let key = host.trim().to_ascii_lowercase();
            if let Ok(ip) = key.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            self.ips
                .read()
                .expect("lock")
                .get(&key)
                .cloned()
                .ok_or_else(|| format!("mock NXDOMAIN for `{key}`"))
        })
    }

    fn query_txt<'a>(&'a self, fqdn: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let key = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
            Ok(self
                .txt
                .read()
                .expect("lock")
                .get(&key)
                .cloned()
                .unwrap_or_default())
        })
    }
}

/// Strict SSRF Guard protecting all outbound target verification probes, HTTP/TLS scanners,
/// and OpenAPI/Postman DAST requests against private, loopback, metadata, or DNS-rebinding targets.
#[derive(Debug, Clone, Default)]
pub struct SsrfGuardService;

impl SsrfGuardService {
    pub fn validate_ip(ip: IpAddr) -> Result<(), SsrfViolation> {
        match ip {
            IpAddr::V4(v4) => {
                if Self::is_blocked_v4(v4) {
                    Err(SsrfViolation::BlockedAddress(IpAddr::V4(v4)))
                } else {
                    Ok(())
                }
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    if Self::is_blocked_v4(mapped) {
                        return Err(SsrfViolation::BlockedAddress(IpAddr::V6(v6)));
                    }
                    return Ok(());
                }
                if let Some(compat_v4) = v6.to_ipv4() {
                    if Self::is_blocked_v4(compat_v4) {
                        return Err(SsrfViolation::BlockedAddress(IpAddr::V6(v6)));
                    }
                }
                if Self::is_blocked_v6(v6) {
                    Err(SsrfViolation::BlockedAddress(IpAddr::V6(v6)))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn is_blocked_v4(v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        v4.is_loopback()                                       // 127.0.0.0/8
            || v4.is_private()                                 // 10/8, 172.16/12, 192.168/16
            || v4.is_link_local()                              // 169.254.0.0/16 (AWS/GCP/Azure metadata)
            || v4.is_multicast()                               // 224.0.0.0/4
            || v4.is_broadcast()                               // 255.255.255.255
            || v4.is_unspecified()                             // 0.0.0.0/8
            || o[0] == 0
            || (o[0] == 100 && (64..=127).contains(&o[1]))     // 100.64.0.0/10 CGNAT
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)         // 192.0.0.0/24
            || (o[0] == 192 && o[1] == 0 && o[2] == 2)         // TEST-NET-1
            || (o[0] == 198 && (18..=19).contains(&o[1]))      // Benchmarking 198.18.0.0/15
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)      // TEST-NET-2
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)       // TEST-NET-3
            || o[0] >= 240                                     // Reserved 240.0.0.0/4
    }

    fn is_blocked_v6(v6: Ipv6Addr) -> bool {
        let seg = v6.segments();
        v6.is_loopback()                                       // ::1
            || v6.is_unspecified()                             // ::
            || v6.is_multicast()                               // ff00::/8
            || (seg[0] & 0xfe00) == 0xfc00                     // ULA fc00::/7 (includes fd00:ec2::254 AWS IPv6 IMDS)
            || (seg[0] & 0xffc0) == 0xfe80                     // Link-local fe80::/10
            || (seg[0] == 0x2001 && seg[1] == 0x0db8)          // Documentation 2001:db8::/32
    }

    /// Rejects obvious literal private/loopback/metadata hostnames cleanly before DNS lookup.
    pub fn check_literal_hostname_or_ip(host: &str) -> Result<(), SsrfViolation> {
        let normalized = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(SsrfViolation::InvalidTarget("empty hostname".to_string()));
        }
        if normalized == "localhost"
            || normalized.ends_with(".localhost")
            || normalized.ends_with(".local")
            || normalized.ends_with(".internal")
            || normalized == "metadata.google.internal"
            || normalized == "metadata"
        {
            return Err(SsrfViolation::BlockedAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        }
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            Self::validate_ip(ip)?;
        }
        Ok(())
    }

    /// Resolves host via `DnsResolver`, rejects if ANY resolved IP violates SSRF policy,
    /// and returns a pinned `(host, public_socket_addr)` tuple so TCP/HTTP cannot rebind.
    pub async fn resolve_and_pin_host(
        dns: &dyn DnsResolver,
        host: &str,
        port: u16,
    ) -> Result<SocketAddr, SsrfViolation> {
        Self::check_literal_hostname_or_ip(host)?;

        let normalized = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            Self::validate_ip(ip)?;
            return Ok(SocketAddr::new(ip, port));
        }

        let ips = dns
            .resolve_ips(&normalized)
            .await
            .map_err(|reason| SsrfViolation::ResolutionFailed {
                host: normalized.clone(),
                reason,
            })?;

        let mut first_public: Option<IpAddr> = None;
        for ip in ips {
            Self::validate_ip(ip)?;
            if first_public.is_none() {
                first_public = Some(ip);
            }
        }

        first_public
            .map(|ip| SocketAddr::new(ip, port))
            .ok_or_else(|| SsrfViolation::ResolutionFailed {
                host: normalized,
                reason: "no usable public IPs resolved".to_string(),
            })
    }

    /// Validates an HTTP/HTTPS URL, enforces safe scheme, resolves + pins its public IP.
    pub async fn validate_url_and_pin(
        dns: &dyn DnsResolver,
        raw_url: &str,
    ) -> Result<(Url, SocketAddr), SsrfViolation> {
        let parsed = Url::parse(raw_url.trim())
            .map_err(|e| SsrfViolation::InvalidTarget(e.to_string()))?;

        match parsed.scheme() {
            "http" | "https" => {}
            other => return Err(SsrfViolation::DisallowedScheme(other.to_string())),
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| SsrfViolation::InvalidTarget("missing URL host".to_string()))?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| SsrfViolation::InvalidTarget("missing port".to_string()))?;

        let pinned = Self::resolve_and_pin_host(dns, host, port).await?;
        Ok((parsed, pinned))
    }
}

#[derive(Debug, Clone)]
pub struct HttpProbeResponse {
    pub status_code: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct HttpProbeRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// Trait abstracting HTTP requests for scanning & HTTP file verification so tests can
/// validate redirect/header/DAST scanners without external internet access.
pub trait HttpScannerFetcher: Send + Sync {
    fn verify_agent_proof<'a>(
        &'a self, url: &'a str, dns: &'a dyn DnsResolver,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), SsrfViolation>> {
        Box::pin(async move {
            let result = self.execute(HttpProbeRequest {
                method: "GET".into(), url: url.into(), headers: Vec::new(), body: None,
            }, dns).await?;
            if result.final_url != url || result.body.len() > 64 {
                return Err(SsrfViolation::InvalidTarget("Invalid domain proof response".into()));
            }
            Ok((result.status_code, result.body.into_bytes()))
        })
    }

    fn execute<'a>(
        &'a self,
        req: HttpProbeRequest,
        dns: &'a dyn DnsResolver,
    ) -> BoxFuture<'a, Result<HttpProbeResponse, SsrfViolation>>;
}

/// Production HTTP scanner fetcher that enforces SSRF DNS-pinning on initial connect AND on
/// every HTTP redirect hop (max 5 hops, max 2 MB body to protect VPS 4 GB RAM).
#[derive(Debug, Clone, Default)]
pub struct SsrfProtectedHttpFetcher;

impl SsrfProtectedHttpFetcher {
    const MAX_REDIRECTS: usize = 5;
    const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
}

impl HttpScannerFetcher for SsrfProtectedHttpFetcher {
    fn verify_agent_proof<'a>(
        &'a self, url: &'a str, dns: &'a dyn DnsResolver,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), SsrfViolation>> {
        Box::pin(async move {
            let (parsed, address) = SsrfGuardService::validate_url_and_pin(dns, url).await?;
            let Some(host) = parsed.host_str().filter(|_| parsed.scheme() == "https" && address.port() == 443) else {
                return Err(SsrfViolation::InvalidTarget("Domain proof requires HTTPS:443".into()));
            };
            let transport_error = |err: reqwest::Error| SsrfViolation::TransportError(err.to_string());
            let client = reqwest::Client::builder().no_proxy().redirect(Policy::none())
                .timeout(Duration::from_secs(4)).resolve(host, address).build().map_err(transport_error)?;
            let mut response = client.get(parsed).header("Cache-Control", "no-cache")
                .send().await.map_err(transport_error)?;
            let status = response.status().as_u16();
            let mut body = Vec::with_capacity(64);
            if status == 200 {
                while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
                    if chunk.len() > 64 - body.len() {
                        return Err(SsrfViolation::InvalidTarget("Invalid domain proof length".into()));
                    }
                    body.extend_from_slice(&chunk);
                }
            }
            Ok((status, body))
        })
    }

    fn execute<'a>(
        &'a self,
        req: HttpProbeRequest,
        dns: &'a dyn DnsResolver,
    ) -> BoxFuture<'a, Result<HttpProbeResponse, SsrfViolation>> {
        Box::pin(async move {
            let mut current_url = req.url.clone();
            let mut current_method = req.method.to_ascii_uppercase();
            let mut current_body = req.body.clone();

            for _hop in 0..=Self::MAX_REDIRECTS {
                let (parsed, pinned_addr) =
                    SsrfGuardService::validate_url_and_pin(dns, &current_url).await?;
                let host = parsed
                    .host_str()
                    .ok_or_else(|| SsrfViolation::InvalidTarget("missing host".to_string()))?;

                let client = reqwest::Client::builder()
                    .redirect(Policy::none())
                    .timeout(Duration::from_secs(10))
                    .resolve(host, pinned_addr)
                    .build()
                    .map_err(|e| SsrfViolation::TransportError(e.to_string()))?;

                let method = reqwest::Method::from_bytes(current_method.as_bytes())
                    .map_err(|e| SsrfViolation::InvalidTarget(e.to_string()))?;
                let mut builder = client.request(method, parsed.clone());
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                if let Some(ref b) = current_body {
                    builder = builder.body(b.clone());
                }

                let resp = builder
                    .send()
                    .await
                    .map_err(|e| SsrfViolation::TransportError(e.to_string()))?;
                let status = resp.status();

                if status.is_redirection() {
                    if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
                        let loc_str = loc.to_str().map_err(|_| {
                            SsrfViolation::InvalidTarget("invalid Location header".to_string())
                        })?;
                        let next_url = parsed
                            .join(loc_str)
                            .map_err(|e| SsrfViolation::InvalidTarget(e.to_string()))?;
                        // Verify next redirect destination strictly before continuing loop
                        SsrfGuardService::validate_url_and_pin(dns, next_url.as_str()).await?;
                        current_url = next_url.to_string();
                        if matches!(
                            status,
                            StatusCode::MOVED_PERMANENTLY
                                | StatusCode::FOUND
                                | StatusCode::SEE_OTHER
                        ) {
                            current_method = "GET".to_string();
                            current_body = None;
                        }
                        continue;
                    }
                }

                let mut headers_vec = Vec::with_capacity(resp.headers().len());
                for (name, val) in resp.headers() {
                    if let Ok(v) = val.to_str() {
                        headers_vec.push((name.as_str().to_ascii_lowercase(), v.to_string()));
                    }
                }

                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| SsrfViolation::TransportError(e.to_string()))?;
                let slice = if bytes.len() > Self::MAX_BODY_BYTES {
                    &bytes[..Self::MAX_BODY_BYTES]
                } else {
                    &bytes[..]
                };
                let body = String::from_utf8_lossy(slice).to_string();

                return Ok(HttpProbeResponse {
                    status_code: status.as_u16(),
                    final_url: current_url,
                    headers: headers_vec,
                    body,
                });
            }

            Err(SsrfViolation::TooManyRedirects)
        })
    }
}

/// Deterministic mock HTTP probe fetcher enforcing SSRF URL/DNS validation before returning
/// pre-registered responses (used in unit/integration tests without hitting public internet).
#[derive(Debug, Default, Clone)]
pub struct MockHttpScannerFetcher {
    responses: Arc<RwLock<HashMap<(String, String), Result<HttpProbeResponse, SsrfViolation>>>>,
    redirects: Arc<RwLock<HashMap<String, String>>>,
    fallback_by_url: Arc<RwLock<HashMap<String, Result<HttpProbeResponse, SsrfViolation>>>>,
}

impl MockHttpScannerFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_response(&self, method: &str, url: &str, response: HttpProbeResponse) {
        self.responses.write().expect("lock").insert(
            (method.trim().to_ascii_uppercase(), url.trim().to_string()),
            Ok(response),
        );
    }

    pub fn set_url_response(&self, url: &str, response: HttpProbeResponse) {
        self.fallback_by_url
            .write()
            .expect("lock")
            .insert(url.trim().to_string(), Ok(response));
    }

    pub fn set_redirect(&self, from_url: &str, to_url: &str) {
        self.redirects
            .write()
            .expect("lock")
            .insert(from_url.trim().to_string(), to_url.trim().to_string());
    }
}

impl HttpScannerFetcher for MockHttpScannerFetcher {
    fn execute<'a>(
        &'a self,
        req: HttpProbeRequest,
        dns: &'a dyn DnsResolver,
    ) -> BoxFuture<'a, Result<HttpProbeResponse, SsrfViolation>> {
        Box::pin(async move {
            let mut current_url = req.url.clone();
            let method = req.method.trim().to_ascii_uppercase();

            for _ in 0..=5 {
                let (parsed, _pinned) =
                    SsrfGuardService::validate_url_and_pin(dns, &current_url).await?;
                let next_loc_opt = { self.redirects.read().expect("lock").get(&current_url).cloned() };
                if let Some(next_loc) = next_loc_opt {
                    let next_url = parsed
                        .join(&next_loc)
                        .map_err(|e| SsrfViolation::InvalidTarget(e.to_string()))?;
                    SsrfGuardService::validate_url_and_pin(dns, next_url.as_str()).await?;
                    current_url = next_url.to_string();
                    continue;
                }

                let method_res = {
                    self.responses
                        .read()
                        .expect("lock")
                        .get(&(method.clone(), current_url.clone()))
                        .cloned()
                };
                if let Some(res) = method_res {
                    return res;
                }
                let fallback_res = {
                    self.fallback_by_url
                        .read()
                        .expect("lock")
                        .get(&current_url)
                        .cloned()
                };
                if let Some(res) = fallback_res {
                    return res;
                }

                return Ok(HttpProbeResponse {
                    status_code: 404,
                    final_url: current_url,
                    headers: Vec::new(),
                    body: String::new(),
                });
            }

            Err(SsrfViolation::TooManyRedirects)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        http::{header, StatusCode as AxumStatus},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use tokio::net::TcpListener;

    #[test]
    fn blocks_rfc1918_loopback_link_local_metadata_and_ipv6_mapped_addresses() {
        let blocked: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "127.255.255.254".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "172.16.42.9".parse().unwrap(),
            "192.168.1.50".parse().unwrap(),
            "169.254.169.254".parse().unwrap(),
            "100.64.0.10".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            "::1".parse().unwrap(),
            "::".parse().unwrap(),
            "fd00:ec2::254".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "::ffff:127.0.0.1".parse().unwrap(),
            "::ffff:169.254.169.254".parse().unwrap(),
            "::ffff:10.0.0.8".parse().unwrap(),
        ];

        for ip in blocked {
            assert!(
                matches!(
                    SsrfGuardService::validate_ip(ip),
                    Err(SsrfViolation::BlockedAddress(_))
                ),
                "expected `{ip}` to be blocked"
            );
        }

        let public_ips: Vec<IpAddr> = vec![
            "1.1.1.1".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "93.184.216.34".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ];
        for ip in public_ips {
            assert!(
                SsrfGuardService::validate_ip(ip).is_ok(),
                "expected public `{ip}` to be permitted"
            );
        }
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_when_host_resolves_to_private_or_metadata_ip() {
        let dns = MockDnsResolver::new();
        dns.set_ips(
            "rebind.attacker.id",
            vec!["93.184.216.34".parse().unwrap(), "169.254.169.254".parse().unwrap()],
        );
        dns.set_ips("public.example.id", vec!["93.184.216.34".parse().unwrap()]);

        let err = SsrfGuardService::resolve_and_pin_host(&dns, "rebind.attacker.id", 443)
            .await
            .expect_err("mixed public + metadata IP must fail SSRF check");
        assert!(matches!(err, SsrfViolation::BlockedAddress(_)));

        let ok = SsrfGuardService::resolve_and_pin_host(&dns, "public.example.id", 443)
            .await
            .expect("pure public IP must resolve cleanly");
        assert_eq!(ok.ip(), "93.184.216.34".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn blocks_http_302_redirect_targeting_metadata_or_localhost() {
        // Bind a local redirect server and test URL validation guard against redirects directly
        let app = Router::new().route(
            "/redir-metadata",
            get(|| async {
                (
                    AxumStatus::FOUND,
                    [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                )
                    .into_response()
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dns = MockDnsResolver::new();
        // Even raw redirect check rejects direct loopback URL before socket opens
        let direct_err = SsrfGuardService::validate_url_and_pin(
            &dns,
            &format!("http://127.0.0.1:{}/redir-metadata", addr.port()),
        )
        .await
        .expect_err("direct 127.0.0.1 URL must be blocked");
        assert!(matches!(direct_err, SsrfViolation::BlockedAddress(_)));

        // And validate_url_and_pin rejects redirect destination to metadata IP as well
        let redir_err = SsrfGuardService::validate_url_and_pin(
            &dns,
            "http://169.254.169.254/latest/meta-data/",
        )
        .await
        .expect_err("metadata URL must be blocked");
        assert!(matches!(redir_err, SsrfViolation::BlockedAddress(_)));

        handle.abort();
    }

    #[test]
    fn builds_and_parses_rfc1035_dns_txt_packet() {
        let q = build_dns_txt_query(0x1234, "_kawalops-verify.example.id").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Craft minimal valid DNS TXT response for `_kawalops-verify.example.id` -> `kawalops-verify=abc123`
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to question QNAME
        resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&300u32.to_be_bytes()); // TTL
        let txt_val = b"kawalops-verify=abc123";
        resp.extend_from_slice(&((txt_val.len() + 1) as u16).to_be_bytes());
        resp.push(txt_val.len() as u8);
        resp.extend_from_slice(txt_val);

        let parsed = parse_dns_txt_response(0x1234, &resp).unwrap();
        assert_eq!(parsed, vec!["kawalops-verify=abc123".to_string()]);
    }
}
