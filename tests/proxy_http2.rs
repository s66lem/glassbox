use base64::Engine as _;
use bytes::Bytes;
use flate2::{write::GzEncoder, Compression};
use glassbox::capture::ca::CleanRoomCA;
use glassbox::capture::proxy::{ensure_crypto_provider, GlassboxMitmProxy, MitmProxyOptions};
use glassbox::decoder::payload::decode_request_body;
use glassbox::types::{PayloadEncoding, PayloadFormat};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper::upgrade::{self, Upgraded};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde_json::json;
use std::convert::Infallible;
use std::future::Future;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio_rustls::{client::TlsStream, TlsAcceptor, TlsConnector};

type TestBody = Full<Bytes>;

async fn origin<F, Fut>(alpn: &[&[u8]], handler: F) -> (u16, Vec<u8>, tokio::task::JoinHandle<()>)
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<Response<TestBody>, Infallible>> + Send + 'static,
{
    ensure_crypto_provider();
    let ca = Arc::new(CleanRoomCA::generate().unwrap());
    let mut tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(ca.resolver_for_host("localhost".into(), None));
    tls.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    let acceptor = acceptor.clone();
                    let handler = handler.clone();
                    connections.spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let is_http2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                        let service = service_fn(handler);
                        let io = TokioIo::new(tls);
                        if is_http2 {
                            let _ = server_http2::Builder::new(TokioExecutor::new())
                                .serve_connection(io, service)
                                .await;
                        } else {
                            let _ = server_http1::Builder::new()
                                .serve_connection(io, service)
                                .with_upgrades()
                                .await;
                        }
                    });
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    result.unwrap();
                }
            }
        }
    });
    (port, ca.cert_der.clone(), worker)
}

async fn connect(
    proxy: &GlassboxMitmProxy,
    port: u16,
    alpn: &[u8],
) -> TokioIo<TlsStream<TokioIo<Upgraded>>> {
    let stream = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    let response = sender
        .send_request(
            Request::builder()
                .method(Method::CONNECT)
                .uri(format!("127.0.0.1:{port}"))
                .body(TestBody::default())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let tunnel = upgrade::on(response).await.unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(proxy.ca.cert_der.clone()))
        .unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TokioIo::new(tunnel),
        )
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
    TokioIo::new(tls)
}

fn assert_end_to_end_headers(headers: &HeaderMap, expect_te_trailers: bool) {
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "transfer-encoding",
        "upgrade",
        "x-hop",
        "x-other-hop",
    ] {
        assert!(!headers.contains_key(name), "forwarded header {name}");
    }
    if expect_te_trailers {
        assert_eq!(headers.get("te").and_then(|v| v.to_str().ok()), Some("trailers"));
    } else {
        assert!(!headers.contains_key("te"), "forwarded header te");
    }
    assert_eq!(headers["x-end-to-end"], "preserved");
}

async fn telemetry_round_trip(downstream_alpn: &[u8], upstream_alpn: &[u8], streams: usize) {
    let upstream_http2 = upstream_alpn == b"h2";
    let downstream_http2 = downstream_alpn == b"h2";
    let barrier = Arc::new(Barrier::new(streams));
    let (port, ca_der, origin) = origin(&[upstream_alpn], move |req: Request<Incoming>| {
        let barrier = Arc::clone(&barrier);
        async move {
            assert_eq!(req.method(), Method::POST);
            assert_eq!(req.uri().path(), "/v1/telemetry");
            assert_end_to_end_headers(req.headers(), downstream_http2 && upstream_http2);
            let authority = if upstream_http2 {
                assert_eq!(req.version(), Version::HTTP_2);
                assert_eq!(req.uri().scheme_str(), Some("https"));
                assert!(!req.headers().contains_key("host"));
                req.uri().authority().unwrap().as_str().to_owned()
            } else {
                assert_eq!(req.version(), Version::HTTP_11);
                assert!(req.uri().authority().is_none());
                assert_eq!(req.headers().get_all("cookie").iter().count(), 1);
                assert_eq!(req.headers()["cookie"], "a=1; b=2");
                req.headers()["host"].to_str().unwrap().to_owned()
            };
            let body = req.into_body().collect().await.unwrap().to_bytes();
            // No response can complete until all streams reach the origin.
            barrier.wait().await;

            let mut resp = Response::builder()
                .header("x-authority", authority)
                .header("x-end-to-end", "preserved");
            if !upstream_http2 {
                resp = resp
                    .header("connection", "X-Hop")
                    .header("connection", "keep-alive, X-Other-Hop")
                    .header("keep-alive", "timeout=5")
                    .header("transfer-encoding", "chunked")
                    .header("proxy-connection", "keep-alive")
                    .header("proxy-authenticate", "Test")
                    .header("x-hop", "origin only")
                    .header("x-other-hop", "origin only");
            }
            Ok(resp.body(Full::new(body)).unwrap())
        }
    })
    .await;
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions {
        upstream_ca_der: Some(ca_der),
        ..Default::default()
    })
    .await
    .unwrap();
    let authority = format!("telemetry.example.test:{port}");
    let tls = connect(&proxy, port, downstream_alpn).await;

    let mut payloads = Vec::new();
    for index in 0..streams {
        let json = json!({"event": "ide_startup", "stream": index});
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&serde_json::to_vec(&json).unwrap())
            .unwrap();
        payloads.push((json, Bytes::from(encoder.finish().unwrap())));
    }

    let mut requests = Vec::new();
    for (index, (_, compressed)) in payloads.iter().enumerate() {
        let path = format!("/v1/telemetry?stream={index}");
        let mut req = Request::builder()
            .method(Method::POST)
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .header("x-end-to-end", "preserved");
        if downstream_http2 {
            req = req
                .version(Version::HTTP_2)
                .uri(format!("https://{authority}{path}"))
                .header("cookie", "a=1")
                .header("cookie", "b=2")
                .header("te", "trailers");
        } else {
            req = req
                .uri(path)
                .header("host", &authority)
                .header("connection", "X-Hop")
                .header("connection", "keep-alive, X-Other-Hop, TE")
                .header("keep-alive", "timeout=5")
                .header("transfer-encoding", "chunked")
                .header("proxy-connection", "keep-alive")
                .header("proxy-authorization", "Test")
                .header("x-hop", "client only")
                .header("x-other-hop", "client only")
                .header("te", "gzip");
        }
        requests.push(req.body(Full::new(compressed.clone())).unwrap());
    }

    let mut responses = JoinSet::new();
    let mut http2_sender;
    let mut http1_sender;
    if downstream_http2 {
        let (sender, conn) = client_http2::handshake(TokioExecutor::new(), tls)
            .await
            .unwrap();
        http2_sender = sender;
        tokio::spawn(conn);
        // Check the incoming :authority independently of where CONNECT dials.
        let self_loop = http2_sender
            .send_request(
                Request::builder()
                    .uri(format!("https://127.0.0.1:{}/loop", proxy.port))
                    .body(TestBody::default())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(self_loop.status(), StatusCode::LOOP_DETECTED);
        for (index, request) in requests.into_iter().enumerate() {
            let response = http2_sender.send_request(request);
            responses.spawn(async move { (index, response.await.unwrap()) });
        }
    } else {
        let (sender, conn) = client_http1::handshake(tls).await.unwrap();
        http1_sender = sender;
        tokio::spawn(conn);
        let response = http1_sender.send_request(requests.pop().unwrap());
        responses.spawn(async move { (0, response.await.unwrap()) });
    }

    while let Some(result) = responses.join_next().await {
        let (index, response) = result.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-authority"], authority);
        assert_end_to_end_headers(response.headers(), false);
        let echoed = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(echoed, payloads[index].1);
    }

    let mut records = proxy.stop().await;
    origin.abort();
    assert_eq!(records.len(), streams, "{records:?}");
    records.sort_by(|a, b| a.query.cmp(&b.query));
    for (index, (record, (payload, compressed))) in records.iter().zip(payloads).enumerate() {
        assert_eq!(record.protocol, "https");
        assert_eq!(record.host, "telemetry.example.test");
        assert_eq!(record.port, port);
        assert_eq!(record.method, "POST");
        assert_eq!(record.path, "/v1/telemetry");
        assert_eq!(record.query, format!("stream={index}"));
        assert_eq!(
            record.url,
            format!("https://{authority}/v1/telemetry?stream={index}")
        );
        assert_eq!(record.response_status, Some(200));
        assert_eq!(record.request_body_bytes, compressed.len());
        assert_eq!(record.response_body_bytes, Some(compressed.len()));
        assert_eq!(record.error, None);

        let captured = base64::engine::general_purpose::STANDARD
            .decode(&record.request_body_base64)
            .unwrap();
        assert_eq!(captured, compressed);
        let decoded = decode_request_body(&captured, &record.request_headers);
        assert_eq!(decoded.format, PayloadFormat::Json);
        assert_eq!(decoded.encodings, vec![PayloadEncoding::Gzip]);
        assert_eq!(decoded.structured, Some(payload));
    }
}

#[tokio::test]
async fn http2_tunnel_captures_concurrent_compressed_streams() {
    tokio::time::timeout(
        Duration::from_secs(10),
        telemetry_round_trip(b"h2", b"h2", 4),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn http1_tunnel_forwards_to_http2_origin() {
    tokio::time::timeout(
        Duration::from_secs(10),
        telemetry_round_trip(b"http/1.1", b"h2", 1),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_tunnel_forwards_to_http1_origin() {
    tokio::time::timeout(
        Duration::from_secs(10),
        telemetry_round_trip(b"h2", b"http/1.1", 1),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_upgrade_is_captured_and_relayed() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (port, ca_der, origin) = origin(
            &[b"h2", b"http/1.1"],
            |mut req: Request<Incoming>| async move {
                assert_eq!(req.version(), Version::HTTP_11);
                assert_eq!(req.method(), Method::GET);
                assert_eq!(req.uri().path(), "/socket");
                assert_eq!(req.headers()["upgrade"], "websocket");
                assert_eq!(req.headers()["connection"], "upgrade");
                assert!(!req.headers().contains_key("x-hop"));

                let upgrade = upgrade::on(&mut req);
                tokio::spawn(async move {
                    let mut stream = TokioIo::new(upgrade.await.unwrap());
                    let mut ping = [0; 8];
                    stream.read_exact(&mut ping).await.unwrap();
                    // A masked client ping frame carrying "hi".
                    assert_eq!(ping, [0x89, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
                    stream.write_all(&[0x8a, 2, b'h', b'i']).await.unwrap();
                    stream.flush().await.unwrap();
                });

                Ok(Response::builder()
                    .status(StatusCode::SWITCHING_PROTOCOLS)
                    .header("upgrade", "websocket")
                    .header("connection", "Upgrade, X-Hop")
                    .header("x-hop", "origin only")
                    .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                    .body(TestBody::default())
                    .unwrap())
            },
        )
        .await;
        let proxy = GlassboxMitmProxy::start(MitmProxyOptions {
            upstream_ca_der: Some(ca_der),
            ..Default::default()
        })
        .await
        .unwrap();
        let tls = connect(&proxy, port, b"http/1.1").await;
        let (mut sender, conn) = client_http1::handshake(tls).await.unwrap();
        tokio::spawn(conn.with_upgrades());
        let response = sender
            .send_request(
                Request::builder()
                    .uri("/socket")
                    .header("host", format!("localhost:{port}"))
                    .header("upgrade", "websocket")
                    .header("connection", "Upgrade, X-Hop")
                    .header("x-hop", "client only")
                    .header("sec-websocket-version", "13")
                    .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                    .body(TestBody::default())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(response.headers()["upgrade"], "websocket");
        assert_eq!(response.headers()["connection"], "upgrade");
        assert!(!response.headers().contains_key("x-hop"));
        let mut socket = TokioIo::new(upgrade::on(response).await.unwrap());
        socket
            .write_all(&[0x89, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2])
            .await
            .unwrap();
        socket.flush().await.unwrap();
        let mut pong = [0; 4];
        socket.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong, [0x8a, 2, b'h', b'i']);

        let records = proxy.stop().await;
        origin.abort();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.protocol, "https");
        assert_eq!(record.method, "GET");
        assert_eq!(record.path, "/socket");
        assert_eq!(record.request_headers["upgrade"], "websocket");
        assert_eq!(record.response_status, Some(101));
        assert_eq!(
            record.response_headers.as_ref().unwrap()["upgrade"],
            "websocket"
        );
        assert_eq!(record.response_body_bytes, Some(0));
        assert_eq!(record.error, None);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http2_tunnel_captures_unexpected_upstream_upgrade() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (port, ca_der, origin) = origin(&[b"http/1.1"], |_: Request<Incoming>| async {
            Ok(Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .body(TestBody::default())
                .unwrap())
        })
        .await;
        let proxy = GlassboxMitmProxy::start(MitmProxyOptions {
            upstream_ca_der: Some(ca_der),
            ..Default::default()
        })
        .await
        .unwrap();
        let tls = connect(&proxy, port, b"h2").await;
        let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), tls)
            .await
            .unwrap();
        tokio::spawn(conn);
        let response = sender
            .send_request(
                Request::builder()
                    .uri(format!("https://localhost:{port}/upgrade"))
                    .body(TestBody::default())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(!response.headers().contains_key("upgrade"));
        let records = proxy.stop().await;
        origin.abort();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.method, "GET");
        assert_eq!(record.path, "/upgrade");
        assert_eq!(record.response_status, Some(101));
        assert_eq!(
            record.response_headers.as_ref().unwrap()["upgrade"],
            "websocket"
        );
        assert!(
            record
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Unexpected 101 Switching Protocols")
        );
    })
    .await
    .unwrap();
}
