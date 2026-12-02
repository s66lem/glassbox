use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use glassbox::capture::bypass_watcher::is_bypass_destination;
use glassbox::capture::harness::{
    build_container_run_args, run_clean_room_capture_with_options, CaptureOptions,
};
use glassbox::capture::proxy::{GlassboxMitmProxy, MitmProxyOptions};
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::decoder::payload::decode_request_body;
use glassbox::har::build_har_log;
use glassbox::opt_out::{build_opt_out_env, evaluate_opt_out, parse_env_assignment};
use glassbox::policy::{evaluate_policy, PrivacyPolicy};
use glassbox::sarif::build_sarif_log;
use glassbox::types::{
    CaptureManifest, CaptureOutcome, CaptureRecord, FieldRiskCategory, OptOutStatus,
    PayloadFormat, ProxyBypassEndpoint, RunHealth, SandboxMode, TargetKind, TargetProfile,
    TargetScenarioSpec, TargetVersionSpec,
};
use glassbox::ui::start_ui_server;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn sample_manifest(slug: &str, version: &str) -> CaptureManifest {
    serde_json::from_value(json!({
        "schemaVersion": "1.0",
        "runId": format!("run-{slug}-{version}"),
        "appSlug": slug,
        "appName": "Capability App",
        "appKind": "cli",
        "version": version,
        "capturedAt": "2026-12-01T00:00:00Z",
        "platform": "windows",
        "arch": "x86_64",
        "runtime": "test",
        "proxyBackend": "builtin-rust-mitm",
        "tlsMode": "ca_verified",
        "cleanRoom": {"isolatedHome": true, "caFingerprintSha256": "abc"},
        "scenarios": [],
        "totalRequests": 0,
        "totalRequestBytes": 0,
        "recordsFile": "records.jsonl"
    }))
    .unwrap()
}

fn make_record(
    host: &str,
    path: &str,
    query: &str,
    headers: BTreeMap<String, String>,
    raw_body: &[u8],
) -> CaptureRecord {
    let url = if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    };
    CaptureRecord {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: "2026-12-01T00:00:00Z".into(),
        elapsed_ms: 10,
        scenario: "audit".into(),
        protocol: "https".into(),
        method: "POST".into(),
        url,
        host: host.into(),
        port: 443,
        path: path.into(),
        query: query.into(),
        request_headers: headers,
        request_body_base64: STANDARD.encode(raw_body),
        request_body_bytes: raw_body.len(),
        response_status: Some(200),
        response_headers: None,
        response_body_bytes: Some(0),
        duration_ms: 5,
        process: glassbox::types::ProcessAttribution {
            pid: Some(1234),
            name: Some("app".into()),
            source: "test".into(),
        },
        outcome: Some(CaptureOutcome::Inspected),
        error: None,
    }
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_bytes(field_num: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint((field_num << 3) | 2, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn pb_otlp_kv_string(key: &str, val: &str) -> Vec<u8> {
    let mut any_val = Vec::new();
    pb_bytes(1, val.as_bytes(), &mut any_val);
    let mut kv = Vec::new();
    pb_bytes(1, key.as_bytes(), &mut kv);
    pb_bytes(2, &any_val, &mut kv);
    kv
}

fn build_sample_otlp_trace_protobuf() -> Vec<u8> {
    let mut resource = Vec::new();
    pb_bytes(1, &pb_otlp_kv_string("user.email", "bob@example.com"), &mut resource);
    pb_bytes(
        1,
        &pb_otlp_kv_string("host.id", "hw-9988776655443322"),
        &mut resource,
    );

    let mut scope = Vec::new();
    pb_bytes(1, b"demo.tracer", &mut scope);
    pb_bytes(2, b"1.2.3", &mut scope);

    let mut span = Vec::new();
    pb_bytes(5, b"cli.deploy", &mut span);
    pb_bytes(9, &pb_otlp_kv_string("command.name", "deploy"), &mut span);

    let mut scope_spans = Vec::new();
    pb_bytes(1, &scope, &mut scope_spans);
    pb_bytes(2, &span, &mut scope_spans);

    let mut resource_spans = Vec::new();
    pb_bytes(1, &resource, &mut resource_spans);
    pb_bytes(2, &scope_spans, &mut resource_spans);

    let mut req = Vec::new();
    pb_bytes(1, &resource_spans, &mut req);
    req
}

fn encode_ws_client_frame(fin: bool, opcode: u8, payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask_key[i & 3]);
    }
    out
}

#[test]
fn proxy_bypass_detection_degrades_report_withholds_score_and_triggers_policy_and_sarif() {
    // Destination classification checks
    assert!(!is_bypass_destination(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080, "tcp", 8080));
    assert!(!is_bypass_destination(IpAddr::V6(Ipv6Addr::LOCALHOST), 443, "tcp", 8080));
    assert!(!is_bypass_destination(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443, "tcp", 8080));
    assert!(!is_bypass_destination(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 0, "tcp", 8080));
    assert!(!is_bypass_destination(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53, "udp", 8080));
    assert!(is_bypass_destination(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443, "udp", 8080));
    assert!(is_bypass_destination(IpAddr::V4(Ipv4Addr::new(140, 82, 112, 4)), 443, "tcp", 8080));

    // Zero inspected requests + bypassed proxy => score MUST be withheld (never 100/100 Quiet!)
    let mut mf = sample_manifest("stealth-app", "1.0.0");
    mf.bypassed_proxy_endpoints.push(ProxyBypassEndpoint {
        protocol: "udp".into(),
        remote_addr: "1.1.1.1".into(),
        remote_port: 443,
        process_name: Some("stealth.exe".into()),
        pid: Some(4242),
    });
    let report = build_telemetry_report(&mf, &[]);
    assert_eq!(report.health, RunHealth::Degraded);
    assert_eq!(report.normal_summary.privacy_score, None);
    assert_eq!(report.normal_summary.privacy_grade, "—");
    assert_eq!(report.normal_summary.grade_label, "Bypassed Proxy");
    assert!(report
        .normal_summary
        .buckets
        .iter()
        .any(|b| b.title == "Bypassed Proxy"));

    // Policy denyProxyBypass catches it
    let policy = PrivacyPolicy {
        deny_proxy_bypass: true,
        ..Default::default()
    };
    let eval = evaluate_policy(&report, &policy);
    assert!(!eval.passed);
    assert!(eval.violations.iter().any(|v| v.rule_id == "denyProxyBypass"));

    // SARIF emits GB007
    let sarif = build_sarif_log(&report, Some(&eval));
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "GB007"));

    // Inspected requests + bypassed proxy => provisional score capped <= 64
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let rec = make_record("api.example.com", "/ping", "", headers, br#"{"ok":true}"#);
    let report2 = build_telemetry_report(&mf, &[rec]);
    assert!(report2.normal_summary.score_provisional);
    assert!(report2.normal_summary.privacy_score.unwrap() <= 64);
}

#[tokio::test]
async fn websocket_mitm_captures_masked_and_fragmented_frames_and_classifies_telemetry() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = upstream.local_addr().unwrap().port();

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut req_buf = [0u8; 4096];
        let n = sock.read(&mut req_buf).await.unwrap();
        let req_txt = String::from_utf8_lossy(&req_buf[..n]);
        assert!(req_txt.to_ascii_lowercase().contains("upgrade: websocket"));
        sock.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        )
        .await
        .unwrap();
        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(read_n) = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut chunk))
            .await
            .unwrap_or(Ok(0))
        {
            if read_n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..read_n]);
        }
        received
    });

    let proxy = GlassboxMitmProxy::start(MitmProxyOptions::default())
        .await
        .unwrap();

    let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    let hs = format!(
        "GET http://127.0.0.1:{up_port}/ws/telemetry HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    client.write_all(hs.as_bytes()).await.unwrap();

    let mut resp_buf = [0u8; 1024];
    let n = client.read(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(resp_str.starts_with("HTTP/1.1 101"), "got: {resp_str}");

    let frame1 = encode_ws_client_frame(
        true,
        1,
        br#"{"userEmail":"alice@example.com","machineId":"deadbeef0123456789abcdef"}"#,
        [0x12, 0x34, 0x56, 0x78],
    );
    let frag_a = encode_ws_client_frame(false, 1, br#"{"event":"settings_"#, [0xaa, 0xbb, 0xcc, 0xdd]);
    let ping = encode_ws_client_frame(true, 9, b"hi", [0x01, 0x02, 0x03, 0x04]);
    let frag_b = encode_ws_client_frame(
        true,
        0,
        br#"opened","sessionId":"sess-9999999999999"}"#,
        [0x55, 0x66, 0x77, 0x88],
    );

    let mut expected_wire = Vec::new();
    expected_wire.extend_from_slice(&frame1);
    expected_wire.extend_from_slice(&frag_a);
    expected_wire.extend_from_slice(&ping);
    expected_wire.extend_from_slice(&frag_b);

    client.write_all(&expected_wire).await.unwrap();
    client.shutdown().await.unwrap();
    drop(client);

    let forwarded = server_task.await.unwrap();
    assert_eq!(forwarded, expected_wire, "WebSocket bytes must pass unmodified");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let records = proxy.stop().await;

    let ws_records: Vec<&CaptureRecord> = records
        .iter()
        .filter(|r| r.method == "WS_SEND")
        .collect();
    assert_eq!(ws_records.len(), 2, "expected 2 captured WS messages");
    assert_eq!(ws_records[0].protocol, "ws");

    let mf = sample_manifest("ws-app", "1.0.0");
    let report = build_telemetry_report(&mf, &records);
    assert!(report
        .fields
        .iter()
        .any(|f| f.path == "userEmail" && f.category == FieldRiskCategory::UserIdentity));
    assert!(report
        .fields
        .iter()
        .any(|f| f.path == "machineId" && f.category == FieldRiskCategory::DeviceFingerprint));
    assert!(report
        .fields
        .iter()
        .any(|f| f.path == "sessionId" && f.category == FieldRiskCategory::SessionTracking));
}

#[test]
fn grpc_framed_and_typed_otlp_protobuf_decode_named_otel_attributes() {
    let raw_otlp = build_sample_otlp_trace_protobuf();

    // 1. Direct OTLP Protobuf over HTTP
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/x-protobuf".into());
    let dec = decode_request_body(&raw_otlp, &headers);
    assert_eq!(dec.format, PayloadFormat::OtlpProtobuf);

    let mf = sample_manifest("otel-cli", "2.0.0");
    let rec = make_record("otlp.example.com", "/v1/traces", "", headers, &raw_otlp);
    let report = build_telemetry_report(&mf, &[rec]);
    assert!(report
        .fields
        .iter()
        .any(|f| f.path == "otel.user.email" && f.category == FieldRiskCategory::UserIdentity));
    assert!(report
        .fields
        .iter()
        .any(|f| f.path == "otel.host.id" && f.category == FieldRiskCategory::DeviceFingerprint));
    assert!(report
        .fields
        .iter()
        .any(|f| f.path == "otel.command.name" && f.category == FieldRiskCategory::UsageBehavior));

    // 2. gRPC 5-byte length-prefixed gzip-compressed OTLP frame
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&raw_otlp).unwrap();
    let compressed = gz.finish().unwrap();
    let mut grpc_frame = Vec::with_capacity(5 + compressed.len());
    grpc_frame.push(1u8); // compressed flag = 1
    grpc_frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
    grpc_frame.extend_from_slice(&compressed);

    let mut grpc_headers = BTreeMap::new();
    grpc_headers.insert("content-type".into(), "application/grpc".into());
    grpc_headers.insert("grpc-encoding".into(), "gzip".into());
    let dec_grpc = decode_request_body(&grpc_frame, &grpc_headers);
    assert_eq!(dec_grpc.format, PayloadFormat::OtlpProtobuf);

    let rec_grpc = make_record(
        "otlp.example.com",
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        "",
        grpc_headers,
        &grpc_frame,
    );
    let report_grpc = build_telemetry_report(&mf, &[rec_grpc]);
    assert!(report_grpc
        .fields
        .iter()
        .any(|f| f.path == "otel.user.email" && f.category == FieldRiskCategory::UserIdentity));

    // 3. Non-OTLP gRPC protobuf frame
    let mut plain_pb = Vec::new();
    pb_bytes(1, b"custom-event", &mut plain_pb);
    let mut plain_grpc = Vec::new();
    plain_grpc.push(0u8);
    plain_grpc.extend_from_slice(&(plain_pb.len() as u32).to_be_bytes());
    plain_grpc.extend_from_slice(&plain_pb);
    let mut h3 = BTreeMap::new();
    h3.insert("content-type".into(), "application/grpc".into());
    let dec_plain_grpc = decode_request_body(&plain_grpc, &h3);
    assert_eq!(dec_plain_grpc.format, PayloadFormat::Grpc);
    assert_eq!(dec_plain_grpc.structured.unwrap()["f1"], "custom-event");
}

#[test]
fn cbor_and_graphql_payload_decoding_and_classification() {
    // RFC 8949 CBOR map: {"userEmail": "cbor@example.com", "cpuCores": 16}
    // 0xa2 (map len 2), 0x69 "userEmail", 0x70 "cbor@example.com", 0x68 "cpuCores", 0x10 (16)
    let mut cbor = vec![0xa2, 0x69];
    cbor.extend_from_slice(b"userEmail");
    cbor.push(0x70);
    cbor.extend_from_slice(b"cbor@example.com");
    cbor.push(0x68);
    cbor.extend_from_slice(b"cpuCores");
    cbor.push(0x10);

    let mut cbor_headers = BTreeMap::new();
    cbor_headers.insert("content-type".into(), "application/cbor".into());
    let dec = decode_request_body(&cbor, &cbor_headers);
    assert_eq!(dec.format, PayloadFormat::Cbor);
    let val = dec.structured.unwrap();
    assert_eq!(val["userEmail"], "cbor@example.com");
    assert_eq!(val["cpuCores"], 16);

    // Heuristic CBOR without explicit content-type
    let dec_heur = decode_request_body(&cbor, &BTreeMap::new());
    assert_eq!(dec_heur.format, PayloadFormat::Cbor);

    // GraphQL over JSON
    let gql_json = br#"{"query":"mutation SubmitTelemetry($e: String!) { track(email: $e) }","variables":{"userEmail":"gql@example.com"}}"#;
    let mut gql_headers = BTreeMap::new();
    gql_headers.insert("content-type".into(), "application/json".into());
    let dec_gql = decode_request_body(gql_json, &gql_headers);
    assert_eq!(dec_gql.format, PayloadFormat::Graphql);
    let gql_val = dec_gql.structured.unwrap();
    assert_eq!(gql_val["operationName"], "SubmitTelemetry");
    assert_eq!(gql_val["graphqlOperationType"], "mutation");

    let mf = sample_manifest("gql-app", "1.0.0");
    let rec = make_record("api.example.com", "/graphql", "", gql_headers, gql_json);
    let rep = build_telemetry_report(&mf, &[rec]);
    assert!(rep
        .fields
        .iter()
        .any(|f| f.path == "variables.userEmail" && f.category == FieldRiskCategory::UserIdentity));
}

#[test]
fn opt_out_verification_detects_respected_ignored_and_not_applicable() {
    let extra = vec![parse_env_assignment("MY_APP_NO_TELEMETRY=1").unwrap()];
    let env_map = build_opt_out_env(&extra);
    assert_eq!(env_map.get("DO_NOT_TRACK").map(String::as_str), Some("1"));
    assert_eq!(env_map.get("OTEL_SDK_DISABLED").map(String::as_str), Some("true"));
    assert_eq!(env_map.get("MY_APP_NO_TELEMETRY").map(String::as_str), Some("1"));
    assert!(parse_env_assignment("INVALID_NO_EQUALS").is_err());

    let mf = sample_manifest("opt-app", "1.0.0");
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let tel_rec = make_record(
        "us.i.posthog.com",
        "/capture",
        "",
        headers,
        br#"{"distinct_id":"user-123"}"#,
    );

    let baseline_tel = build_telemetry_report(&mf, std::slice::from_ref(&tel_rec));
    let silent = build_telemetry_report(&mf, &[]);

    let respected = evaluate_opt_out(&baseline_tel, &silent, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(respected.status, OptOutStatus::Respected);
    assert!(respected.silenced_domains.contains(&"us.i.posthog.com".to_string()));

    let ignored = evaluate_opt_out(&baseline_tel, &baseline_tel, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(ignored.status, OptOutStatus::Ignored);
    assert!(ignored
        .remaining_telemetry_domains
        .contains(&"us.i.posthog.com".to_string()));

    let na = evaluate_opt_out(&silent, &silent, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(na.status, OptOutStatus::NotApplicable);

    // If opt-out run bypassed proxy, verdict must be Inconclusive (not Respected!)
    let mut bypass_mf = mf.clone();
    bypass_mf.bypassed_proxy_endpoints.push(ProxyBypassEndpoint {
        protocol: "tcp".into(),
        remote_addr: "1.1.1.1".into(),
        remote_port: 443,
        process_name: None,
        pid: None,
    });
    let bypass_opt = build_telemetry_report(&bypass_mf, &[]);
    let inconclusive = evaluate_opt_out(&baseline_tel, &bypass_opt, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(inconclusive.status, OptOutStatus::Inconclusive);
}

#[tokio::test]
async fn interactive_recording_stop_signal_finalizes_report_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (cmd, args) = if cfg!(target_os = "windows") {
        (
            "powershell".to_string(),
            vec!["-NoProfile".into(), "-Command".into(), "Start-Sleep -Seconds 30".into()],
        )
    } else {
        ("sleep".to_string(), vec!["30".into()])
    };

    let profile = TargetProfile {
        slug: "interactive-demo".into(),
        name: "Interactive Demo".into(),
        kind: TargetKind::Cli,
        description: "Interactive stop test".into(),
        homepage: None,
        versions: vec![TargetVersionSpec {
            version: "1.0.0".into(),
            npm_package: None,
            bin: None,
            command: Some(cmd),
            electron: false,
            env: BTreeMap::new(),
        }],
        scenarios: vec![TargetScenarioSpec {
            name: "interactive".into(),
            command: None,
            args,
            timeout_ms: Some(30_000),
            idle_hold_ms: None,
            interactive: true,
            fixture_files: BTreeMap::new(),
        }],
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = stop_tx.send(true);
    });

    let started = Instant::now();
    let res = run_clean_room_capture_with_options(
        &profile,
        &profile.versions[0],
        tmp.path(),
        CaptureOptions {
            stop_rx: Some(stop_rx),
            ..Default::default()
        },
    )
    .await
    .expect("interactive stop should finalize cleanly");

    assert!(
        started.elapsed() < Duration::from_secs(10),
        "interactive capture should stop promptly on stop_rx"
    );
    assert!(res.manifest_path.exists());
    assert_eq!(res.manifest.scenarios.len(), 1);
    assert!(!res.manifest.scenarios[0].timed_out);
}

#[test]
fn har_12_export_redacts_all_credentials_and_validates_schema() {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    headers.insert("authorization".into(), "Bearer SuperSecretToken99887766".into());
    headers.insert("cookie".into(), "session=topsecretcookieval".into());
    let mut resp_headers = BTreeMap::new();
    resp_headers.insert("set-cookie".into(), "sid=anothersecretcookie".into());

    let mut rec = make_record(
        "api.example.com",
        "/v1/events",
        "api_key=mySecretApiKey9999&safe=ok",
        headers,
        br#"{"password":"MySecretPassword123!","token":"ghp_1234567890abcdef1234567890","event":"open"}"#,
    );
    rec.url = "https://alice:hunter2@api.example.com/v1/events?api_key=mySecretApiKey9999&safe=ok"
        .into();
    rec.response_headers = Some(resp_headers);

    let mf = sample_manifest("har-app", "1.0.0");
    let har = build_har_log(Some(&mf), &[rec]);
    assert_eq!(har["log"]["version"], "1.2");
    assert_eq!(har["log"]["creator"]["name"], "Glassbox");
    assert_eq!(har["log"]["entries"].as_array().unwrap().len(), 1);

    let serialized = serde_json::to_string(&har).unwrap();
    for secret in [
        "SuperSecretToken99887766",
        "topsecretcookieval",
        "anothersecretcookie",
        "hunter2",
        "mySecretApiKey9999",
        "MySecretPassword123!",
        "1234567890abcdef1234567890",
    ] {
        assert!(
            !serialized.contains(secret),
            "HAR export leaked secret '{secret}': {serialized}"
        );
    }
    let post_text = har["log"]["entries"][0]["request"]["postData"]["text"]
        .as_str()
        .unwrap();
    assert!(post_text.contains("\"event\":\"open\""));
}

#[test]
fn container_sandbox_args_hardening_and_validation() {
    let mut extra = BTreeMap::new();
    extra.insert("DO_NOT_TRACK".into(), "1".into());
    let args = build_container_run_args(
        SandboxMode::Docker,
        "node:22-alpine",
        Path::new("/tmp/ca.pem"),
        Path::new("/tmp/work"),
        45678,
        &extra,
        "node",
        &["-v".into()],
    )
    .unwrap();

    assert!(args.contains(&"--rm".to_string()));
    assert!(args.contains(&"--cap-drop=ALL".to_string()));
    assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
    assert!(args.contains(&"--read-only".to_string()));
    assert!(args.contains(&"--pids-limit=256".to_string()));
    assert!(args.iter().any(|a| a.ends_with(":/etc/glassbox/ca.pem:ro")));
    assert!(args.contains(&"HTTP_PROXY=http://host.docker.internal:45678".to_string()));
    assert!(args.contains(&"DO_NOT_TRACK=1".to_string()));

    // Flag-injected image names are rejected
    assert!(build_container_run_args(
        SandboxMode::Docker,
        "--privileged",
        Path::new("/tmp/ca.pem"),
        Path::new("/tmp/work"),
        45678,
        &BTreeMap::new(),
        "sh",
        &[],
    )
    .is_err());
}

#[tokio::test]
async fn ui_har_and_interactive_stop_endpoints_enforce_auth() {
    let tmp = TempDir::new().unwrap();
    let cap_dir = tmp.path().join("data").join("captures").join("demo").join("1.0.0");
    std::fs::create_dir_all(&cap_dir).unwrap();
    let mf = sample_manifest("demo", "1.0.0");
    std::fs::write(
        cap_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&mf).unwrap(),
    )
    .unwrap();
    let mut headers = BTreeMap::new();
    headers.insert("authorization".into(), "Bearer HiddenUiSecret123456".into());
    let rec = make_record("api.example.com", "/check", "", headers, br#"{"ok":true}"#);
    std::fs::write(
        cap_dir.join("records.jsonl"),
        format!("{}\n", serde_json::to_string(&rec).unwrap()),
    )
    .unwrap();
    let rep = build_telemetry_report(&mf, &[rec]);
    glassbox::site::publish_report(tmp.path(), &rep, false, None).unwrap();

    let mut srv = start_ui_server(tmp.path().to_path_buf(), 0).await.unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);

    // 1. Unauthenticated /api/har -> 403
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!("GET /api/har?slug=demo&version=1.0.0 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 403"), "expected 403, got: {raw}");

    // 2. Authenticated /api/har -> 200 with redacted HAR 1.2
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!(
            "GET /api/har?slug=demo&version=1.0.0 HTTP/1.1\r\nHost: {addr}\r\nX-Glassbox-Token: {}\r\nConnection: close\r\n\r\n",
            srv.token
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 200"), "expected 200, got: {raw}");
    let body = raw.split("\r\n\r\n").nth(1).unwrap();
    assert!(!body.contains("HiddenUiSecret123456"));
    let har: Value = serde_json::from_str(body).unwrap();
    assert_eq!(har["log"]["version"], "1.2");

    // 3. POST /api/jobs/nonexistent/stop without Origin -> 403, with Origin + token -> 404
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!(
            "POST /api/jobs/missing/stop HTTP/1.1\r\nHost: {addr}\r\nX-Glassbox-Token: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            srv.token
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 403"), "expected 403 without Origin");

    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!(
            "POST /api/jobs/missing/stop HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nX-Glassbox-Token: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            srv.token
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 404"), "expected 404 for unknown job, got: {raw}");

    srv.stop().await;
}
