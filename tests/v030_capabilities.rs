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
use glassbox::decoder::payload::{decode_request_body, decode_request_body_for_path};
use glassbox::har::build_har_log;
use glassbox::opt_out::{
    build_opt_out_env, evaluate_opt_out, inconclusive_opt_out, parse_env_assignment,
};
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
    assert_eq!(report.normal_summary.grade_label, "Uninspected Connections");
    assert!(report
        .normal_summary
        .buckets
        .iter()
        .any(|b| b.title == "Uninspected Connections"));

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
    assert!(res.manifest.scenarios[0].user_stopped);
    assert_eq!(res.manifest.scenarios[0].exit_code, None);
    let rep = build_telemetry_report(&res.manifest, &res.records);
    assert_eq!(rep.health, RunHealth::Ok);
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
    // Attempted proxy/CA env override must be ignored
    extra.insert("HTTP_PROXY".into(), "http://evil.invalid:9999".into());
    extra.insert("NO_PROXY".into(), "*".into());
    let args = build_container_run_args(
        SandboxMode::Docker,
        "node:22-alpine",
        Path::new("/tmp/ca.pem"),
        Path::new("/tmp/work"),
        45678,
        "glassbox-test123",
        Some("secret42"),
        &extra,
        "node",
        &["-v".into()],
    )
    .unwrap();

    assert!(args.contains(&"--rm".to_string()));
    assert!(args.contains(&"--name".to_string()));
    assert!(args.contains(&"glassbox-test123".to_string()));
    assert!(args.contains(&"--user".to_string()));
    assert!(args.contains(&"65532:65532".to_string()));
    assert!(args.contains(&"--cap-drop=ALL".to_string()));
    assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
    assert!(args.contains(&"--read-only".to_string()));
    assert!(args.contains(&"--pids-limit=256".to_string()));
    assert!(args.iter().any(|a| a.contains("dst=/etc/glassbox/ca.pem,readonly")));
    assert!(args.contains(&"HTTP_PROXY=http://glassbox:secret42@host.docker.internal:45678".to_string()));
    assert!(args.contains(&"DO_NOT_TRACK=1".to_string()));
    assert!(!args.iter().any(|a| a.contains("evil.invalid")));
    assert!(!args.contains(&"NO_PROXY=*".to_string()));

    // Flag-injected image names are rejected
    assert!(build_container_run_args(
        SandboxMode::Docker,
        "--privileged",
        Path::new("/tmp/ca.pem"),
        Path::new("/tmp/work"),
        45678,
        "glassbox-test123",
        None,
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

#[test]
fn har_redaction_closes_depth_cookie_url_otlp_text_and_error_bypasses() {
    // 1. Deeply nested secret (>16 levels) fails closed
    let mut deep = json!({ "password": "DeepSecretPassword999" });
    for _ in 0..20 {
        deep = json!({ "nested": deep });
    }
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    headers.insert(
        "cookie".into(),
        "session=CookieSecretValue888; cb=https://a.example/?code=123456".into(),
    );
    let b64_query_secret =
        STANDARD.encode(br#"{"api_key":"B64QuerySecret777","event":"click"}"#);
    let mut rec = make_record(
        "api.example.com",
        "/hooks/sk-proj-PathSecretValue666666",
        &format!("session_token=QuerySessionSecret555&q=ghp_QueryTokenSecret444444&data={b64_query_secret}"),
        headers,
        &serde_json::to_vec(&deep).unwrap(),
    );
    rec.url = format!(
        "https://api.example.com/hooks/sk-proj-PathSecretValue666666?session_token=QuerySessionSecret555&q=ghp_QueryTokenSecret444444&data={b64_query_secret}"
    );
    rec.error = Some("Upstream rejected Bearer ErrorHeaderSecret333333".into());

    // 2. OTLP `{key, value}` attribute with credential key
    let mut otlp_headers = BTreeMap::new();
    otlp_headers.insert("content-type".into(), "application/json".into());
    let otlp_rec = make_record(
        "otel.example.com",
        "/v1/traces",
        "",
        otlp_headers,
        br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"api_key","value":{"stringValue":"OtelAttrSecret222"}}]}}]}"#,
    );

    // 3. Unstructured text body with inline password=
    let mut txt_headers = BTreeMap::new();
    txt_headers.insert("content-type".into(), "text/plain".into());
    let txt_rec = make_record(
        "logs.example.com",
        "/log",
        "",
        txt_headers,
        b"login failed password=InlineTextSecret111 ok",
    );

    let har = build_har_log(None, &[rec, otlp_rec, txt_rec]);
    let s = serde_json::to_string(&har).unwrap();
    for secret in [
        "DeepSecretPassword999",
        "CookieSecretValue888",
        "B64QuerySecret777",
        "PathSecretValue666666",
        "QuerySessionSecret555",
        "QueryTokenSecret444444",
        "ErrorHeaderSecret333333",
        "OtelAttrSecret222",
        "InlineTextSecret111",
    ] {
        assert!(!s.contains(secret), "HAR leaked secret '{secret}': {s}");
    }
}

#[tokio::test]
async fn container_proxy_enforces_proxy_auth_and_blocks_private_ssrf() {
    let auth_header = format!("Basic {}", STANDARD.encode("glassbox:unit-secret-xyz"));
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions {
        required_proxy_auth: Some(auth_header.clone()),
        block_private_upstreams: true,
        ..Default::default()
    })
    .await
    .unwrap();

    // 1. Missing Proxy-Authorization -> 407
    let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    c1.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r1 = String::new();
    c1.read_to_string(&mut r1).await.unwrap();
    assert!(r1.starts_with("HTTP/1.1 407"), "expected 407, got: {r1}");

    // 2. Valid auth targeting host loopback on another port -> 403 SSRF block
    let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    c2.write_all(
        format!(
            "GET http://127.0.0.1:9/admin HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: {auth_header}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut r2 = String::new();
    c2.read_to_string(&mut r2).await.unwrap();
    assert!(r2.starts_with("HTTP/1.1 403"), "expected 403 SSRF block, got: {r2}");

    // 3. Valid auth CONNECT targeting cloud metadata 169.254.169.254 -> 403 SSRF block
    let mut c3 = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    c3.write_all(
        format!(
            "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\nProxy-Authorization: {auth_header}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut r3 = [0u8; 512];
    let n3 = c3.read(&mut r3).await.unwrap();
    let r3s = String::from_utf8_lossy(&r3[..n3]);
    assert!(r3s.starts_with("HTTP/1.1 403"), "expected 403 on metadata CONNECT, got: {r3s}");

    let _ = proxy.stop().await;
}

#[test]
fn opt_out_edge_cases_cover_unhealthy_baseline_non_telemetry_early_exit_and_failure() {
    let mf = sample_manifest("edge-app", "1.0.0");
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());

    // 1. Baseline with non-telemetry domain (update check / generic API, 0 telemetry domains) -> NotApplicable
    let non_tel = make_record("api.example.com", "/version", "", headers.clone(), br#"{"v":1}"#);
    let base_non_tel = build_telemetry_report(&mf, &[non_tel]);
    let na = evaluate_opt_out(&base_non_tel, &base_non_tel, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(na.status, OptOutStatus::NotApplicable);
    assert!(!na.status_label.is_empty());

    // 2. Unhealthy baseline (truncated) -> Inconclusive
    let tel_rec = make_record(
        "us.i.posthog.com",
        "/capture",
        "",
        headers,
        br#"{"distinct_id":"u1"}"#,
    );
    let mut trunc_mf = mf.clone();
    trunc_mf.truncated_records = 3;
    let base_degraded = build_telemetry_report(&trunc_mf, std::slice::from_ref(&tel_rec));
    let clean_silent = build_telemetry_report(&mf, &[]);
    let inc1 = evaluate_opt_out(&base_degraded, &clean_silent, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(inc1.status, OptOutStatus::Inconclusive);

    // 3. Opt-out run that exited early / degraded with 0 requests -> Inconclusive (NEVER Respected!)
    let mut early_mf = mf.clone();
    early_mf.scenarios.push(glassbox::types::ScenarioRunSummary {
        name: "audit".into(),
        command: "app".into(),
        started_at: "2026-12-01T00:00:00Z".into(),
        duration_ms: 10,
        exit_code: Some(1),
        timed_out: false,
        user_stopped: false,
    });
    let base_ok = build_telemetry_report(&mf, &[tel_rec]);
    let opt_failed = build_telemetry_report(&early_mf, &[]);
    let inc2 = evaluate_opt_out(&base_ok, &opt_failed, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(inc2.status, OptOutStatus::Inconclusive);

    // 4. Helper when opt-out run itself fails to spawn
    let inc3 = inconclusive_opt_out(&base_ok, vec!["DO_NOT_TRACK".into()], "spawn failed".into());
    assert_eq!(inc3.status, OptOutStatus::Inconclusive);
    assert_eq!(inc3.status_label, "Opt-out inconclusive");
    assert_eq!(inc3.baseline_telemetry_domains, 1);
}

#[test]
fn otlp_metrics_gauge_zero_attr_and_decoder_strictness() {
    // 1. OTLP ExportMetricsServiceRequest with Gauge -> NumberDataPoint -> attributes (field 7)
    let mut dp = Vec::new();
    pb_bytes(7, &pb_otlp_kv_string("user.email", "metric@example.com"), &mut dp);
    let mut gauge = Vec::new();
    pb_bytes(1, &dp, &mut gauge);
    let mut metric = Vec::new();
    pb_bytes(1, b"cli.runs", &mut metric);
    pb_bytes(5, &gauge, &mut metric);
    let mut scope_metrics = Vec::new();
    pb_bytes(2, &metric, &mut scope_metrics);
    let mut res_metrics = Vec::new();
    pb_bytes(2, &scope_metrics, &mut res_metrics);
    let mut req = Vec::new();
    pb_bytes(1, &res_metrics, &mut req);

    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/x-protobuf".into());
    let dec = decode_request_body_for_path(&req, &headers, Some("/v1/metrics"));
    assert_eq!(dec.format, PayloadFormat::OtlpProtobuf);
    let mf = sample_manifest("otel-metrics", "1.0.0");
    let rec = make_record("otel.example.com", "/v1/metrics", "", headers.clone(), &req);
    let rep = build_telemetry_report(&mf, &[rec]);
    assert!(rep
        .fields
        .iter()
        .any(|f| f.path == "otel.user.email" && f.category == FieldRiskCategory::UserIdentity));

    // 2. Valid 0-attribute OTLP Trace on /v1/traces still decodes as OtlpProtobuf
    let mut span = Vec::new();
    pb_bytes(5, b"empty.span", &mut span);
    let mut ss = Vec::new();
    pb_bytes(2, &span, &mut ss);
    let mut rs = Vec::new();
    pb_bytes(2, &ss, &mut rs);
    let mut empty_trace = Vec::new();
    pb_bytes(1, &rs, &mut empty_trace);
    let dec_zero = decode_request_body_for_path(&empty_trace, &headers, Some("/v1/traces"));
    assert_eq!(dec_zero.format, PayloadFormat::OtlpProtobuf);
    let dec_grpc_exact = decode_request_body_for_path(
        &empty_trace,
        &headers,
        Some("/opentelemetry.proto.collector.trace.v1.TraceService/Export"),
    );
    assert_eq!(dec_grpc_exact.format, PayloadFormat::OtlpProtobuf);
    let dec_non_otlp_path =
        decode_request_body_for_path(&empty_trace, &headers, Some("/custom/v1/traces"));
    assert_ne!(dec_non_otlp_path.format, PayloadFormat::OtlpProtobuf);
    let dec_trailing_slash =
        decode_request_body_for_path(&empty_trace, &headers, Some("/v1/traces/"));
    assert_ne!(dec_trailing_slash.format, PayloadFormat::OtlpProtobuf);

    // Declared application/grpc+json parses gRPC-framed strict JSON only and rejects protobuf wire bytes
    let mut grpc_json_h = BTreeMap::new();
    grpc_json_h.insert("content-type".into(), "application/grpc+json".into());
    let json_msg = br#"{"event":"ping"}"#;
    let mut grpc_json_frame = vec![0u8];
    grpc_json_frame.extend_from_slice(&(json_msg.len() as u32).to_be_bytes());
    grpc_json_frame.extend_from_slice(json_msg);
    let dec_grpc_json = decode_request_body(&grpc_json_frame, &grpc_json_h);
    assert_eq!(dec_grpc_json.format, PayloadFormat::Grpc);
    assert_eq!(dec_grpc_json.structured.unwrap()["event"], "ping");

    let mut grpc_pb_as_json = vec![0u8];
    grpc_pb_as_json.extend_from_slice(&(empty_trace.len() as u32).to_be_bytes());
    grpc_pb_as_json.extend_from_slice(&empty_trace);
    let dec_grpc_bad_json = decode_request_body(&grpc_pb_as_json, &grpc_json_h);
    assert_eq!(dec_grpc_bad_json.format, PayloadFormat::Binary);
    assert!(!dec_grpc_bad_json.decode_warnings.is_empty());

    // 3. Declared application/cbor scalar succeeds; malformed declared application/cbor returns Binary (not Text!)
    let mut cbor_h = BTreeMap::new();
    cbor_h.insert("content-type".into(), "application/cbor".into());
    let dec_scalar = decode_request_body(&[0x18, 0x2a], &cbor_h); // uint 42
    assert_eq!(dec_scalar.format, PayloadFormat::Cbor);
    assert_eq!(dec_scalar.structured.unwrap(), 42);

    let dec_bad_cbor = decode_request_body(b"plain ascii text not cbor", &cbor_h);
    assert_eq!(dec_bad_cbor.format, PayloadFormat::Binary);
    assert!(!dec_bad_cbor.decode_warnings.is_empty());

    // 4. Protobuf 10th-byte varint overflow is rejected
    let overflow_varint = [0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
    let dec_ovf = decode_request_body(&overflow_varint, &headers);
    assert_eq!(dec_ovf.format, PayloadFormat::Binary);
}

#[tokio::test]
async fn cancel_wins_over_simultaneous_stop_and_ui_rejects_interactive_opt_out() {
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
        slug: "race-demo".into(),
        name: "Race Demo".into(),
        kind: TargetKind::Cli,
        description: "Cancel vs Stop test".into(),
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
    let (_cancel_tx, cancel_rx) = watch::channel(true);
    let (_stop_tx, stop_rx) = watch::channel(true);
    let res = run_clean_room_capture_with_options(
        &profile,
        &profile.versions[0],
        tmp.path(),
        CaptureOptions {
            cancel_rx: Some(cancel_rx),
            stop_rx: Some(stop_rx),
            ..Default::default()
        },
    )
    .await;
    assert!(res.is_err(), "cancel_rx must take precedence over stop_rx");

    // UI rejects interactive + verifyOptOut with 400
    let mut srv = start_ui_server(tmp.path().to_path_buf(), 0).await.unwrap();
    let addr = format!("127.0.0.1:{}", srv.port);
    let body = r#"{"command":"node","args":["-v"],"interactive":true,"verifyOptOut":true}"#;
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!(
            "POST /api/audit HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nX-Glassbox-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            srv.token,
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 400"), "expected 400, got: {raw}");
    srv.stop().await;
}

#[test]
fn r3_council_regressions_cover_cookie_sample_b64gzip_optout_cbor_and_npm_shorthand() {
    // 1. Report sample_value does NOT leak cookie secret when cookie also contains a URL with ?token=
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    headers.insert(
        "cookie".into(),
        "sid=ReportCookieSecret999; next=https://app.example/?token=abcd1234".into(),
    );
    let mf = sample_manifest("r3-sec", "1.0.0");
    let rec = make_record("api.example.com", "/me", "", headers, br#"{"ok":true}"#);
    let rep = build_telemetry_report(&mf, &[rec]);
    let rep_json = serde_json::to_string(&rep).unwrap();
    assert!(!rep_json.contains("ReportCookieSecret999"));

    // 2. base64(gzip(JSON)) query beacon is decompressed and redacted in HAR export
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"api_key":"GzipBeaconSecret888","event":"ping"}"#)
        .unwrap();
    let gz_b64 = STANDARD.encode(gz.finish().unwrap());
    let mut gz_rec = make_record(
        "us.i.posthog.com",
        "/e",
        &format!("data={gz_b64}"),
        BTreeMap::new(),
        b"",
    );
    gz_rec.url = format!("https://us.i.posthog.com/e?data={gz_b64}");
    let har = build_har_log(None, &[gz_rec]);
    let har_str = serde_json::to_string(&har).unwrap();
    assert!(!har_str.contains("GzipBeaconSecret888"));

    // 3. Opt-out NotApplicable label distinguishes offline vs non-telemetry, and non-telemetry
    //    fluctuation does NOT falsely trigger PartiallyRespected.
    let mut jh = BTreeMap::new();
    jh.insert("content-type".into(), "application/json".into());
    let api1 = make_record("api.example.com", "/v1", "", jh.clone(), br#"{"a":1}"#);
    let api2 = make_record("api.example.com", "/v2", "", jh.clone(), br#"{"a":2}"#);
    let tel = make_record(
        "us.i.posthog.com",
        "/capture",
        "",
        jh.clone(),
        br#"{"distinct_id":"u1"}"#,
    );
    let base_non_tel = build_telemetry_report(&mf, std::slice::from_ref(&api1));
    let na_non_tel = evaluate_opt_out(&base_non_tel, &base_non_tel, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(na_non_tel.status, OptOutStatus::NotApplicable);
    assert_eq!(na_non_tel.status_label, "No telemetry to opt out of");

    let base_mixed = build_telemetry_report(&mf, &[api1.clone(), api2, tel.clone()]);
    let opt_same_tel = build_telemetry_report(&mf, &[api1, tel]);
    let ignored_verdict = evaluate_opt_out(&base_mixed, &opt_same_tel, vec!["DO_NOT_TRACK".into()]);
    assert_eq!(
        ignored_verdict.status,
        OptOutStatus::Ignored,
        "dropping a non-telemetry request must not fake PartiallyRespected"
    );

    // 4. CBOR collision preserves original array value intact via #2 disambiguation
    // Map len 2: 0x01 -> [10, 20], "1" -> 99
    let cbor_collide = [0xa2, 0x01, 0x82, 0x0a, 0x14, 0x61, b'1', 0x18, 0x63];
    let mut cbor_h = BTreeMap::new();
    cbor_h.insert("content-type".into(), "application/cbor".into());
    let dec_cbor = decode_request_body(&cbor_collide, &cbor_h);
    assert_eq!(dec_cbor.format, PayloadFormat::Cbor);
    let val = dec_cbor.structured.unwrap();
    assert_eq!(val["1"], json!([10, 20]));
    assert_eq!(val["1#2"], json!(99));

    // 5. Declared invalid application/json (including non-UTF-8 / binary CBOR bytes) does not
    //    silently become Form/Text or fall through to binary sniffers
    let dec_bad_json = decode_request_body(b"a=1&b=2", &jh);
    assert_eq!(dec_bad_json.format, PayloadFormat::Binary);
    assert!(!dec_bad_json.decode_warnings.is_empty());

    let dec_non_utf8_json = decode_request_body(b"{\"a\":\"\xff\xfe\"}", &jh);
    assert_eq!(dec_non_utf8_json.format, PayloadFormat::Binary);
    assert!(!dec_non_utf8_json.decode_warnings.is_empty());

    let dec_cbor_as_json = decode_request_body(&[0xa1, 0x61, b'a', 0x01], &jh);
    assert_eq!(dec_cbor_as_json.format, PayloadFormat::Binary);
    assert!(!dec_cbor_as_json.decode_warnings.is_empty());

    // 6. CLI --npm rejects GitHub `owner/repo` shorthand
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_glassbox"))
        .args(["audit", "--npm", "attacker/repo"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "--npm attacker/repo must be rejected");
}
