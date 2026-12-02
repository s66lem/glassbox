use base64::Engine as _;
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::classifier::domains::classify_domain;
use glassbox::classifier::fields::classify_field;
use glassbox::decoder::normalizer::shannon_entropy;
use glassbox::types::{
    CaptureManifest, CaptureRecord, CleanRoomInfo, DomainCategory, FieldRiskCategory,
    NormalizedField, ProcessAttribution, TargetKind, TelemetryReport, TlsMode,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[test]
fn known_vendors_take_precedence_over_domain_heuristics() {
    use DomainCategory::*;

    let cases = [
        ("api.honeycomb.io", "Honeycomb", Telemetry),
        ("api.rollbar.com", "Rollbar", CrashReporting),
        ("nom.telemetrydeck.com", "TelemetryDeck", Analytics),
        ("plausible.io", "Plausible", Analytics),
        ("scarf.sh", "Scarf", Analytics),
        ("heapanalytics.com", "Heap", Analytics),
        ("fullstory.com", "FullStory", Analytics),
        ("intercom.io", "Intercom", Analytics),
        ("pendo.io", "Pendo", Analytics),
        (
            "firebaseinstallations.googleapis.com",
            "Firebase",
            Telemetry,
        ),
        (
            "crashlyticsreports-pa.googleapis.com",
            "Firebase Crashlytics",
            CrashReporting,
        ),
        ("app-measurement.com", "Firebase", Analytics),
        ("in.appcenter.ms", "Microsoft (App Center)", Telemetry),
        ("logrocket.com", "LogRocket", Analytics),
        ("lr-ingest.io", "LogRocket", Analytics),
        ("newrelic.com", "New Relic", Telemetry),
        ("bam.nr-data.net", "New Relic", Telemetry),
        ("otlp-gateway.grafana.net", "Grafana Cloud", Telemetry),
        ("ingest.signalfx.com", "Splunk (SignalFx)", Telemetry),
        ("raygun.com", "Raygun", CrashReporting),
        ("backtrace.io", "Backtrace", CrashReporting),
        ("API2.Cursor.SH", "Cursor", AuthOrApi),
        ("cursor.sh", "Cursor", AuthOrApi),
        ("api.anthropic.com", "Anthropic", AuthOrApi),
        ("api.openai.com", "OpenAI", AuthOrApi),
        (
            "copilot-telemetry.githubusercontent.com",
            "GitHub Copilot",
            Telemetry,
        ),
        ("api.githubcopilot.com", "GitHub Copilot", AuthOrApi),
        ("bun.sh", "Bun", UpdateCheck),
        ("dl.deno.land", "Deno", UpdateCheck),
        ("crates.io", "crates.io", Registry),
        ("index.crates.io", "crates.io", Registry),
        ("rubygems.org", "RubyGems", Registry),
        ("api.nuget.org", "NuGet", Registry),
        ("formulae.brew.sh", "Homebrew", Registry),
        ("objects.githubusercontent.com", "GitHub", UpdateCheck),
        ("update.electronjs.org", "Electron", UpdateCheck),
        ("dns.google", "Google Public DNS", AuthOrApi),
        ("cloudflare-dns.com", "Cloudflare", AuthOrApi),
        ("dns.quad9.net", "Quad9", AuthOrApi),
        ("checkpoint.prisma.io", "Prisma", Telemetry),
        ("app.posthog.com", "PostHog", Analytics),
        ("o1.ingest.sentry.io", "Sentry", CrashReporting),
        ("registry.npmjs.org", "npm / GitHub", Registry),
        ("api.github.com", "GitHub", UpdateCheck),
    ];
    for (host, vendor, category) in cases {
        let domain = classify_domain(host);
        assert!(domain.known, "{host}");
        assert_eq!(domain.host, host.to_ascii_lowercase());
        assert_eq!(domain.vendor, vendor, "{host}");
        assert_eq!(domain.category, category, "{host}");
        assert!(!domain.purpose.is_empty(), "{host}");
    }

    for (host, category) in [
        ("collector.example.com", Analytics),
        ("telemetry.rollbar.com.example", Telemetry),
        ("notcursor.sh", Unknown),
        ("example.org", Unknown),
    ] {
        let domain = classify_domain(host);
        assert!(!domain.known, "{host}");
        assert_eq!(domain.category, category, "{host}");
    }
}

#[test]
fn flattens_otlp_resource_scope_span_and_log_attributes() {
    use FieldRiskCategory::*;

    let report = report_for(
        json!({
            "resourceSpans": [{
                "resource": {"attributes": [
                    {"key": "host.id", "value": {"stringValue": "host-123"}},
                    {"key": "host.arch", "value": {"stringValue": "amd64"}},
                    {"key": "os.type", "value": {"stringValue": "windows"}},
                    {"key": "os.version", "value": {"stringValue": "11"}},
                    {"key": "service.name", "value": {"stringValue": "desktop-agent"}}
                ]},
                "scopeSpans": [{
                    "scope": {"attributes": [
                        {"key": "telemetry.sdk.language", "value": {"stringValue": "rust"}}
                    ]},
                    "spans": [{
                        "attributes": [
                            {"key": "device.id", "value": {"stringValue": "device-42"}},
                            {"key": "enduser.id", "value": {"stringValue": "account-42"}},
                            {"key": "retry-count", "value": {"intValue": "9223372036854775807"}},
                            {"key": "sample-rate", "value": {"doubleValue": 0.25}},
                            {"key": "recorded", "value": {"boolValue": true}}
                        ]
                    }]
                }]
            }],
            "resourceLogs": [{
                "scopeLogs": [{
                    "logRecords": [{
                        "attributes": [
                            {"key": "host.id", "value": {"stringValue": "host-123"}},
                            {"key": "user.email", "value": {"arrayValue": {"values": [
                                {"stringValue": "alice@example.com"},
                                {"stringValue": "bob@example.com"}
                            ]}}},
                            {"key": "tags", "value": {"arrayValue": {"values": []}}}
                        ]
                    }]
                }]
            }],
            "attributes": [
                {"key": "top-level", "value": {"stringValue": "seen"}},
                {"key": "color", "value": "blue"}
            ]
        }),
        [],
        "",
    );

    for (path, category, value_type, samples) in [
        (
            "otel.host.id",
            DeviceFingerprint,
            "string",
            &["host-123"][..],
        ),
        ("otel.host.arch", EnvironmentContext, "string", &["amd64"]),
        ("otel.os.type", EnvironmentContext, "string", &["windows"]),
        ("otel.os.version", EnvironmentContext, "string", &["11"]),
        (
            "otel.service.name",
            EnvironmentContext,
            "string",
            &["desktop-agent"],
        ),
        (
            "otel.telemetry.sdk.language",
            EnvironmentContext,
            "string",
            &["rust"],
        ),
        (
            "otel.device.id",
            DeviceFingerprint,
            "string",
            &["device-42"],
        ),
        ("otel.enduser.id", UserIdentity, "string", &["account-42"]),
        (
            "otel.retry-count",
            Other,
            "number",
            &["9223372036854775807"],
        ),
        ("otel.sample-rate", Other, "number", &["0.25"]),
        ("otel.recorded", Other, "boolean", &["true"]),
        (
            "otel.user.email",
            UserIdentity,
            "string",
            &["alice@example.com", "bob@example.com"],
        ),
        ("otel.tags", Other, "empty_array", &["[]"]),
        ("otel.top-level", Other, "string", &["seen"]),
        ("attributes[].value", Other, "string", &["blue"]),
    ] {
        let field = field(&report, path);
        assert_eq!(field.category, category, "{path}");
        assert_eq!(field.types, [value_type], "{path}");
        assert_eq!(field.sample_values, samples, "{path}");
    }
    assert_eq!(field(&report, "otel.host.id").occurrences, 2);
    assert!(report
        .fields
        .iter()
        .all(|field| !field.path.starts_with("resource")));
}

#[test]
fn redacts_credentials_before_storing_report_samples() {
    const BEARER: &str = "Bearer SyntheticBearerValue987xyz";
    const BASIC: &str = "basic c3ludGhldGljOmNyZWRlbnRpYWw=";
    const COOKIE: &str = "session=synthetic-cookie-value; theme=dark";
    const API_KEY: &str = "ghp_SyntheticApiKey9784xyz";
    const AUTH_TOKEN: &str = "synthetic-header-token77";
    const JWT: &str = "eyJSyntheticHeader.SyntheticPayload.SyntheticSignature";
    const PASSWORD: &str = "fake-password";
    const OTLP_SECRET: &str = "synthetic-otlp-secret";
    const QUERY_TOKEN: &str = "synthetic-query-token";

    let prefixed_tokens = [
        ("githubOauth", "gho_Synthetic", "gho_...[redacted]"),
        (
            "githubFineGrained",
            "github_pat_Synthetic",
            "github_pat_...[redacted]",
        ),
        ("openaiToken", "sk-SyntheticKey99", "sk-...[redacted]"),
        ("awsToken", "AKIASynthetic", "AKIA...[redacted]"),
        ("slackBot", "xoxb-Synthetic", "xoxb-...[redacted]"),
        ("slackUser", "xoxp-Synthetic", "xoxp-...[redacted]"),
        ("googleToken", "AIzaSynthetic", "AIza...[redacted]"),
    ];
    let mut body = json!({
        "message": format!("Received token {JWT}"),
        "password": PASSWORD,
        "accounts": [{"api_key": "plain-synthetic-api-key"}],
        "access_token": 2098374651_u64,
        "bearer": "opaque-bearer-value",
        "attributes": [{"key": "secret", "value": {"stringValue": OTLP_SECRET}}]
    });
    for (path, raw, _) in prefixed_tokens {
        body[path] = json!(raw);
    }
    let report = report_for(
        body,
        [
            ("Authorization", BEARER),
            ("Proxy-Authorization", BASIC),
            ("Cookie", COOKIE),
            ("X-API-Key", API_KEY),
            ("X-Auth-Token", AUTH_TOKEN),
        ],
        &format!("refresh_token={QUERY_TOKEN}"),
    );
    for (path, raw, preview) in [
        ("header.authorization", BEARER, "Bearer <redacted>"),
        ("header.proxy-authorization", BASIC, "Basic <redacted>"),
        ("header.cookie", COOKIE, "<redacted>"),
        ("header.x-api-key", API_KEY, "ghp_...[redacted]"),
        ("header.x-auth-token", AUTH_TOKEN, "<redacted>"),
        ("password", PASSWORD, "<redacted>"),
        (
            "accounts[].api_key",
            "plain-synthetic-api-key",
            "<redacted>",
        ),
        ("access_token", "2098374651", "<redacted>"),
        ("bearer", "opaque-bearer-value", "<redacted>"),
        ("otel.secret", OTLP_SECRET, "<redacted>"),
        ("query.refresh_token", QUERY_TOKEN, "<redacted>"),
    ]
    .into_iter()
    .chain(prefixed_tokens)
    {
        assert_redacted(&report, path, raw, preview);
        assert_eq!(
            field(&report, path).max_entropy,
            shannon_entropy(raw),
            "{path}"
        );
    }
    assert_redacted(&report, "message", JWT, "eyJ...[redacted]");
    assert_eq!(
        field(&report, "message").max_entropy,
        shannon_entropy(&format!("Received token {JWT}"))
    );
}

fn assert_redacted(report: &TelemetryReport, path: &str, raw: &str, preview: &str) {
    let normalized = field(report, path);
    assert_eq!(
        normalized.category,
        FieldRiskCategory::UserIdentity,
        "{path}"
    );
    assert_eq!(normalized.sample_values, [preview], "{path}");
    assert!(
        report
            .fields
            .iter()
            .flat_map(|f| &f.sample_values)
            .all(|sample| !sample.contains(raw)),
        "raw credential from {path} reached a report sample"
    );
}

#[test]
fn preserves_existing_payload_and_header_classifications() {
    use FieldRiskCategory::*;

    let report = report_for(
        json!({
            "machineId": "fake-machine",
            "sessionId": "fake-session",
            "command": "build",
            "details": ["a", "b"],
            "serviceNameSuffix": "worker",
            "attributes": [{"color": "red"}]
        }),
        [
            ("User-Agent", "Test Agent/1.0"),
            ("X-Client-Id", "client-1"),
        ],
        "",
    );
    for (path, risk, samples) in [
        ("machineId", DeviceFingerprint, &["fake-machine"][..]),
        ("sessionId", SessionTracking, &["fake-session"]),
        ("command", UsageBehavior, &["build"]),
        ("details[]", Other, &["a", "b"]),
        ("serviceNameSuffix", Other, &["worker"]),
        ("attributes[].color", Other, &["red"]),
        ("header.user-agent", EnvironmentContext, &["Test Agent/1.0"]),
        ("header.x-client-id", Other, &["client-1"]),
    ] {
        let field = field(&report, path);
        assert_eq!(field.category, risk, "{path}");
        assert_eq!(field.sample_values, samples, "{path}");
    }
    assert_eq!(
        classify_field("misc", &["person@example.com".into()], 0.0).category,
        UserIdentity
    );
    assert_eq!(
        classify_field(
            "misc",
            &["d94f3a44-72aa-444e-a7ed-0c6cd30c58d5".into()],
            0.0
        )
        .category,
        SessionTracking
    );
}

fn field<'a>(report: &'a TelemetryReport, path: &str) -> &'a NormalizedField {
    report
        .fields
        .iter()
        .find(|field| field.path == path)
        .unwrap_or_else(|| panic!("missing field {path}"))
}

fn report_for<const N: usize>(
    body: Value,
    headers: [(&str, &str); N],
    query: &str,
) -> TelemetryReport {
    let body = serde_json::to_vec(&body).unwrap();
    let mut request_headers = BTreeMap::from([("content-type".into(), "application/json".into())]);
    request_headers.extend(
        headers
            .into_iter()
            .map(|(name, value)| (name.into(), value.into())),
    );
    let record = CaptureRecord {
        id: "request-1".into(),
        timestamp: "2026-11-30T00:00:00Z".into(),
        elapsed_ms: 10,
        scenario: "audit".into(),
        protocol: "https".into(),
        method: "POST".into(),
        url: "https://api.honeycomb.io/v1/traces".into(),
        host: "api.honeycomb.io".into(),
        port: 443,
        path: "/v1/traces".into(),
        query: query.into(),
        request_headers,
        request_body_base64: base64::engine::general_purpose::STANDARD.encode(&body),
        request_body_bytes: body.len(),
        response_status: Some(200),
        response_headers: None,
        response_body_bytes: None,
        duration_ms: 5,
        process: ProcessAttribution {
            pid: None,
            name: None,
            source: "unknown".into(),
        },
        outcome: None,
        error: None,
    };
    let manifest = CaptureManifest {
        schema_version: "1.0".into(),
        run_id: "run-1".into(),
        app_slug: "coverage".into(),
        app_name: "Coverage".into(),
        app_kind: TargetKind::Electron,
        version: "1.0.0".into(),
        captured_at: record.timestamp.clone(),
        platform: "windows".into(),
        arch: "x86_64".into(),
        runtime: "rust".into(),
        proxy_backend: "builtin-rust-mitm".into(),
        tls_mode: TlsMode::CaVerified,
        clean_room: CleanRoomInfo {
            isolated_home: true,
            isolation_level: "env_sandbox".into(),
            os_container: false,
            ca_fingerprint_sha256: "AA".into(),
        },
        scenarios: Vec::new(),
        total_requests: 1,
        total_request_bytes: body.len(),
        records_file: "records.jsonl".into(),
        truncated_records: 0,
        bypassed_proxy_endpoints: Vec::new(),
    };
    build_telemetry_report(&manifest, &[record])
}

#[test]
fn benign_values_do_not_false_positive_while_bypass_vectors_are_redacted() {
    let report = report_for(
        serde_json::json!({
            "plan": "Basic tier",
            "status": "Basic check failed",
            "locale": "sk-SK",
            "client_secret": "super-secret-client-val-999",
            "debug_log": "Authorization: Bearer myVeryLongSecretTokenValue12345"
        }),
        [
            ("x-sentry-auth", "Sentry sentry_key=deadbeef1234567890, sentry_secret=s3cr3tval"),
            ("referer", "https://app.example.com/cb?api_key=live_key_987654321&tab=home"),
        ],
        "",
    );

    let find = |path: &str| {
        report
            .fields
            .iter()
            .find(|f| f.path == path)
            .unwrap_or_else(|| panic!("missing field {path}"))
    };

    // Benign strings must NOT be redacted or promoted to UserIdentity.
    let plan = find("plan");
    assert_eq!(plan.sample_values, vec!["Basic tier"]);
    assert_ne!(plan.category, FieldRiskCategory::UserIdentity);

    let status = find("status");
    assert_eq!(status.sample_values, vec!["Basic check failed"]);
    assert_ne!(status.category, FieldRiskCategory::UserIdentity);

    let locale = find("locale");
    assert_eq!(locale.sample_values, vec!["sk-SK"]);
    assert_eq!(locale.category, FieldRiskCategory::EnvironmentContext);

    // Compound secrets, mid-string Bearer tokens, X-Sentry-Auth, and Referer query secrets MUST redact.
    let cs = find("client_secret");
    assert_eq!(cs.category, FieldRiskCategory::UserIdentity);
    assert_eq!(cs.sample_values, vec!["<redacted>"]);

    let log = find("debug_log");
    assert_eq!(log.category, FieldRiskCategory::UserIdentity);
    assert_eq!(log.sample_values, vec!["Bearer <redacted>"]);

    let sentry = find("header.x-sentry-auth");
    assert_eq!(sentry.category, FieldRiskCategory::UserIdentity);
    assert_eq!(sentry.sample_values, vec!["<redacted>"]);

    let referer = find("header.referer");
    assert_eq!(referer.category, FieldRiskCategory::UserIdentity);
    assert!(referer.sample_values[0].contains("api_key=<redacted>"));
    assert!(!referer.sample_values[0].contains("live_key_987654321"));

    // Trailing-dot FQDN still classifies known vendors.
    let dot_info = classify_domain("events.data.microsoft.com.");
    assert_eq!(dot_info.vendor, "Microsoft");
    assert_eq!(dot_info.category, DomainCategory::Telemetry);
}
