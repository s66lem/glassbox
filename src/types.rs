use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Cli,
    Desktop,
    Electron,
    Extension,
}

impl TargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Desktop => "desktop",
            Self::Electron => "electron",
            Self::Extension => "extension",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    CaVerified,
    SpkiPinned,
    InsecureFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessAttribution {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureOutcome {
    Inspected,
    TlsBlocked,
    InterruptedConnect,
    UploadFailed,
    UnexpectedUpgrade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureRecord {
    pub id: String,
    pub timestamp: String,
    pub elapsed_ms: u64,
    pub scenario: String,
    pub protocol: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: String,
    pub request_headers: BTreeMap<String, String>,
    pub request_body_base64: String,
    pub request_body_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body_bytes: Option<usize>,
    pub duration_ms: u64,
    pub process: ProcessAttribution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<CaptureOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRoomInfo {
    pub isolated_home: bool,
    /// Honest isolation level: "env_sandbox" (temp HOME/APPDATA/TEMP + Job Object; not an OS container/VM).
    #[serde(default = "default_isolation_level")]
    pub isolation_level: String,
    #[serde(default)]
    pub os_container: bool,
    pub ca_fingerprint_sha256: String,
}

fn default_isolation_level() -> String {
    "env_sandbox".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioRunSummary {
    pub name: String,
    pub command: String,
    pub started_at: String,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    #[serde(default)]
    pub user_stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    #[default]
    Env,
    Docker,
    Podman,
}

impl SandboxMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyBypassEndpoint {
    pub protocol: String,
    pub remote_addr: String,
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

impl ProxyBypassEndpoint {
    pub fn display_endpoint(&self) -> String {
        if self.remote_addr.contains(':') && !self.remote_addr.starts_with('[') {
            format!("{}:[{}]:{}", self.protocol, self.remote_addr, self.remote_port)
        } else {
            format!("{}:{}:{}", self.protocol, self.remote_addr, self.remote_port)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptOutStatus {
    Respected,
    PartiallyRespected,
    Ignored,
    NotApplicable,
    Inconclusive,
}

impl OptOutStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Respected => "respected",
            Self::PartiallyRespected => "partially_respected",
            Self::Ignored => "ignored",
            Self::NotApplicable => "not_applicable",
            Self::Inconclusive => "inconclusive",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Respected => "Opt-out respected",
            Self::PartiallyRespected => "Opt-out partially respected",
            Self::Ignored => "Opt-out ignored",
            Self::NotApplicable => "No telemetry to opt out of",
            Self::Inconclusive => "Opt-out inconclusive",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptOutVerification {
    pub status: OptOutStatus,
    #[serde(default)]
    pub status_label: String,
    pub summary: String,
    pub env_vars_applied: Vec<String>,
    pub baseline_requests: usize,
    pub opt_out_requests: usize,
    pub baseline_telemetry_domains: usize,
    pub opt_out_telemetry_domains: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opt_out_score: Option<u8>,
    #[serde(default)]
    pub silenced_domains: Vec<String>,
    #[serde(default)]
    pub remaining_telemetry_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureManifest {
    pub schema_version: String,
    pub run_id: String,
    pub app_slug: String,
    pub app_name: String,
    pub app_kind: TargetKind,
    pub version: String,
    pub captured_at: String,
    pub platform: String,
    pub arch: String,
    pub runtime: String,
    pub proxy_backend: String,
    pub tls_mode: TlsMode,
    pub clean_room: CleanRoomInfo,
    pub scenarios: Vec<ScenarioRunSummary>,
    pub total_requests: usize,
    pub total_request_bytes: usize,
    #[serde(default)]
    pub truncated_records: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypassed_proxy_endpoints: Vec<ProxyBypassEndpoint>,
    pub records_file: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadEncoding {
    Identity,
    Gzip,
    Deflate,
    Br,
    Zstd,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadFormat {
    Empty,
    Json,
    Ndjson,
    SentryEnvelope,
    Graphql,
    Form,
    Multipart,
    Msgpack,
    Cbor,
    Protobuf,
    OtlpProtobuf,
    Grpc,
    Text,
    Binary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedPayload {
    pub encodings: Vec<PayloadEncoding>,
    pub format: PayloadFormat,
    pub raw_bytes: usize,
    pub decoded_bytes: usize,
    pub structured: Option<serde_json::Value>,
    pub decode_warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRiskCategory {
    UserIdentity,
    DeviceFingerprint,
    SessionTracking,
    UsageBehavior,
    EnvironmentContext,
    NetworkMetadata,
    Other,
}

impl FieldRiskCategory {
    pub const ALL_ORDERED: [Self; 7] = [
        Self::UserIdentity,
        Self::DeviceFingerprint,
        Self::SessionTracking,
        Self::UsageBehavior,
        Self::EnvironmentContext,
        Self::NetworkMetadata,
        Self::Other,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserIdentity => "user_identity",
            Self::DeviceFingerprint => "device_fingerprint",
            Self::SessionTracking => "session_tracking",
            Self::UsageBehavior => "usage_behavior",
            Self::EnvironmentContext => "environment_context",
            Self::NetworkMetadata => "network_metadata",
            Self::Other => "other",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::UserIdentity => "user identity / path metadata",
            Self::DeviceFingerprint => "device/machine fingerprint data",
            Self::SessionTracking => "persistent or session tracking IDs",
            Self::UsageBehavior => "command and feature usage behavior",
            Self::EnvironmentContext => "OS, runtime, and version context",
            Self::NetworkMetadata => "network/HTTP metadata",
            Self::Other => "additional structured fields",
        }
    }

    pub fn is_high_sensitivity(&self) -> bool {
        matches!(
            self,
            Self::UserIdentity | Self::DeviceFingerprint | Self::SessionTracking
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainCategory {
    Telemetry,
    Analytics,
    CrashReporting,
    FeatureFlags,
    UpdateCheck,
    Registry,
    AuthOrApi,
    Unknown,
}

impl DomainCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Telemetry => "telemetry",
            Self::Analytics => "analytics",
            Self::CrashReporting => "crash_reporting",
            Self::FeatureFlags => "feature_flags",
            Self::UpdateCheck => "update_check",
            Self::Registry => "registry",
            Self::AuthOrApi => "auth_or_api",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_telemetry_like(&self) -> bool {
        matches!(
            self,
            Self::Telemetry | Self::Analytics | Self::CrashReporting | Self::FeatureFlags
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainInfo {
    pub host: String,
    pub vendor: String,
    pub category: DomainCategory,
    pub purpose: String,
    pub known: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedField {
    pub path: String,
    pub source: String,
    pub types: Vec<String>,
    pub occurrences: usize,
    pub sample_values: Vec<String>,
    pub max_entropy: f64,
    pub category: FieldRiskCategory,
    pub reason: String,
    pub hosts: Vec<String>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSummary {
    pub key: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub requests: usize,
    pub request_bytes: usize,
    pub formats: Vec<PayloadFormat>,
    pub encodings: Vec<PayloadEncoding>,
    pub scenarios: Vec<String>,
    pub processes: Vec<String>,
    pub field_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainSummary {
    pub host: String,
    pub vendor: String,
    pub category: DomainCategory,
    pub purpose: String,
    pub known: bool,
    pub requests: usize,
    pub request_bytes: usize,
    pub endpoints: Vec<String>,
    pub field_count: usize,
    pub categories_present: Vec<FieldRiskCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisclosureItem {
    pub severity: String,
    pub host: String,
    pub vendor: String,
    pub category: DomainCategory,
    pub summary: String,
    #[serde(default)]
    pub plain_summary: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunHealth {
    #[default]
    Ok,
    Degraded,
    Failed,
}

impl RunHealth {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalBucket {
    pub title: String,
    pub level: String, // "safe" | "watch" | "concerning"
    pub status: String,
    pub details: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalSummary {
    pub grade_label: String,
    pub grade_level: String, // "safe" | "watch" | "concerning" | "inconclusive"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_score: Option<u8>,
    #[serde(default)]
    pub privacy_grade: String, // "A" | "B" | "C" | "D" | "F" | "—"
    #[serde(default)]
    pub score_provisional: bool,
    #[serde(default)]
    pub score_breakdown: Vec<String>,
    #[serde(default)]
    pub caught_line: String,
    pub bottom_line: String,
    pub buckets: Vec<NormalBucket>,
    pub what_you_can_do: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryStatus {
    Silent,
    Incomplete,
    Minimal,
    Active,
    Heavy,
}

impl TelemetryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::Incomplete => "incomplete",
            Self::Minimal => "minimal",
            Self::Active => "active",
            Self::Heavy => "heavy",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSummary {
    pub total_requests: usize,
    pub total_request_bytes: usize,
    pub unique_domains: usize,
    pub telemetry_domains: usize,
    pub unique_endpoints: usize,
    pub unique_fields: usize,
    pub telemetry_status: TelemetryStatus,
    pub risk_breakdown: BTreeMap<FieldRiskCategory, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryReport {
    pub schema_version: String,
    pub generated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub app_slug: String,
    pub app_name: String,
    pub app_kind: TargetKind,
    pub version: String,
    pub captured_at: String,
    pub platform: String,
    pub arch: String,
    pub proxy_backend: String,
    pub scenarios: Vec<ScenarioRunSummary>,
    #[serde(default)]
    pub health: RunHealth,
    #[serde(default)]
    pub health_notes: Vec<String>,
    #[serde(default)]
    pub tls_blocked_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypassed_proxy_endpoints: Vec<ProxyBypassEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opt_out_verification: Option<OptOutVerification>,
    pub summary: ReportSummary,
    #[serde(default)]
    pub normal_summary: NormalSummary,
    pub disclosures: Vec<DisclosureItem>,
    pub domains: Vec<DomainSummary>,
    pub endpoints: Vec<EndpointSummary>,
    pub fields: Vec<NormalizedField>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffVerdict {
    Inconclusive,
    Clean,
    Unchanged,
    Improved,
    MinorChange,
    NotableIncrease,
    PrivacyRegression,
}

impl DiffVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Inconclusive => "inconclusive",
            Self::Clean => "clean",
            Self::Unchanged => "unchanged",
            Self::Improved => "improved",
            Self::MinorChange => "minor_change",
            Self::NotableIncrease => "notable_increase",
            Self::PrivacyRegression => "privacy_regression",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Clean => "CLEAN",
            Self::Unchanged => "UNCHANGED",
            Self::Improved => "IMPROVED",
            Self::MinorChange => "MINOR CHANGE",
            Self::NotableIncrease => "NOTABLE INCREASE",
            Self::PrivacyRegression => "PRIVACY REGRESSION",
        }
    }

    pub fn plain_badge(&self) -> &'static str {
        match self {
            Self::Inconclusive => "Could not compare",
            Self::Clean => "Quiet (no data sent)",
            Self::Unchanged => "No change",
            Self::Improved => "Better for privacy",
            Self::MinorChange => "Small change",
            Self::NotableIncrease => "Sends more data",
            Self::PrivacyRegression => "Watch out: new tracking",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainDiffSection {
    pub added: Vec<DomainSummary>,
    pub removed: Vec<DomainSummary>,
    pub unchanged_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointDiffSection {
    pub added: Vec<EndpointSummary>,
    pub removed: Vec<EndpointSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldTypeChange {
    pub path: String,
    pub from_types: Vec<String>,
    pub to_types: Vec<String>,
    pub category: FieldRiskCategory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldDiffSection {
    pub added: Vec<NormalizedField>,
    pub removed: Vec<NormalizedField>,
    pub type_changed: Vec<FieldTypeChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeDiffSection {
    pub from_requests: usize,
    pub to_requests: usize,
    pub request_delta: isize,
    pub request_delta_pct: Option<f64>,
    pub from_bytes: usize,
    pub to_bytes: usize,
    pub bytes_delta: isize,
    pub bytes_delta_pct: Option<f64>,
    pub cadence_spike: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionDiff {
    pub schema_version: String,
    pub generated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_app_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_app_name: Option<String>,
    pub app_slug: String,
    pub app_name: String,
    pub from_version: String,
    pub to_version: String,
    pub verdict: DiffVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_delta: Option<i16>,
    pub headline: String,
    #[serde(default)]
    pub plain_headline: String,
    pub highlights: Vec<String>,
    #[serde(default)]
    pub plain_highlights: Vec<String>,
    pub domains: DomainDiffSection,
    pub endpoints: EndpointDiffSection,
    pub fields: FieldDiffSection,
    pub volume: VolumeDiffSection,
}

impl VersionDiff {
    pub fn effective_from_slug(&self) -> &str {
        self.from_app_slug.as_deref().unwrap_or(&self.app_slug)
    }

    pub fn effective_from_name(&self) -> &str {
        self.from_app_name.as_deref().unwrap_or(&self.app_name)
    }

    pub fn is_cross_app(&self) -> bool {
        self.effective_from_slug() != self.app_slug
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetScenarioSpec {
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub idle_hold_ms: Option<u64>,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub fixture_files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetVersionSpec {
    pub version: String,
    #[serde(default)]
    pub npm_package: Option<String>,
    #[serde(default)]
    pub bin: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub electron: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetProfile {
    pub slug: String,
    pub name: String,
    pub kind: TargetKind,
    pub description: String,
    #[serde(default)]
    pub homepage: Option<String>,
    pub versions: Vec<TargetVersionSpec>,
    pub scenarios: Vec<TargetScenarioSpec>,
}
