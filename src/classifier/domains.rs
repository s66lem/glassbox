use crate::types::{DomainCategory, DomainInfo};
use regex::RegexSet;
use std::sync::OnceLock;

struct DomainMeta {
    vendor: &'static str,
    category: DomainCategory,
    purpose: &'static str,
    known: bool,
}

struct CompiledDomainRules {
    set: RegexSet,
    meta: Vec<DomainMeta>,
}

fn compiled_rules() -> &'static CompiledDomainRules {
    static RULES: OnceLock<CompiledDomainRules> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str, DomainCategory, &str, bool)] = &[
            (r"(?i)(^|\.)checkpoint\.prisma\.io$", "Prisma", DomainCategory::Telemetry, "CLI usage telemetry and version update check", true),
            (r"(?i)(^|\.)telemetry\.nextjs\.org$", "Vercel (Next.js)", DomainCategory::Telemetry, "Next.js CLI usage telemetry", true),
            (r"(?i)(^|\.)telemetry\.vercel\.com$", "Vercel", DomainCategory::Telemetry, "Vercel / Turborepo CLI telemetry", true),
            (r"(?i)(^|\.)telemetry\.astro\.build$", "Astro", DomainCategory::Telemetry, "Astro CLI usage telemetry", true),
            (r"(?i)(^|\.)telemetry\.nuxt\.com$", "Nuxt", DomainCategory::Telemetry, "Nuxt CLI usage telemetry", true),
            (r"(?i)(^|\.)sparrow\.cloudflare\.com$", "Cloudflare", DomainCategory::Telemetry, "Wrangler / Cloudflare CLI telemetry", true),
            (r"(?i)(^|\.)telemetry\.expo\.dev$", "Expo", DomainCategory::Telemetry, "Expo CLI usage telemetry", true),
            (r"(?i)(^|\.)telemetry\.storybook\.js\.org$", "Storybook", DomainCategory::Telemetry, "Storybook CLI usage telemetry", true),
            (r"(?i)(^|\.)telemetry\.docker\.com$", "Docker", DomainCategory::Telemetry, "Docker Desktop / CLI usage telemetry", true),
            (r"(?i)(^|\.)segment\.(io|com)$", "Twilio Segment", DomainCategory::Analytics, "Third-party product analytics & event router", true),
            (r"(?i)(^|\.)posthog\.com$", "PostHog", DomainCategory::Analytics, "Product analytics, event capture, and feature flags", true),
            (r"(?i)(^|\.)amplitude\.com$", "Amplitude", DomainCategory::Analytics, "Product behavioral analytics", true),
            (r"(?i)(^|\.)mixpanel\.com$", "Mixpanel", DomainCategory::Analytics, "User & event analytics", true),
            (r"(?i)(^|\.)google-analytics\.com$", "Google", DomainCategory::Analytics, "Google Analytics measurement beacon", true),
            (r"(?i)(^|\.)sentry\.io$", "Sentry", DomainCategory::CrashReporting, "Crash reporting, stack traces, and performance traces", true),
            (r"(?i)(^|[.-])datadoghq\.(com|eu)$", "Datadog", DomainCategory::Telemetry, "Application telemetry, logs, and RUM metrics", true),
            (r"(?i)(^|\.)bugsnag\.com$", "Bugsnag", DomainCategory::CrashReporting, "Error & crash reporting", true),
            (r"(?i)(^|\.)statsigapi\.net$|(^|\.)statsig\.com$", "Statsig", DomainCategory::FeatureFlags, "Feature flags, A/B experiments, and event logging", true),
            (r"(?i)(^|\.)launchdarkly\.com$", "LaunchDarkly", DomainCategory::FeatureFlags, "Feature flags and experiment telemetry", true),
            (r"(?i)(^|\.)exp-tas\.com$", "Microsoft", DomainCategory::FeatureFlags, "VS Code / Electron A/B experiment assignment", true),
            (r"(?i)(^|\.)dc\.services\.visualstudio\.com$", "Microsoft (Application Insights)", DomainCategory::Telemetry, "Visual Studio / VS Code / Electron telemetry ingestion", true),
            (r"(?i)(^|\.)events\.data\.microsoft\.com$|(^|\.)vortex\.data\.microsoft\.com$", "Microsoft", DomainCategory::Telemetry, "Microsoft diagnostic & usage telemetry", true),
            (r"(?i)(^|\.)update\.code\.visualstudio\.com$", "Microsoft", DomainCategory::UpdateCheck, "VS Code update check", true),
            (r"(?i)(^|\.)registry\.npmjs\.org$", "npm / GitHub", DomainCategory::Registry, "npm package registry metadata / version check", true),
            (r"(?i)(^|\.)pypi\.org$", "Python Software Foundation", DomainCategory::Registry, "PyPI package metadata / version check", true),
            (r"(?i)(^|\.)api\.github\.com$", "GitHub", DomainCategory::UpdateCheck, "GitHub API / release update check", true),
            (r"(?i)(^|\.)api\.honeycomb\.io$", "Honeycomb", DomainCategory::Telemetry, "Observability events and distributed traces", true),
            (r"(?i)(^|\.)rollbar\.com$", "Rollbar", DomainCategory::CrashReporting, "Application errors and stack traces", true),
            (r"(?i)(^|\.)telemetrydeck\.com$", "TelemetryDeck", DomainCategory::Analytics, "App usage analytics", true),
            (r"(?i)(^|\.)plausible\.io$", "Plausible", DomainCategory::Analytics, "Website analytics and event collection", true),
            (r"(?i)(^|\.)scarf\.sh$", "Scarf", DomainCategory::Analytics, "Software download and usage analytics", true),
            (r"(?i)(^|\.)heapanalytics\.com$", "Heap", DomainCategory::Analytics, "Product analytics and behavioral events", true),
            (r"(?i)(^|\.)fullstory\.com$", "FullStory", DomainCategory::Analytics, "Behavioral analytics and session replay", true),
            (r"(?i)(^|\.)intercom\.io$", "Intercom", DomainCategory::Analytics, "Customer messaging and engagement events", true),
            (r"(?i)(^|\.)pendo\.io$", "Pendo", DomainCategory::Analytics, "Product usage analytics and in-app guidance", true),
            (r"(?i)(^|\.)firebaseinstallations\.googleapis\.com$", "Firebase", DomainCategory::Telemetry, "Firebase installation registration and identification", true),
            (r"(?i)(^|\.)crashlyticsreports-pa\.googleapis\.com$", "Firebase Crashlytics", DomainCategory::CrashReporting, "Firebase Crashlytics report ingestion", true),
            (r"(?i)(^|\.)app-measurement\.com$", "Firebase", DomainCategory::Analytics, "Firebase Analytics app measurement", true),
            (r"(?i)(^|\.)appcenter\.ms$", "Microsoft (App Center)", DomainCategory::Telemetry, "Visual Studio App Center diagnostics and analytics", true),
            (r"(?i)(^|\.)(logrocket\.com|lr-ingest\.io)$", "LogRocket", DomainCategory::Analytics, "Frontend analytics and session replay", true),
            (r"(?i)(^|\.)(newrelic\.com|nr-data\.net)$", "New Relic", DomainCategory::Telemetry, "Application performance monitoring and telemetry", true),
            (r"(?i)(^|\.)grafana\.net$", "Grafana Cloud", DomainCategory::Telemetry, "Hosted metrics, logs, and traces", true),
            (r"(?i)(^|\.)signalfx\.com$", "Splunk (SignalFx)", DomainCategory::Telemetry, "Infrastructure metrics and observability", true),
            (r"(?i)(^|\.)raygun\.com$", "Raygun", DomainCategory::CrashReporting, "Application crash and error reporting", true),
            (r"(?i)(^|\.)backtrace\.io$", "Backtrace", DomainCategory::CrashReporting, "Crash dumps and error reporting", true),
            (r"(?i)(^|\.)cursor\.sh$", "Cursor", DomainCategory::AuthOrApi, "Cursor editor and AI service API", true),
            (r"(?i)(^|\.)api\.anthropic\.com$", "Anthropic", DomainCategory::AuthOrApi, "Anthropic model inference API", true),
            (r"(?i)(^|\.)api\.openai\.com$", "OpenAI", DomainCategory::AuthOrApi, "OpenAI model inference API", true),
            (r"(?i)(^|\.)copilot-telemetry\.githubusercontent\.com$", "GitHub Copilot", DomainCategory::Telemetry, "Copilot usage and diagnostic telemetry", true),
            (r"(?i)(^|\.)api\.githubcopilot\.com$", "GitHub Copilot", DomainCategory::AuthOrApi, "Copilot AI service API", true),
            (r"(?i)(^|\.)bun\.sh$", "Bun", DomainCategory::UpdateCheck, "Bun runtime installation and updates", true),
            (r"(?i)(^|\.)dl\.deno\.land$", "Deno", DomainCategory::UpdateCheck, "Deno runtime downloads and updates", true),
            (r"(?i)(^|\.)crates\.io$", "crates.io", DomainCategory::Registry, "Rust package registry and index", true),
            (r"(?i)(^|\.)rubygems\.org$", "RubyGems", DomainCategory::Registry, "Ruby package registry", true),
            (r"(?i)(^|\.)api\.nuget\.org$", "NuGet", DomainCategory::Registry, "NuGet package registry API", true),
            (r"(?i)(^|\.)formulae\.brew\.sh$", "Homebrew", DomainCategory::Registry, "Homebrew formula and cask metadata", true),
            (r"(?i)(^|\.)objects\.githubusercontent\.com$", "GitHub", DomainCategory::UpdateCheck, "GitHub release assets and object downloads", true),
            (r"(?i)(^|\.)update\.electronjs\.org$", "Electron", DomainCategory::UpdateCheck, "Electron desktop app update checks", true),
            (r"(?i)(^|\.)dns\.google$", "Google Public DNS", DomainCategory::AuthOrApi, "DNS-over-HTTPS resolver", true),
            (r"(?i)(^|\.)cloudflare-dns\.com$", "Cloudflare", DomainCategory::AuthOrApi, "DNS-over-HTTPS resolver", true),
            (r"(?i)(^|\.)dns\.quad9\.net$", "Quad9", DomainCategory::AuthOrApi, "DNS-over-HTTPS resolver", true),
            // Heuristic fallbacks evaluated in the same single-pass DFA (lower precedence via index order)
            (r"(?i)(^|[.-])(telemetry|metrics|beacon|checkpoint|otel|otlp)([.-]|$)", "", DomainCategory::Telemetry, "First-party telemetry endpoint", false),
            (r"(?i)(^|[.-])(analytics|tracking|events|collector|ingest)([.-]|$)", "", DomainCategory::Analytics, "Analytics or event collection endpoint", false),
            (r"(?i)(^|[.-])(crash|error|errors|bugs|sentry)([.-]|$)", "", DomainCategory::CrashReporting, "Crash or error reporting endpoint", false),
            (r"(?i)(^|[.-])(update|updates|releases|version|versions)([.-]|$)", "", DomainCategory::UpdateCheck, "Software update or version check endpoint", false),
        ];

        let patterns: Vec<&str> = specs.iter().map(|s| s.0).collect();
        let meta = specs
            .iter()
            .map(|s| DomainMeta {
                vendor: s.1,
                category: s.2,
                purpose: s.3,
                known: s.4,
            })
            .collect();

        CompiledDomainRules {
            set: RegexSet::new(patterns).unwrap(),
            meta,
        }
    })
}

fn derive_vendor_from_host(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        host.to_string()
    }
}

pub fn classify_domain(raw_host: &str) -> DomainInfo {
    let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let rules = compiled_rules();

    if let Some(idx) = rules.set.matches(&host).iter().next() {
        let m = &rules.meta[idx];
        let vendor = if m.vendor.is_empty() {
            derive_vendor_from_host(&host)
        } else {
            m.vendor.to_string()
        };
        return DomainInfo {
            host,
            vendor,
            category: m.category,
            purpose: m.purpose.to_string(),
            known: m.known,
        };
    }

    let vendor = derive_vendor_from_host(&host);
    DomainInfo {
        host,
        vendor,
        category: DomainCategory::Unknown,
        purpose: "Unclassified outbound endpoint".to_string(),
        known: false,
    }
}
