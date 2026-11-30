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
            (r"(?i)(^|\.)datadoghq\.(com|eu)$", "Datadog", DomainCategory::Telemetry, "Application telemetry, logs, and RUM metrics", true),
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
    let host = raw_host.to_ascii_lowercase();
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
