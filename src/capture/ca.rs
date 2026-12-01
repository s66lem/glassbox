use anyhow::{Context, Result};
use base64::Engine as _;
use chrono::{Datelike, Duration, Utc};
use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::ring::sign::any_ecdsa_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

pub struct CleanRoomCA {
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaf_key: KeyPair,
    leaf_key_der: Vec<u8>,
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub fingerprint_sha256: String,
    pub spki_pin_base64: String,
    pub leaf_spki_pin_base64: String,
    leaf_cache: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for CleanRoomCA {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CleanRoomCA")
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish()
    }
}

fn set_short_validity(params: &mut CertificateParams, days_ahead: i64) {
    let now = Utc::now();
    let before = now - Duration::days(1);
    let after = now + Duration::days(days_ahead);
    params.not_before = date_time_ymd(before.year(), before.month() as u8, before.day() as u8);
    params.not_after = date_time_ymd(after.year(), after.month() as u8, after.day() as u8);
}

impl CleanRoomCA {
    pub fn generate() -> Result<Self> {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .context("Failed to generate CA ECDSA P-256 keypair")?;

        let mut params = CertificateParams::default();
        set_short_validity(&mut params, 7);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Glassbox Clean-Room Ephemeral CA");
        dn.push(DnType::OrganizationName, "Glassbox Local Audit");
        params.distinguished_name = dn;

        let ca_cert = params
            .self_signed(&ca_key)
            .context("Failed to self-sign ephemeral clean-room CA")?;
        let cert_pem = ca_cert.pem();
        let cert_der = ca_cert.der().to_vec();

        let fp = Sha256::digest(&cert_der);
        let fingerprint_sha256 = fp
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");

        let spki_hash = Sha256::digest(ca_key.public_key_der());
        let spki_pin_base64 = base64::engine::general_purpose::STANDARD.encode(spki_hash);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .context("Failed to generate leaf ECDSA P-256 keypair")?;
        let leaf_spki_hash = Sha256::digest(leaf_key.public_key_der());
        let leaf_spki_pin_base64 = base64::engine::general_purpose::STANDARD.encode(leaf_spki_hash);
        let leaf_key_der = leaf_key.serialize_der();

        Ok(Self {
            ca_cert,
            ca_key,
            leaf_key,
            leaf_key_der,
            cert_pem,
            cert_der,
            fingerprint_sha256,
            spki_pin_base64,
            leaf_spki_pin_base64,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Chromium/Electron `--ignore-certificate-errors-spki-list` pins the presented leaf cert SPKI
    /// (and includes the ephemeral root CA SPKI for chain completeness).
    pub fn chromium_spki_pin_list(&self) -> String {
        format!("{},{}", self.leaf_spki_pin_base64, self.spki_pin_base64)
    }

    pub fn issue_certified_key(&self, raw_host: &str) -> Result<Arc<CertifiedKey>> {
        let host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();

        if let Ok(cache) = self.leaf_cache.read() {
            if let Some(existing) = cache.get(&host) {
                return Ok(Arc::clone(existing));
            }
        }

        let mut params = CertificateParams::default();
        set_short_validity(&mut params, 2);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.clone());
        params.distinguished_name = dn;
        // RFC 5480: ECDSA leaf certs use DigitalSignature (never KeyEncipherment).
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else if let Ok(dns) = host.clone().try_into() {
            params.subject_alt_names = vec![SanType::DnsName(dns)];
        }

        let leaf_cert = params
            .signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("Failed to sign leaf cert for {host}"))?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.cert_der.clone()),
        ];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone()));
        let signing_key = any_ecdsa_type(&priv_key)
            .map_err(|e| anyhow::anyhow!("Failed to load leaf ECDSA key: {e}"))?;

        const MAX_LEAF_CACHE_ENTRIES: usize = 1024;
        let certified = Arc::new(CertifiedKey::new(cert_chain, signing_key));
        if let Ok(mut cache) = self.leaf_cache.write() {
            if cache.len() >= MAX_LEAF_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(host, Arc::clone(&certified));
        }
        Ok(certified)
    }

    pub fn resolver_for_host(
        self: &Arc<Self>,
        fallback_host: String,
        captured_sni: Option<Arc<Mutex<Option<String>>>>,
    ) -> Arc<DynamicHostCertResolver> {
        Arc::new(DynamicHostCertResolver {
            ca: Arc::clone(self),
            fallback_host,
            captured_sni,
        })
    }

    pub(super) fn server_config(
        self: &Arc<Self>,
        fallback_host: String,
        captured_sni: Arc<Mutex<Option<String>>>,
    ) -> ServerConfig {
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(self.resolver_for_host(fallback_host, Some(captured_sni)));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config
    }
}

#[derive(Debug)]
pub struct DynamicHostCertResolver {
    ca: Arc<CleanRoomCA>,
    fallback_host: String,
    captured_sni: Option<Arc<Mutex<Option<String>>>>,
}

impl ResolvesServerCert for DynamicHostCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().filter(|s| !s.is_empty());
        if let (Some(name), Some(slot)) = (sni, &self.captured_sni) {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(name.to_ascii_lowercase());
            }
        }
        let host = sni.unwrap_or(&self.fallback_host);
        self.ca.issue_certified_key(host).ok()
    }
}
