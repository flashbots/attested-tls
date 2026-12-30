//! AMD SEV-SNP attestation of guests on self-hosted QEMU
//!
//! Cloud guests are not supported: their launch digest covers the
//! provider's firmware but not our image, and some of them sign with a key
//! that belongs to the provider (VLEK) instead of the chip (VCEK).
use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use attest_measure::snp::{CpuType, FEATURES_SNP_SECURE_TSC, SnpFirmware, launch_digests};
use attest_types::SnpImageHashes;
use once_cell::sync::Lazy;
use sev::{
    Generation,
    certs::snp::{Certificate, Verifiable, builtin},
    firmware::{guest::AttestationReport, host::TcbVersion},
    parser::ByteParser,
};
use thiserror::Error;
use tokio::runtime::{Handle, RuntimeFlavor};
use x509_parser::prelude::{ASN1Time, CertificateRevocationList, FromDer, Pem, X509Certificate};

use crate::{HTTP_CONNECT_TIMEOUT, measurements::MultiMeasurements};

/// AMD Key Distribution Service, which serves chip certificates and
/// revocation lists
const KDS_URL: &str = "https://kdsintf.amd.com/vcek/v1";
const KDS_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for a retry when AMD limits the request rate. It asks for
/// 10 seconds after about two certificate requests.
const KDS_MAX_RETRY_AFTER: Duration = Duration::from_secs(15);
/// Maximum size in bytes of a certificate or revocation list
const KDS_RESPONSE_MAX_BYTES: u64 = 64 * 1024;
/// How long a revocation list is used before asking for a newer one
const CRL_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

const TSM_REPORT_DIR: &str = "/sys/kernel/config/tsm/report";
const SEV_GUEST_DEVICE: &str = "/dev/sev-guest";

const REPORT_LEN: usize = 1184;
/// `SIGNATURE_ALGO` value for ECDSA P-384 with SHA-384
const ECDSA_P384_SHA384: u32 = 1;
/// `SIGNING_KEY` value for the chip's own key
const SIGNED_BY_VCEK: u32 = 0;

/// Object identifiers of the TCB and chip ID extensions in a VCEK
/// certificate
const OID_BOOTLOADER: &str = "1.3.6.1.4.1.3704.1.3.1";
const OID_TEE: &str = "1.3.6.1.4.1.3704.1.3.2";
const OID_SNP: &str = "1.3.6.1.4.1.3704.1.3.3";
const OID_MICROCODE: &str = "1.3.6.1.4.1.3704.1.3.8";
const OID_FMC: &str = "1.3.6.1.4.1.3704.1.3.9";
const OID_CHIP_ID: &str = "1.3.6.1.4.1.3704.1.4";

/// Largest guest for which a portable measurement is reconstructed
const MAX_VCPUS: usize = 512;
/// QEMU CPU models for which a portable measurement is reconstructed
const CPU_TYPES: [CpuType; 3] = [CpuType::EpycMilan, CpuType::EpycGenoa, CpuType::EpycTurin];

// Read the JSON created by build.rs from included trusted firmware blobs
static TRUSTED_FIRMWARE: Lazy<Vec<SnpFirmware>> = Lazy::new(|| {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/trusted-snp-firmware.json")))
        .expect("build script generated invalid trusted SEV firmware")
});

/// Signed material from AMD that a verification consumed
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnpEndorsements {
    /// DER certificate of the chip key at the reported TCB
    pub vcek: Vec<u8>,
    /// DER revocation list of the root key of the processor generation
    pub crl: Vec<u8>,
}

/// The keys above the chip key, which are compiled in
struct Anchors {
    ark_pem: &'static [u8],
    ask_pem: &'static [u8],
}

fn anchors(generation: Generation) -> Result<Anchors, SnpError> {
    let (ark_pem, ask_pem) = match generation {
        Generation::Milan => (builtin::milan::ARK, builtin::milan::ASK),
        Generation::Genoa => (builtin::genoa::ARK, builtin::genoa::ASK),
        Generation::Turin => (builtin::turin::ARK, builtin::turin::ASK),
        _ => return Err(SnpError::UnsupportedProcessor),
    };
    Ok(Anchors { ark_pem, ask_pem })
}

/// Lowest `SNP` and `MICROCODE` components of the TCB that fix known ways
/// for a host to forge reports or change guests
///
/// The SNP versions are for CVE-2026-0462 (AMD-SB-3059). The microcode
/// versions are for CVE-2024-56161 (AMD-SB-3019), which lists full
/// microcode revisions. This takes the last byte as the TCB component.
/// Processors that AMD does not list there are rejected.
fn min_tcb(report: &AttestationReport) -> Result<(u8, u8), SnpError> {
    match (report.cpuid_fam_id, report.cpuid_mod_id, report.cpuid_step) {
        (Some(0x19), Some(0x01), Some(1)) => Ok((0x1f, 0xdb)), // Milan
        (Some(0x19), Some(0x01), Some(2)) => Ok((0x1f, 0x44)), // Milan-X
        (Some(0x19), Some(0x11), Some(1)) => Ok((0x1e, 0x54)), // Genoa
        (Some(0x19), Some(0x11), Some(2)) => Ok((0x1e, 0x4f)), // Genoa-X
        (Some(0x19), Some(0xa0), Some(2)) => Ok((0x1e, 0x19)), // Bergamo and Siena
        // Turin and Turin Dense
        (Some(0x1a), Some(0x02), Some(1)) | (Some(0x1a), Some(0x11), Some(0)) => Ok((0x08, 0x47)),
        _ => Err(SnpError::UnsupportedProcessor),
    }
}

/// Whether this is a guest that can ask the SEV firmware for reports
pub(crate) fn is_snp_available() -> bool {
    Path::new(SEV_GUEST_DEVICE).exists()
}

/// Ask the SEV firmware for a report over the given data
pub(crate) fn create_snp_attestation(input_data: [u8; 64]) -> Result<Vec<u8>, SnpError> {
    /// A configfs entry stays until it is removed
    struct Entry(PathBuf);
    impl Drop for Entry {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }

    // Entries are shared between processes, so each request needs its own
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let name = format!("snp-{}-{:?}-{nanos}", std::process::id(), std::thread::current().id());
    let entry = Entry(Path::new(TSM_REPORT_DIR).join(name));
    fs::create_dir(&entry.0)?;

    let provider = fs::read_to_string(entry.0.join("provider"))?;
    if provider.trim() != "sev_guest" {
        return Err(SnpError::WrongProvider(provider.trim().to_string()));
    }
    fs::write(entry.0.join("inblob"), input_data)?;
    Ok(fs::read(entry.0.join("outblob"))?)
}

/// Extract the launch digest, but do not verify the report
pub(crate) fn get_measurements(report: &[u8]) -> Result<MultiMeasurements, SnpError> {
    Ok(MultiMeasurements::Snp(parse_report(report)?.0.measurement))
}

/// Verifies reports with certificates and revocation lists from AMD, which
/// it caches
#[derive(Clone, Debug, Default)]
pub(crate) struct SnpVerifier {
    /// Chip certificates by URL. They do not change.
    vceks: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    /// Revocation lists by URL
    crls: Arc<RwLock<HashMap<String, CachedCrl>>>,
    /// Held while a request waits for AMD's rate limit. The others fail, so
    /// that peers with made-up reports cannot block many threads.
    retry: Arc<Mutex<()>>,
}

#[derive(Clone, Debug)]
struct CachedCrl {
    der: Vec<u8>,
    fetched_at: Instant,
}

impl SnpVerifier {
    /// Verify a report. Fetches run on the runtime's blocking pool.
    pub(crate) async fn verify(
        &self,
        report: Vec<u8>,
        expected_input_data: [u8; 64],
    ) -> Result<(MultiMeasurements, SnpEndorsements, u64), SnpError> {
        let verifier = self.clone();
        tokio::task::spawn_blocking(move || verifier.verify_blocking(&report, expected_input_data))
            .await
            .map_err(|err| SnpError::TaskJoin(err.to_string()))?
    }

    /// Verify a report, blocking the current thread during fetches
    pub(crate) fn verify_sync(
        &self,
        report: &[u8],
        expected_input_data: [u8; 64],
    ) -> Result<(MultiMeasurements, SnpEndorsements, u64), SnpError> {
        let verify = || self.verify_blocking(report, expected_input_data);
        match Handle::try_current() {
            Ok(handle) if matches!(handle.runtime_flavor(), RuntimeFlavor::MultiThread) => {
                tokio::task::block_in_place(verify)
            }
            _ => verify(),
        }
    }

    fn verify_blocking(
        &self,
        raw_report: &[u8],
        expected_input_data: [u8; 64],
    ) -> Result<(MultiMeasurements, SnpEndorsements, u64), SnpError> {
        // Before the signature is checked anyone could have written the
        // report, so do not contact AMD for one we would reject anyway.
        // shortcut: made-up chip IDs still cause one request each. Limit the
        // rate if AMD starts to refuse requests from a public verifier.
        let (report, generation) = parse_report(raw_report)?;
        let anchors = anchors(generation)?;
        check_report(&report, expected_input_data)?;

        let vcek_url = vcek_url(&report, generation);
        let cached =
            self.vceks.read().unwrap_or_else(|err| err.into_inner()).get(&vcek_url).cloned();
        let is_cached = cached.is_some();
        let vcek = match cached {
            Some(vcek) => vcek,
            None => self.fetch(&vcek_url)?,
        };
        let endorsements = SnpEndorsements { vcek, crl: self.crl(generation)? };

        let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        check_signature(&report, &anchors, &endorsements, at)?;

        // Only signed reports may add entries
        if !is_cached {
            self.vceks
                .write()
                .unwrap_or_else(|err| err.into_inner())
                .insert(vcek_url, endorsements.vcek.clone());
        }
        Ok((MultiMeasurements::Snp(report.measurement), endorsements, at))
    }

    fn crl(&self, generation: Generation) -> Result<Vec<u8>, SnpError> {
        let url = format!("{KDS_URL}/{}/crl", generation.titlecase());
        let cached = self.crls.read().unwrap_or_else(|err| err.into_inner()).get(&url).cloned();
        if let Some(crl) = &cached &&
            crl.fetched_at.elapsed() < CRL_REFRESH_INTERVAL
        {
            return Ok(crl.der.clone());
        }
        match self.fetch(&url) {
            Ok(der) => {
                self.crls
                    .write()
                    .unwrap_or_else(|err| err.into_inner())
                    .insert(url, CachedCrl { der: der.clone(), fetched_at: Instant::now() });
                Ok(der)
            }
            // The list has its own expiry date, which is always checked
            Err(err) => cached.map(|crl| crl.der).ok_or(err),
        }
    }

    fn fetch(&self, url: &str) -> Result<Vec<u8>, SnpError> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_connect(Some(HTTP_CONNECT_TIMEOUT))
            .timeout_global(Some(KDS_FETCH_TIMEOUT))
            .http_status_as_error(false)
            .build()
            .into();
        let get = || agent.get(url).call().map_err(|err| SnpError::Fetch(err.to_string()));
        let mut response = get()?;
        if response.status() == 429 &&
            let Ok(_guard) = self.retry.try_lock()
        {
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|seconds| seconds.to_str().ok()?.parse().ok())
                .map_or(KDS_MAX_RETRY_AFTER, Duration::from_secs);
            tracing::warn!(url, ?retry_after, "AMD limits the request rate");
            std::thread::sleep(retry_after.min(KDS_MAX_RETRY_AFTER));
            response = get()?;
        }
        if response.status() != 200 {
            return Err(SnpError::Fetch(format!("unexpected HTTP status {}", response.status())));
        }
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(KDS_RESPONSE_MAX_BYTES + 1)
            .read_to_end(&mut body)?;
        if body.len() as u64 > KDS_RESPONSE_MAX_BYTES {
            return Err(SnpError::Fetch("response exceeds maximum size".to_string()));
        }
        Ok(body)
    }
}

/// Verify a report against endorsements from an earlier verification
pub(crate) fn verify_archived(
    raw_report: &[u8],
    expected_input_data: [u8; 64],
    endorsements: &SnpEndorsements,
    at: u64,
) -> Result<MultiMeasurements, SnpError> {
    let (report, generation) = parse_report(raw_report)?;
    let anchors = anchors(generation)?;
    check_report(&report, expected_input_data)?;
    check_signature(&report, &anchors, endorsements, at)?;
    Ok(MultiMeasurements::Snp(report.measurement))
}

fn parse_report(raw_report: &[u8]) -> Result<(AttestationReport, Generation), SnpError> {
    if raw_report.len() != REPORT_LEN {
        return Err(SnpError::ReportLength(raw_report.len()));
    }
    let report = AttestationReport::from_bytes(raw_report)?;
    // Version 2 reports do not say which processor signed them
    let (Some(family), Some(model)) = (report.cpuid_fam_id, report.cpuid_mod_id) else {
        return Err(SnpError::UnsupportedReportVersion(report.version));
    };
    Ok((report, Generation::identify_cpu(family, model)?))
}

/// Check everything in the report except its signature and launch digest
fn check_report(report: &AttestationReport, expected_input_data: [u8; 64]) -> Result<(), SnpError> {
    if report.report_data != expected_input_data {
        return Err(SnpError::InputMismatch);
    }
    if report.sig_algo != ECDSA_P384_SHA384 ||
        report.key_info.mask_chip_key() ||
        report.key_info.signing_key() != SIGNED_BY_VCEK
    {
        return Err(SnpError::NotSignedByVcek);
    }
    if report.chip_id == [0; 64] {
        return Err(SnpError::ChipIdMasked);
    }
    if report.policy.debug_allowed() {
        return Err(SnpError::DebugAllowed);
    }
    if report.policy.migrate_ma_allowed() {
        return Err(SnpError::MigrationAllowed);
    }
    if report.vmpl != 0 {
        return Err(SnpError::WrongVmpl(report.vmpl));
    }
    let (min_snp, min_microcode) = min_tcb(report)?;
    // The host chooses the reported version, and it can go back to any
    // version from the committed one on. The launch version counts too,
    // because old firmware may have started the guest with changed memory.
    for (name, tcb) in [
        ("reported", &report.reported_tcb),
        ("committed", &report.committed_tcb),
        ("current", &report.current_tcb),
        ("launch", &report.launch_tcb),
    ] {
        for (component, actual, minimum) in [
            ("SNP", tcb.snp, min_snp),
            ("microcode", tcb.microcode.unwrap_or_default(), min_microcode),
        ] {
            if actual < minimum {
                return Err(SnpError::OutdatedFirmware { name, component, actual, minimum });
            }
        }
    }
    Ok(())
}

/// Check that a chip key that AMD certified for this chip and TCB signed
/// the report
fn check_signature(
    report: &AttestationReport,
    anchors: &Anchors,
    endorsements: &SnpEndorsements,
    at: u64,
) -> Result<(), SnpError> {
    let at = ASN1Time::from_timestamp(at.try_into().map_err(|_| SnpError::Expired("time"))?)
        .map_err(|err| SnpError::Certificate(err.to_string()))?;
    let ark = pem_contents(anchors.ark_pem)?;
    let ask = pem_contents(anchors.ask_pem)?;
    let ark = parse_certificate(&ark)?;
    let ask = parse_certificate(&ask)?;
    let vcek = parse_certificate(&endorsements.vcek)?;

    for (name, certificate, issuer) in
        [("ARK", &ark, &ark), ("ASK", &ask, &ark), ("VCEK", &vcek, &ask)]
    {
        if !certificate.validity().is_valid_at(at) {
            return Err(SnpError::Expired(name));
        }
        if certificate.issuer().as_raw() != issuer.subject().as_raw() ||
            certificate.verify_signature(Some(issuer.public_key())).is_err()
        {
            return Err(SnpError::BadChain(name));
        }
    }

    // This list covers what the root key signed, which is the ASK
    let (rest, crl) = CertificateRevocationList::from_der(&endorsements.crl)
        .map_err(|err| SnpError::Certificate(err.to_string()))?;
    if !rest.is_empty() ||
        crl.issuer().as_raw() != ark.subject().as_raw() ||
        crl.verify_signature(ark.public_key()).is_err()
    {
        return Err(SnpError::BadChain("CRL"));
    }
    if crl.last_update() > at || crl.next_update().is_none_or(|next_update| next_update < at) {
        return Err(SnpError::Expired("CRL"));
    }
    if crl.iter_revoked_certificates().any(|revoked| revoked.raw_serial() == ask.raw_serial()) {
        return Err(SnpError::Revoked);
    }

    check_vcek_matches_report(&vcek, report)?;
    (&Certificate::from_der(&endorsements.vcek)?, report)
        .verify()
        .map_err(|_| SnpError::BadReportSignature)
}

/// The certificate names the chip and the TCB it was derived for. A key of
/// an older TCB may have leaked, so it must not vouch for a newer one.
fn check_vcek_matches_report(
    vcek: &X509Certificate<'_>,
    report: &AttestationReport,
) -> Result<(), SnpError> {
    let extension = |oid: &str| {
        vcek.extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == oid)
            .map(|extension| extension.value)
    };
    // These are DER integers from 0 to 255
    let svn = |oid| match extension(oid) {
        Some([0x02, 0x01, value] | [0x02, 0x02, 0x00, value]) => Some(*value),
        _ => None,
    };

    let tcb = &report.reported_tcb;
    let matches = svn(OID_BOOTLOADER) == tcb.bootloader &&
        svn(OID_TEE) == Some(tcb.tee) &&
        svn(OID_SNP) == Some(tcb.snp) &&
        svn(OID_MICROCODE) == tcb.microcode &&
        (tcb.fmc.is_none() || svn(OID_FMC) == tcb.fmc) &&
        extension(OID_CHIP_ID) == Some(chip_id(report));
    if matches { Ok(()) } else { Err(SnpError::VcekMismatch) }
}

/// Turin chips have an 8 byte ID, padded with zeros in the report
fn chip_id(report: &AttestationReport) -> &[u8] {
    // Only Turin and newer have an FMC component in the TCB
    if report.reported_tcb.fmc.is_some() { &report.chip_id[..8] } else { &report.chip_id }
}

fn vcek_url(report: &AttestationReport, generation: Generation) -> String {
    let TcbVersion { fmc, bootloader, tee, snp, microcode } = report.reported_tcb;
    let fmc = fmc.map(|fmc| format!("fmcSPL={fmc:02}&")).unwrap_or_default();
    format!(
        "{KDS_URL}/{}/{}?{fmc}blSPL={:02}&teeSPL={tee:02}&snpSPL={snp:02}&ucodeSPL={:02}",
        generation.titlecase(),
        hex::encode(chip_id(report)),
        bootloader.unwrap_or_default(),
        microcode.unwrap_or_default(),
    )
}

fn pem_contents(pem: &[u8]) -> Result<Vec<u8>, SnpError> {
    let (pem, _) =
        Pem::read(io::Cursor::new(pem)).map_err(|err| SnpError::Certificate(err.to_string()))?;
    Ok(pem.contents)
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, SnpError> {
    let (rest, certificate) =
        X509Certificate::from_der(der).map_err(|err| SnpError::Certificate(err.to_string()))?;
    if rest.is_empty() {
        Ok(certificate)
    } else {
        Err(SnpError::Certificate("trailing data".to_string()))
    }
}

/// Whether trusted firmware started this image with Secure TSC
///
/// The vCPU count and CPU model are part of the launch digest but not of
/// the report, so this tries all supported ones. A guest without Secure TSC
/// does not match, because its host controls guest time.
pub(crate) fn compare_portable_snp_measurement(
    image: &SnpImageHashes,
    launch_digest: &[u8; 48],
) -> bool {
    if TRUSTED_FIRMWARE.is_empty() {
        tracing::warn!("Could not match SEV-SNP image hash - this build trusts no SEV firmware");
    }
    matches_firmware(&TRUSTED_FIRMWARE, image, launch_digest)
}

fn matches_firmware(
    trusted_firmware: &[SnpFirmware],
    image: &SnpImageHashes,
    launch_digest: &[u8; 48],
) -> bool {
    trusted_firmware.iter().any(|firmware| {
        CPU_TYPES.into_iter().any(|cpu| {
            match launch_digests(firmware, image, cpu, FEATURES_SNP_SECURE_TSC, MAX_VCPUS) {
                Ok(digests) => digests.contains(launch_digest),
                Err(err) => {
                    tracing::warn!("Failed to compute expected SEV-SNP launch digests: {err}");
                    false
                }
            }
        })
    })
}

#[derive(Error, Debug)]
pub enum SnpError {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("Expected the sev_guest report provider, but found '{0}'")]
    WrongProvider(String),
    #[error("Report has {0} bytes instead of 1184")]
    ReportLength(usize),
    #[error("Report version {0} is not supported")]
    UnsupportedReportVersion(u32),
    #[error("Processor generation is not supported")]
    UnsupportedProcessor,
    #[error("Input data is not as expected")]
    InputMismatch,
    #[error("Report is not signed with the chip's own key (VCEK)")]
    NotSignedByVcek,
    #[error("The host hides the chip ID")]
    ChipIdMasked,
    #[error("Guest policy allows debugging")]
    DebugAllowed,
    #[error("Guest policy allows migration")]
    MigrationAllowed,
    #[error("Report was requested from VMPL {0} instead of 0")]
    WrongVmpl(u32),
    #[error("Outdated firmware: {name} {component} version is {actual}, minimum is {minimum}")]
    OutdatedFirmware { name: &'static str, component: &'static str, actual: u8, minimum: u8 },
    #[error("Fetch from AMD: {0}")]
    Fetch(String),
    #[error("Certificate parse: {0}")]
    Certificate(String),
    #[error("{0} is not valid at the time of verification")]
    Expired(&'static str),
    #[error("{0} is not signed by its issuer")]
    BadChain(&'static str),
    #[error("AMD revoked the intermediate key")]
    Revoked,
    #[error("Chip certificate is for another chip or firmware version")]
    VcekMismatch,
    #[error("Report signature is not valid")]
    BadReportSignature,
    #[error("Endorsement snapshot has no SEV-SNP endorsements")]
    ArchivedWithoutEndorsements,
    #[error("blocking task join: {0}")]
    TaskJoin(String),
}

#[cfg(test)]
mod tests {
    use attest_measure::snp::FEATURES_SNP;
    use rcgen::{
        BasicConstraints,
        CertificateParams,
        CertificateRevocationListParams,
        CustomExtension,
        DnType,
        IsCa,
        Issuer,
        KeyIdMethod,
        KeyPair,
        KeyUsagePurpose,
        PKCS_ECDSA_P384_SHA384,
        RevocationReason,
        RevokedCertParams,
        SerialNumber,
        SigningKey,
        date_time_ymd,
    };

    use super::*;

    const NOW: u64 = 1_800_000_000; // January 2027
    const INPUT: [u8; 64] = [7; 64];
    /// Offset of the signature, which covers everything before it
    const SIGNATURE: usize = 0x2a0;

    /// Keys and certificates like those of a Turin chip with SNP version 8
    struct Chip {
        key: KeyPair,
        anchors: Anchors,
        endorsements: SnpEndorsements,
        /// The same revocation list, but with the ASK on it
        crl_with_ask: Vec<u8>,
    }

    impl Chip {
        fn new() -> Self {
            let new_key = || KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
            let params = |name: &str| {
                let mut params = CertificateParams::default();
                params.distinguished_name.push(DnType::CommonName, name);
                params.not_before = date_time_ymd(2025, 1, 1);
                params.not_after = date_time_ymd(2030, 1, 1);
                params
            };
            let ca_params = |name: &str, serial: u64| {
                let mut params = params(name);
                params.serial_number = Some(SerialNumber::from(serial));
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                params
            };

            let ark_key = new_key();
            let ark = ca_params("ARK", 1).self_signed(&ark_key).unwrap();
            let ark_issuer = Issuer::new(ca_params("ARK", 1), ark_key);
            let ask_key = new_key();
            let ask = ca_params("ASK", 2).signed_by(&ask_key, &ark_issuer).unwrap();
            let ask_issuer = Issuer::new(ca_params("ASK", 2), ask_key);

            let mut vcek_params = params("SEV-VCEK");
            let mut extension = |suffix: &[u64], content: Vec<u8>| {
                let oid = [&[1, 3, 6, 1, 4, 1, 3704, 1], suffix].concat();
                vcek_params
                    .custom_extensions
                    .push(CustomExtension::from_oid_content(&oid, content));
            };
            for (component, svn) in [(9, 1), (1, 3), (2, 3), (3, 8)] {
                extension(&[3, component], vec![2, 1, svn]);
            }
            extension(&[3, 8], vec![2, 2, 0, 0x80]);
            extension(&[4], vec![0xc1; 8]);
            let key = new_key();
            let vcek = vcek_params.signed_by(&key, &ask_issuer).unwrap();

            let crl = |serial: u64| {
                CertificateRevocationListParams {
                    this_update: date_time_ymd(2026, 6, 1),
                    next_update: date_time_ymd(2027, 6, 1),
                    crl_number: SerialNumber::from(1),
                    issuing_distribution_point: None,
                    revoked_certs: vec![RevokedCertParams {
                        serial_number: SerialNumber::from(serial),
                        revocation_time: date_time_ymd(2026, 1, 1),
                        reason_code: Some(RevocationReason::KeyCompromise),
                        invalidity_date: None,
                    }],
                    key_identifier_method: KeyIdMethod::Sha256,
                }
                .signed_by(&ark_issuer)
                .unwrap()
                .der()
                .to_vec()
            };

            Self {
                key,
                anchors: Anchors {
                    ark_pem: ark.pem().leak().as_bytes(),
                    ask_pem: ask.pem().leak().as_bytes(),
                },
                endorsements: SnpEndorsements { vcek: vcek.der().to_vec(), crl: crl(99) },
                crl_with_ask: crl(2),
            }
        }

        fn report(&self) -> Vec<u8> {
            let mut report = vec![0; REPORT_LEN];
            report[0x000] = 5; // version
            report[0x00a] = 3; // policy: SMT allowed and the reserved one bit
            report[0x034] = 1; // signature algorithm
            report[0x050..0x090].copy_from_slice(&INPUT);
            report[0x090..0x0c0].fill(0xd1); // launch digest
            for tcb in [0x038, 0x180, 0x1e0, 0x1f0] {
                report[tcb..tcb + 8].copy_from_slice(&[1, 3, 3, 8, 0, 0, 0, 0x80]);
            }
            report[0x188] = 0x1a; // family
            report[0x189] = 0x02; // model
            report[0x18a] = 1; // stepping
            report[0x1a0..0x1a8].fill(0xc1); // chip ID
            self.sign(&mut report);
            report
        }

        /// Reports hold the two numbers in little endian
        fn sign(&self, report: &mut [u8]) {
            let der = self.key.sign(&report[..SIGNATURE]).unwrap();
            let mut rest = &der[2..];
            for offset in [SIGNATURE, SIGNATURE + 72] {
                let (number, after) = rest[2..].split_at(rest[1].into());
                rest = after;
                report[offset..offset + 72].fill(0);
                for (target, byte) in report[offset..].iter_mut().zip(number.iter().rev()) {
                    *target = *byte;
                }
            }
        }

        fn verify(&self, report: &[u8]) -> Result<MultiMeasurements, SnpError> {
            self.verify_with(report, &self.endorsements, NOW)
        }

        fn verify_with(
            &self,
            report: &[u8],
            endorsements: &SnpEndorsements,
            at: u64,
        ) -> Result<MultiMeasurements, SnpError> {
            let (report, _) = parse_report(report)?;
            check_report(&report, INPUT)?;
            check_signature(&report, &self.anchors, endorsements, at)?;
            Ok(MultiMeasurements::Snp(report.measurement))
        }
    }

    #[test]
    fn accepts_a_valid_report_only_with_its_signature() {
        let chip = Chip::new();
        let report = chip.report();
        assert_eq!(chip.verify(&report).unwrap(), MultiMeasurements::Snp([0xd1; 48]));

        let mut changed = report.clone();
        changed[0x090] ^= 1;
        assert!(matches!(chip.verify(&changed), Err(SnpError::BadReportSignature)));
        assert!(matches!(chip.verify(&report[1..]), Err(SnpError::ReportLength(1183))));

        // A chain that AMD did not sign
        let (report, _) = parse_report(&report).unwrap();
        let amd = anchors(Generation::Turin).unwrap();
        assert!(matches!(
            check_signature(&report, &amd, &chip.endorsements, NOW),
            Err(SnpError::BadChain("VCEK"))
        ));
    }

    #[test]
    fn rejects_signed_reports_with_unsafe_contents() {
        let chip = Chip::new();
        let verify = |offset: usize, value: &[u8]| {
            let mut report = chip.report();
            report[offset..offset + value.len()].copy_from_slice(value);
            chip.sign(&mut report);
            chip.verify(&report).unwrap_err()
        };

        // Version 2 has no CPU family and model
        let mut version_2 = chip.report();
        version_2[0x000] = 2;
        version_2[0x188..0x18b].fill(0);
        assert!(matches!(chip.verify(&version_2), Err(SnpError::UnsupportedReportVersion(2))));

        assert!(matches!(verify(0x050, &[8]), SnpError::InputMismatch));
        assert!(matches!(verify(0x00a, &[3 | 1 << 2]), SnpError::MigrationAllowed));
        assert!(matches!(verify(0x00a, &[3 | 1 << 3]), SnpError::DebugAllowed));
        assert!(matches!(verify(0x030, &[1]), SnpError::WrongVmpl(1)));
        assert!(matches!(verify(0x034, &[2]), SnpError::NotSignedByVcek));
        assert!(matches!(verify(0x048, &[1 << 1]), SnpError::NotSignedByVcek)); // masked key
        assert!(matches!(verify(0x048, &[1 << 2]), SnpError::NotSignedByVcek)); // VLEK
        assert!(matches!(verify(0x1a0, &[0; 8]), SnpError::ChipIdMasked));
        for (tcb, expected) in
            [(0x180, "reported"), (0x1e0, "committed"), (0x038, "current"), (0x1f0, "launch")]
        {
            assert!(matches!(
                verify(tcb + 3, &[7]),
                SnpError::OutdatedFirmware { name, component: "SNP", actual: 7, minimum: 8 }
                    if name == expected
            ));
            assert!(matches!(
                verify(tcb + 7, &[0x46]),
                SnpError::OutdatedFirmware {
                    name, component: "microcode", actual: 0x46, minimum: 0x47
                } if name == expected
            ));
        }
        assert!(matches!(verify(0x18a, &[7]), SnpError::UnsupportedProcessor)); // stepping

        // The certificate is for another chip or TCB
        assert!(matches!(verify(0x1a0, &[0xc2]), SnpError::VcekMismatch));
        for component in [0, 1, 2, 3, 7] {
            assert!(matches!(verify(0x180 + component, &[0x90]), SnpError::VcekMismatch));
        }
    }

    #[test]
    fn rejects_expired_and_revoked_endorsements() {
        let chip = Chip::new();
        let report = chip.report();
        let verify = |crl: &[u8], at| {
            let vcek = chip.endorsements.vcek.clone();
            chip.verify_with(&report, &SnpEndorsements { vcek, crl: crl.to_vec() }, at).unwrap_err()
        };
        let crl = &chip.endorsements.crl;

        assert!(matches!(verify(&chip.crl_with_ask, NOW), SnpError::Revoked));
        assert!(matches!(verify(&Chip::new().endorsements.crl, NOW), SnpError::BadChain("CRL")));
        assert!(matches!(verify(crl, NOW + 365 * 86400), SnpError::Expired("CRL")));
        assert!(matches!(verify(crl, NOW - 365 * 86400), SnpError::Expired("CRL")));
        assert!(matches!(verify(crl, NOW + 5 * 365 * 86400), SnpError::Expired("ARK")));
    }

    #[test]
    fn amd_root_keys_are_supported() {
        for generation in [Generation::Milan, Generation::Genoa, Generation::Turin] {
            let anchors = anchors(generation).unwrap();
            let (ark, ask) =
                (pem_contents(anchors.ark_pem).unwrap(), pem_contents(anchors.ask_pem).unwrap());
            let (ark, ask) = (parse_certificate(&ark).unwrap(), parse_certificate(&ask).unwrap());
            ark.verify_signature(None).unwrap();
            ask.verify_signature(Some(ark.public_key())).unwrap();
        }
    }

    #[test]
    fn fetch_retries_once_when_the_rate_is_limited() {
        use std::io::Write;

        let limited = "HTTP/1.1 429 Too Many\r\nRetry-After: 0\r\nContent-Length: 0\r\n";
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n";
        let verifier = SnpVerifier::default();
        let waiting = verifier.clone();
        let _guard = waiting.retry.lock().unwrap();
        for (verifier, responses, succeeds) in [
            (SnpVerifier::default(), vec![limited, ok], true),
            (SnpVerifier::default(), vec![limited, limited], false),
            // Another request waits already
            (verifier, vec![limited], false),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                for response in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
                    write!(stream, "{response}Connection: close\r\n\r\n").unwrap();
                }
            });
            assert_eq!(verifier.fetch(&url).is_ok(), succeeds);
            server.join().unwrap();
        }
    }

    #[test]
    fn requests_the_vcek_of_the_reported_tcb() {
        let mut raw_report = Chip::new().report();
        let url = |raw_report: &[u8]| {
            let (report, generation) = parse_report(raw_report).unwrap();
            vcek_url(&report, generation)
        };
        assert_eq!(
            url(&raw_report),
            "https://kdsintf.amd.com/vcek/v1/Turin/c1c1c1c1c1c1c1c1\
             ?fmcSPL=01&blSPL=03&teeSPL=03&snpSPL=08&ucodeSPL=128"
        );

        raw_report[0x188..0x18a].copy_from_slice(&[0x19, 0x11]);
        raw_report[0x180..0x188].copy_from_slice(&[10, 0, 0, 0, 0, 0, 30, 84]);
        assert_eq!(
            url(&raw_report),
            format!(
                "https://kdsintf.amd.com/vcek/v1/Genoa/c1c1c1c1c1c1c1c1{}\
                 ?blSPL=10&teeSPL=00&snpSPL=30&ucodeSPL=84",
                "0".repeat(112)
            )
        );
    }

    #[test]
    fn portable_measurement_needs_trusted_firmware_and_secure_tsc() {
        let firmware: SnpFirmware = serde_json::from_value(serde_json::json!({
            "digest": "ab".repeat(48),
            "sections": [{ "gpa": 0x80_0000, "size": 0x1000, "kind": "KernelHashes" }],
            "hash_table_gpa": 0x80_0c00,
            "ap_reset_eip": 0x80_b004,
        }))
        .unwrap();
        let image = SnpImageHashes { uki_sha256: [1; 32] };
        let digest = |image, features| {
            launch_digests(&firmware, image, CpuType::EpycTurin, features, 3).unwrap()[2]
        };
        let trusted = std::slice::from_ref(&firmware);

        assert!(matches_firmware(trusted, &image, &digest(&image, FEATURES_SNP_SECURE_TSC)));
        assert!(!matches_firmware(&[], &image, &digest(&image, FEATURES_SNP_SECURE_TSC)));
        assert!(!matches_firmware(trusted, &image, &digest(&image, FEATURES_SNP)));
        let other_image = SnpImageHashes { uki_sha256: [2; 32] };
        assert!(!matches_firmware(trusted, &image, &digest(&other_image, FEATURES_SNP_SECURE_TSC)));
    }
}
