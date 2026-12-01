use std::{fs, path::Path, time::SystemTime};

use anyhow::{Context, Result, ensure};
use parity_scale_codec::{Decode, DecodeAll, Encode};
use rcgen::{
    Certificate,
    CertificateParams,
    CustomExtension,
    DistinguishedName,
    DnType,
    ExtendedKeyUsagePurpose,
    KeyPair,
    KeyUsagePurpose,
};

pub(super) const TDX_QUOTE_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 1];
pub(super) const VERSIONED_ATTESTATION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 8];
const MAX_ATTESTATION_BYTES: usize = 10 * 1024 * 1024;

/// A CA certificate and private key used to issue attested TLS
/// certificates.
pub struct CaCert {
    /// The original PEM certificate.
    pub pem_cert: String,
    /// The CA private key.
    pub key: KeyPair,
    cert: Certificate,
}

impl CaCert {
    /// Load a CA from PEM strings and check that its certificate matches
    /// its key.
    pub fn new(pem_cert: String, pem_key: String) -> Result<Self> {
        let key = KeyPair::from_pem(&pem_key).context("Failed to parse key")?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(pem_cert.as_bytes())
            .context("Failed to parse cert PEM")?;
        let parsed = pem.parse_x509().context("Failed to parse cert DER")?;
        ensure!(
            parsed.public_key().raw == key.public_key_der(),
            "CA certificate does not match private key"
        );
        let params =
            CertificateParams::from_ca_cert_pem(&pem_cert).context("Failed to parse cert")?;
        // rcgen 0.13 uses a Certificate to carry the issuer parameters for
        // signing.
        let cert = params.self_signed(&key).context("Failed to prepare issuer certificate")?;
        Ok(Self { pem_cert, key, cert })
    }

    /// Construct a CA from its key pair and certificate.
    pub fn from_parts(key: KeyPair, cert: Certificate) -> Self {
        Self { pem_cert: cert.pem(), key, cert }
    }

    /// Load a CA certificate and private key from PEM files.
    pub fn load(cert_path: impl AsRef<Path>, key_path: impl AsRef<Path>) -> Result<Self> {
        let pem_key = fs::read_to_string(key_path).context("Failed to read key file")?;
        let pem_cert = fs::read_to_string(cert_path).context("Failed to read cert file")?;
        Self::new(pem_cert, pem_key)
    }

    pub(super) fn sign(
        &self,
        params: CertificateParams,
        subject_key: &KeyPair,
    ) -> Result<Certificate, rcgen::Error> {
        params.signed_by(subject_key, &self.cert, &self.key)
    }
}

pub(super) fn leaf_params(
    subject: &str,
    subject_alt_names: &[String],
    not_before: SystemTime,
    not_after: SystemTime,
) -> Result<CertificateParams, rcgen::Error> {
    let mut params = CertificateParams::new(subject_alt_names.to_vec())?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, subject);
    params.distinguished_name = name;
    params.not_before = not_before.into();
    params.not_after = not_after.into();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages =
        vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    Ok(params)
}

// Dstack's V0 SCALE layout used by certificates issued before this crate
// handled the extension itself. Keep both enum indices and field order
// stable.
#[derive(Encode, Decode)]
enum VersionedAttestation {
    #[codec(index = 0)]
    V0 {
        quote: AttestationQuote,
        runtime_events: Vec<RuntimeEvent>,
        report_data: [u8; 64],
        config: String,
    },
}

#[derive(Encode, Decode)]
enum AttestationQuote {
    #[codec(index = 0)]
    DstackTdx { quote: Vec<u8>, event_log: Vec<TdxEvent> },
}

#[derive(Encode, Decode)]
struct TdxEvent {
    imr: u32,
    event_type: u32,
    digest: Vec<u8>,
    event: String,
    event_payload: Vec<u8>,
}

#[derive(Encode, Decode)]
struct RuntimeEvent {
    event: String,
    payload: Vec<u8>,
}

pub(super) fn attestation_extension(quote: Vec<u8>, report_data: [u8; 64]) -> CustomExtension {
    let payload = VersionedAttestation::V0 {
        quote: AttestationQuote::DstackTdx { quote, event_log: Vec::new() },
        runtime_events: Vec::new(),
        report_data,
        config: String::new(),
    };
    let der = yasna::construct_der(|writer| writer.write_bytes(&payload.encode()));
    CustomExtension::from_oid_content(VERSIONED_ATTESTATION_OID, der)
}

pub(super) fn decode_versioned_attestation(mut bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= MAX_ATTESTATION_BYTES, "attestation extension exceeds the size limit");
    let VersionedAttestation::V0 { quote: AttestationQuote::DstackTdx { quote, .. }, .. } =
        VersionedAttestation::decode_all(&mut bytes).context("Invalid V0 TDX attestation")?;
    Ok(quote)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttestationExchangeMessage, AttestedCertificateVerifier};

    #[test]
    fn preserves_dstack_v0_attestation_encoding() {
        let json = br#"{"attestation_evidence":null}"#;
        // Generated with Dstack ra-tls at 4699c48.
        let mut dstack_payload = b"\x00\x00\x74".to_vec();
        dstack_payload.extend_from_slice(json);
        dstack_payload.extend_from_slice(&[0, 0]);
        dstack_payload.extend_from_slice(&[0x42; 64]);
        dstack_payload.push(0);
        let der = yasna::construct_der(|writer| writer.write_bytes(&dstack_payload));
        assert_eq!(attestation_extension(json.to_vec(), [0x42; 64]).content(), der);
        assert_eq!(decode_versioned_attestation(&dstack_payload).unwrap(), json);

        dstack_payload.push(0);
        assert!(decode_versioned_attestation(&dstack_payload).is_err());
    }

    #[test]
    fn reads_legacy_json_quote_extension() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        let json = serde_json::to_vec(&AttestationExchangeMessage::without_attestation()).unwrap();
        params.custom_extensions.push(CustomExtension::from_oid_content(
            TDX_QUOTE_OID,
            yasna::construct_der(|writer| writer.write_bytes(&json)),
        ));
        let cert = params.self_signed(&key).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
        let payload =
            AttestedCertificateVerifier::extract_custom_attestation_from_cert(&parsed).unwrap();
        assert!(payload.attestation_evidence.is_none());
    }

    #[test]
    fn validates_ca_pem_key_pair() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::default().self_signed(&key).unwrap();
        let pem = cert.pem();
        let ca = CaCert::new(pem.clone(), key.serialize_pem()).unwrap();
        assert_eq!(ca.pem_cert, pem);

        let other_key = KeyPair::generate().unwrap();
        assert!(CaCert::new(pem, other_key.serialize_pem()).is_err());
    }
}
