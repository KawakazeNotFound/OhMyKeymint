//! Optional ASK certificate export using the local, read-only Keybox.

use std::path::Path;

use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::x509::extension::{BasicConstraints, KeyUsage};
use openssl::x509::{X509Extension, X509NameBuilder, X509};
use serde::Serialize;

pub(crate) const KEYBOX_PATH: &str = "/data/misc/keystore/omk/keybox.xml";
const ATTESTATION_OID: &str = "1.3.6.1.4.1.11129.2.1.17";

struct Issuer {
    key: PKey<Private>,
    chain: Vec<X509>,
}

/// Extract only complete elements with this exact name, not e.g. Keybox or
/// CertificateChain. Keybox PEM payloads contain no XML markup or entities.
fn elements<'a>(mut xml: &'a str, name: &str) -> Option<Vec<(&'a str, &'a str)>> {
    let opening = format!("<{name}");
    let closing = format!("</{name}>");
    let mut result = Vec::new();
    while let Some(start) = xml.find(&opening) {
        xml = &xml[start + opening.len()..];
        if !xml.starts_with('>') && !xml.starts_with(char::is_whitespace) {
            continue;
        }
        let (attributes, rest) = xml.split_once('>')?;
        let (body, rest) = rest.split_once(&closing)?;
        result.push((attributes, body.trim()));
        xml = rest;
    }
    Some(result)
}

fn normalize_pem(pem: &str) -> String {
    pem.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn attribute<'a>(mut attributes: &'a str, name: &str) -> Option<&'a str> {
    while !attributes.trim().is_empty() {
        let (key, rest) = attributes.trim_start().split_once('=')?;
        let rest = rest.trim_start();
        let quote = rest.chars().next().filter(|&c| matches!(c, '\'' | '"'))?;
        let (value, rest) = rest[1..].split_once(quote)?;
        if key.trim_end() == name {
            return Some(value);
        }
        attributes = rest;
    }
    None
}

impl Issuer {
    fn from_entry(body: &str, algorithm: Id) -> Option<Self> {
        let keys = elements(body, "PrivateKey")?;
        let [(_, pem)] = keys.as_slice() else { return None };
        let pem = normalize_pem(pem);
        let key = PKey::private_key_from_pem(pem.as_bytes()).ok()?;
        if key.id() != algorithm {
            return None;
        }
        let chains = elements(body, "CertificateChain")?;
        let [(_, chain)] = chains.as_slice() else { return None };
        let chain: Vec<_> = elements(chain, "Certificate")?
            .into_iter()
            .map(|(_, pem)| {
                let pem = normalize_pem(pem);
                X509::from_pem(pem.as_bytes()).ok()
            })
            .collect::<Option<_>>()?;
        let public = chain.first()?.public_key().ok()?;
        if !key.public_eq(&public) {
            return None;
        }
        Some(Self { key, chain })
    }

    fn from_xml(xml: &str) -> Option<Self> {
        let roots = elements(xml, "AndroidAttestation")?;
        let [(_, root)] = roots.as_slice() else { return None };
        let boxes = elements(root, "Keybox")?;
        let [(_, keybox)] = boxes.as_slice() else { return None };
        let entries = elements(keybox, "Key")?;
        for (name, algorithm) in [("rsa", Id::RSA), ("ecdsa", Id::EC)] {
            for (attributes, body) in &entries {
                if attribute(attributes, "algorithm") == Some(name) {
                    if let Some(issuer) = Self::from_entry(body, algorithm) {
                        return Some(issuer);
                    }
                }
            }
        }
        None
    }
}

fn der(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut result = tag.to_vec();
    if value.len() < 128 {
        result.push(value.len() as u8);
    } else {
        let length = value.len().to_be_bytes();
        let length = &length[length.iter().position(|&b| b != 0).unwrap()..];
        result.push(0x80 | length.len() as u8);
        result.extend_from_slice(length);
    }
    result.extend_from_slice(value);
    result
}

fn key_description(cpu_id: &str, counter: u64, uid: u32) -> Option<Vec<u8>> {
    #[derive(Serialize)]
    struct Challenge<'a> {
        cpu_id: &'a str,
        uid: u32,
        counter: u64,
    }
    if !crate::identities::valid_cpu_id(cpu_id) {
        return None;
    }
    let challenge = serde_json::to_vec(&Challenge { cpu_id, uid, counter }).ok()?;
    if challenge.len() >= 128 {
        return None;
    }
    // Fixed experimental boot values: neither payload may contain JSON braces.
    let root = der(
        &[0x30],
        &[der(&[0x04], &[0; 32]), vec![0x01, 0x01, 0xff, 0x0a, 0x01, 0x00], der(&[0x04], &[0; 32])]
            .concat(),
    );
    let tee = der(
        &[0x30],
        &[
            der(&[0xa1], &[0x31, 0x03, 0x02, 0x01, 0x02]), // purpose: SIGN
            der(&[0xa2], &[0x02, 0x01, 0x01]),             // algorithm: RSA
            der(&[0xa3], &[0x02, 0x02, 0x08, 0x00]),       // keySize: 2048
            der(&[0xa5], &[0x31, 0x03, 0x02, 0x01, 0x04]), // digest: SHA_2_256
            der(&[0xa6], &[0x31, 0x03, 0x02, 0x01, 0x03]), // padding: RSA_PSS
            // [200] rsaPublicExponent also keeps the tee SEQUENCE length from
            // being 125 (0x7d), which CertUtil would mistake for a JSON brace.
            der(&[0xbf, 0x81, 0x48], &[0x02, 0x03, 0x01, 0x00, 0x01]),
            der(&[0xbf, 0x83, 0x77], &[0x05, 0x00]), // [503] noAuthRequired
            der(&[0xbf, 0x85, 0x3e], &[0x02, 0x01, 0x00]), // [702] origin: GENERATED
            der(&[0xbf, 0x85, 0x40], &root),         // [704] rootOfTrust
        ]
        .concat(),
    );
    let suffix = [der(&[0x04], &[]), der(&[0x30], &[]), tee].concat();
    if suffix.iter().any(|&b| matches!(b, b'{' | b'}')) {
        return None;
    }
    Some(der(
        &[0x30],
        &[
            // Attestation v3 / Keymaster v4; both security levels are TEE.
            vec![0x02, 0x01, 0x03, 0x0a, 0x01, 0x01, 0x02, 0x01, 0x04, 0x0a, 0x01, 0x01],
            der(&[0x04], &challenge),
            suffix,
        ]
        .concat(),
    ))
}

pub(crate) fn key_json(
    path: &Path,
    public_pem: &str,
    cpu_id: &str,
    counter: u64,
    uid: u32,
) -> Option<Vec<u8>> {
    let xml = std::fs::read_to_string(path).ok()?;
    let issuer = Issuer::from_xml(&xml)?;
    let public = PKey::public_key_from_pem(public_pem.as_bytes()).ok()?;
    let rsa = public.rsa().ok()?;
    if rsa.n().num_bits() != 2048 || rsa.e().to_vec() != [1, 0, 1] {
        return None;
    }
    let description = key_description(cpu_id, counter, uid)?;
    let mut leaf = X509::builder().ok()?;
    leaf.set_version(2).ok()?;
    let mut serial = BigNum::new().ok()?;
    serial.rand(128, MsbOption::ONE, false).ok()?;
    let serial = serial.to_asn1_integer().ok()?;
    leaf.set_serial_number(&serial).ok()?;
    let mut subject = X509NameBuilder::new().ok()?;
    subject.append_entry_by_text("CN", "Android Keystore Key").ok()?;
    leaf.set_subject_name(&subject.build()).ok()?;
    let parent = &issuer.chain[0];
    leaf.set_issuer_name(parent.subject_name()).ok()?;
    leaf.set_pubkey(&public).ok()?;
    let now = Asn1Time::days_from_now(0).ok()?;
    if parent.not_before().compare(&now).ok()?.is_gt()
        || !parent.not_after().compare(&now).ok()?.is_gt()
    {
        return None;
    }
    leaf.set_not_before(&now).ok()?;
    leaf.set_not_after(parent.not_after()).ok()?;
    leaf.append_extension(BasicConstraints::new().critical().build().ok()?).ok()?;
    leaf.append_extension(KeyUsage::new().critical().digital_signature().build().ok()?).ok()?;
    let oid = Asn1Object::from_str(ATTESTATION_OID).ok()?;
    let contents = Asn1OctetString::new_from_bytes(&description).ok()?;
    leaf.append_extension(X509Extension::new_from_der(&oid, false, &contents).ok()?).ok()?;
    leaf.sign(&issuer.key, MessageDigest::sha256()).ok()?;
    let certs: Vec<_> = std::iter::once(leaf.build())
        .chain(issuer.chain)
        .map(|cert| String::from_utf8(cert.to_pem().ok()?).ok())
        .collect::<Option<_>>()?;
    serde_json::to_vec(&serde_json::json!({ "certs": certs })).ok()
}

#[cfg(test)]
mod tests {
    use super::{der, key_description, Issuer, ATTESTATION_OID};
    use crate::blob;
    use crate::error::{SOTER_ERR_TA_UNAVAILABLE, SOTER_OK};
    use crate::state::TaState;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{Id, PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509NameBuilder, X509};

    fn fixture(algorithm: Id, pkcs8: bool) -> (String, PKey<Private>, X509) {
        let (name, key) = if algorithm == Id::RSA {
            ("rsa", PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
        } else {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            ("ecdsa", PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap())
        };
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", "Test Keybox issuer").unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::from_unix(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(365).unwrap()).unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap()).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let private = if pkcs8 {
            key.private_key_to_pem_pkcs8().unwrap()
        } else if algorithm == Id::RSA {
            key.rsa().unwrap().private_key_to_pem().unwrap()
        } else {
            key.ec_key().unwrap().private_key_to_pem().unwrap()
        };
        let xml = format!(
            "<Key algorithm='{name}'><PrivateKey format='pem'>{}</PrivateKey>\
             <CertificateChain><NumberOfCertificates>1</NumberOfCertificates>\
             <Certificate format='pem'>{}</Certificate></CertificateChain></Key>",
            String::from_utf8(private).unwrap(),
            String::from_utf8(cert.to_pem().unwrap()).unwrap(),
        );
        (xml, key, cert)
    }

    fn wrap(entry: &str) -> String {
        format!(
            "<?xml version='1.0'?><AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes>\
             <Keybox DeviceID='test'>{entry}</Keybox></AndroidAttestation>"
        )
    }

    fn take<'a>(input: &mut &'a [u8]) -> (&'a [u8], &'a [u8]) {
        let mut end = 1;
        if input[0] & 0x1f == 0x1f {
            while input[end] & 0x80 != 0 {
                end += 1;
            }
            end += 1;
        }
        let tag = &input[..end];
        let mut length = input[end] as usize;
        end += 1;
        if length & 0x80 != 0 {
            let count = length & 0x7f;
            length =
                input[end..end + count].iter().fold(0, |len, byte| (len << 8) | *byte as usize);
            end += count;
        }
        let value = &input[end..end + length];
        *input = &input[end + length..];
        (tag, value)
    }

    fn extension_value(cert: &X509, oid: &str) -> Vec<u8> {
        let der = cert.to_der().unwrap();
        let (_, mut cert) = take(&mut der.as_slice());
        let (_, mut tbs) = take(&mut cert);
        while !tbs.is_empty() {
            let (tag, value) = take(&mut tbs);
            if tag != [0xa3] {
                continue;
            }
            let mut value = value;
            let (_, mut extensions) = take(&mut value);
            while !extensions.is_empty() {
                let (_, mut extension) = take(&mut extensions);
                let (_, object) = take(&mut extension);
                // The OID's DER content follows its tag and short length.
                let expected = if oid == ATTESTATION_OID {
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11][..]
                } else if oid == "2.5.29.19" {
                    &[0x55, 0x1d, 0x13][..]
                } else {
                    assert_eq!(oid, "2.5.29.15");
                    &[0x55, 0x1d, 0x0f][..]
                };
                if object == expected {
                    let (tag, value) = take(&mut extension);
                    return if tag == [0x04] {
                        value.to_vec()
                    } else {
                        take(&mut extension).1.to_vec()
                    };
                }
            }
        }
        panic!("missing extension {oid}")
    }

    fn assert_challenge(description: &[u8], cpu_id: &str, uid: u32, counter: u64) {
        // Java X509Certificate.getExtensionValue adds this OCTET STRING wrapper.
        let wrapped = der(&[0x04], description);
        let extension = wrapped.as_slice();
        // Mirrors CertUtil: last opening brace, last closing brace, then the
        // preceding single-byte OCTET STRING length, not a JSON substring search.
        let start = extension.iter().rposition(|&b| b == b'{').unwrap();
        let end = extension.iter().rposition(|&b| b == b'}').unwrap();
        let length = end - start + 1;
        assert!(length < 128);
        assert_eq!(extension[start - 2], 0x04);
        assert_eq!(extension[start - 1] as usize, length);
        assert!(!extension[end + 1..].iter().any(|&b| matches!(b, b'{' | b'}')));
        let challenge: serde_json::Value = serde_json::from_slice(&extension[start..=end]).unwrap();
        assert_eq!(
            challenge,
            serde_json::json!({ "cpu_id": cpu_id, "uid": uid, "counter": counter })
        );
        let mut encoded = description;
        let (_, mut fields) = take(&mut encoded);
        for (tag, value) in
            [(&[0x02][..], &[3][..]), (&[0x0a], &[1]), (&[0x02], &[4]), (&[0x0a], &[1])]
        {
            assert_eq!(take(&mut fields), (tag, value));
        }
        assert_eq!(take(&mut fields), (&[0x04][..], &extension[start..=end]));
        assert_eq!(take(&mut fields), (&[0x04][..], &[][..]));
        assert_eq!(take(&mut fields), (&[0x30][..], &[][..]));
        let (tag, mut tee) = take(&mut fields);
        assert_eq!(tag, [0x30]);
        assert!(fields.is_empty());
        for (tag, value) in [
            (&[0xa1][..], &[0x31, 3, 2, 1, 2][..]),
            (&[0xa2], &[2, 1, 1]),
            (&[0xa3], &[2, 2, 8, 0]),
            (&[0xa5], &[0x31, 3, 2, 1, 4]),
            (&[0xa6], &[0x31, 3, 2, 1, 3]),
            (&[0xbf, 0x81, 0x48], &[2, 3, 1, 0, 1]),
            (&[0xbf, 0x83, 0x77], &[5, 0]),
            (&[0xbf, 0x85, 0x3e], &[2, 1, 0]),
        ] {
            assert_eq!(take(&mut tee), (tag, value));
        }
        let (tag, mut root) = take(&mut tee);
        assert_eq!(tag, [0xbf, 0x85, 0x40]);
        let (tag, mut root) = take(&mut root);
        assert_eq!(tag, [0x30]);
        assert_eq!(take(&mut root), (&[0x04][..], &[0; 32][..]));
        assert_eq!(take(&mut root), (&[0x01][..], &[0xff][..]));
        assert_eq!(take(&mut root), (&[0x0a][..], &[0][..]));
        assert_eq!(take(&mut root), (&[0x04][..], &[0; 32][..]));
        assert!(root.is_empty());
        assert!(tee.is_empty());
    }

    #[test]
    fn ec_and_rsa_issuers_sign_ask_and_preserve_blob_and_certutil_contracts() {
        for algorithm in [Id::EC, Id::RSA] {
            for pkcs8 in [false, true] {
                let (xml, issuer, parent) = fixture(algorithm, pkcs8);
                let root = tempfile::tempdir().unwrap();
                let path = root.path().join("keybox.xml");
                let xml = wrap(&xml);
                std::fs::write(&path, &xml).unwrap();
                let mut state = TaState::generate_local().unwrap();
                state.cpu_id = "ab".repeat(18);
                assert_eq!(state.generate_ask(10123), SOTER_OK);
                state.ask_certs_keybox = Some(path.clone());
                let (code, data) = state.export_ask(10123);
                assert_eq!(code, SOTER_OK);
                let (json, signature) = blob::parse(&data).unwrap();
                assert_eq!(signature.len(), blob::SIGNATURE_LEN);
                assert!(blob::verify(&state.attk.public().unwrap(), json, signature));
                let json: serde_json::Value = serde_json::from_slice(json).unwrap();
                assert_eq!(json.as_object().unwrap().len(), 1);
                let certs = json["certs"].as_array().unwrap();
                assert_eq!(certs.len(), 2);
                for pem in certs {
                    let pem = pem.as_str().unwrap();
                    assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
                    let lines: Vec<_> = pem.lines().collect();
                    for line in &lines[1..lines.len() - 2] {
                        assert_eq!(line.len(), 64);
                    }
                    assert!((1..=64).contains(&lines[lines.len() - 2].len()));
                }
                let leaf = X509::from_pem(certs[0].as_str().unwrap().as_bytes()).unwrap();
                assert!(leaf.verify(&issuer).unwrap());
                assert_eq!(
                    leaf.issuer_name().to_der().unwrap(),
                    parent.subject_name().to_der().unwrap()
                );
                assert_eq!(certs[1].as_str().unwrap().as_bytes(), parent.to_pem().unwrap());
                let public = leaf.public_key().unwrap();
                let ask =
                    PKey::from_rsa(state.uids[&10123].ask.as_ref().unwrap().public().unwrap())
                        .unwrap();
                assert!(public.public_eq(&ask));
                let subject = leaf.subject_name().entries_by_nid(Nid::COMMONNAME).next().unwrap();
                assert_eq!(subject.data().as_slice(), b"Android Keystore Key");
                let now = Asn1Time::days_from_now(0).unwrap();
                assert!(!leaf.not_before().compare(&now).unwrap().is_gt());
                assert!(leaf.not_after().compare(&now).unwrap().is_gt());
                assert_eq!(extension_value(&leaf, "2.5.29.19"), [0x30, 0x00]);
                assert_eq!(extension_value(&leaf, "2.5.29.15"), [0x03, 0x02, 0x07, 0x80]);
                assert_challenge(&extension_value(&leaf, ATTESTATION_OID), &state.cpu_id, 10123, 1);
                assert_eq!(std::fs::read_to_string(&path).unwrap(), xml);
            }
        }
    }

    #[test]
    fn rsa_is_preferred_and_mismatched_or_empty_entries_are_rejected() {
        let (ec, _, _) = fixture(Id::EC, false);
        let (rsa, rsa_key, _) = fixture(Id::RSA, false);
        let parsed = Issuer::from_xml(&wrap(&format!("{ec}{rsa}"))).unwrap();
        assert!(parsed.key.public_eq(&rsa_key));
        let missing_chain =
            rsa.replace("<Certificate ", "<Other ").replace("</Certificate>", "</Other>");
        assert!(Issuer::from_xml(&wrap(&missing_chain)).is_none());
        let other = Rsa::generate(2048).unwrap().private_key_to_pem().unwrap();
        let wrong = String::from_utf8(other).unwrap();
        let original =
            String::from_utf8(rsa_key.rsa().unwrap().private_key_to_pem().unwrap()).unwrap();
        assert!(Issuer::from_xml(&wrap(&rsa.replace(&original, &wrong))).is_none());
        assert!(Issuer::from_xml(&wrap(&rsa.replace("</Key>", ""))).is_none());
        assert!(Issuer::from_xml(&wrap(&rsa).replace("</AndroidAttestation>", "")).is_none());
        assert!(Issuer::from_xml(&wrap(&rsa).replace("</Keybox>", "")).is_none());
    }

    fn indented_pem(pem: &str) -> String {
        pem.lines()
            .enumerate()
            .map(|(index, line)| {
                let indent = if index % 2 == 0 { " \t" } else { "\t  " };
                format!("{indent}{line}")
            })
            .collect::<Vec<_>>()
            .join("\r\n\r\n")
    }

    #[test]
    fn accepts_indented_private_key_and_certificate_pem() {
        let (xml, key, cert) = fixture(Id::RSA, false);
        let key_pem = String::from_utf8(key.rsa().unwrap().private_key_to_pem().unwrap()).unwrap();
        let cert_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();

        let indented_key = xml.replace(&key_pem, &indented_pem(&key_pem));
        assert!(Issuer::from_xml(&wrap(&indented_key)).is_some());

        let indented_cert = xml.replace(&cert_pem, &indented_pem(&cert_pem));
        assert!(Issuer::from_xml(&wrap(&indented_cert)).is_some());
    }

    #[test]
    fn rejects_malformed_or_damaged_private_key_and_certificate_pem() {
        let (xml, key, cert) = fixture(Id::RSA, false);
        let key_pem = String::from_utf8(key.rsa().unwrap().private_key_to_pem().unwrap()).unwrap();
        let cert_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();

        let damaged_key = key_pem.replace("-----BEGIN", "-----BROKEN");
        assert!(Issuer::from_xml(&wrap(&xml.replace(&key_pem, &damaged_key))).is_none());

        let damaged_cert = cert_pem.replace("-----BEGIN", "-----BROKEN");
        assert!(Issuer::from_xml(&wrap(&xml.replace(&cert_pem, &damaged_cert))).is_none());
    }

    #[test]
    fn missing_or_damaged_keybox_fails_closed_and_default_export_is_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("keybox.xml");
        let mut state = TaState::generate_local().unwrap();
        assert_eq!(state.generate_ask(10123), SOTER_OK);
        state.ask_certs_keybox = Some(path.clone());
        assert_eq!(state.export_ask(10123), (SOTER_ERR_TA_UNAVAILABLE, Vec::new()));
        for xml in ["not XML", "<Key algorithm='rsa'>broken</Key>", "<AndroidAttestation/>"] {
            std::fs::write(&path, xml).unwrap();
            assert_eq!(state.export_ask(10123), (SOTER_ERR_TA_UNAVAILABLE, Vec::new()));
        }
        let reloaded = TaState::from_json(&state.to_json()).unwrap();
        assert!(reloaded.ask_certs_keybox.is_none());
        state.ask_certs_keybox = None;
        let counter = state.uids[&10123].counter + 1;
        let (code, data) = state.export_ask(10123);
        assert_eq!(code, SOTER_OK);
        let (json, signature) = blob::parse(&data).unwrap();
        let expected = blob::key_json(
            &state.uids[&10123].ask.as_ref().unwrap().public_pem,
            &state.cpu_id,
            counter,
            10123,
        );
        assert_eq!(json, expected);
        assert!(blob::verify(&state.attk.public().unwrap(), json, signature));
    }

    #[test]
    fn hal_and_service_exports_share_the_fail_closed_mode() {
        let root = tempfile::tempdir().unwrap();
        let mut state = TaState::generate_local().unwrap();
        assert_eq!(state.generate_ask(10123), SOTER_OK);
        state.ask_certs_keybox = Some(root.path().join("missing.xml"));
        assert_eq!(
            crate::dispatch::handle_request(
                &mut state,
                crate::dispatch::TX_EXPORT_ASK,
                crate::dispatch::Request::Uid(10123),
                crate::platform::Platform::default(),
            ),
            Some(crate::dispatch::Outcome::Buffer {
                code: SOTER_ERR_TA_UNAVAILABLE,
                data: Vec::new(),
                field: 0,
            }),
        );
        let reply =
            crate::service::reply(&mut state, 10123, crate::service::TX_GET_APP_SECURE_KEY, &[])
                .unwrap()
                .unwrap();
        let expected: Vec<_> = [0i32, 1, SOTER_ERR_TA_UNAVAILABLE, 0, 0]
            .into_iter()
            .flat_map(i32::to_ne_bytes)
            .collect();
        assert_eq!(reply, expected);
    }

    #[test]
    fn challenge_scanner_handles_both_cpu_lengths_and_maximum_numeric_values() {
        for length in [32, 36] {
            let cpu = "a".repeat(length);
            for (uid, counter) in [(0, 0), (u32::MAX, u64::MAX)] {
                assert_challenge(&key_description(&cpu, counter, uid).unwrap(), &cpu, uid, counter);
            }
        }
        assert!(key_description("invalid", 1, 10123).is_none());
    }
}
