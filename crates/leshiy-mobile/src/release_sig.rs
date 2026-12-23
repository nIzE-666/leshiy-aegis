//! Minisign verification for the Android in-app updater.
//!
//! The updater used to trust `SHA256SUMS` fetched from the same GitHub release as the APK, which
//! only proves the download wasn't corrupted, not who published it. The release pipeline signs
//! `SHA256SUMS` with Leshiy-AEGIS's own minisign key — passed at compile time via
//! `AEGIS_MINISIGN_PUBKEY` — and the app refuses checksums that key did not sign.
//!
//! Fail-closed policy:
//! - Builds without `AEGIS_MINISIGN_PUBKEY` (local/dev builds or unsigned prereleases) embed no
//!   signing key and fail closed (`is_release_signing_configured() == false`,
//!   `verify_release_checksums(...) == false`).
//! - Upstream `bigunmd/leshiy`'s minisign public key is explicitly rejected and can never be
//!   trusted for Leshiy-AEGIS releases.
//!
//! Format (minisign 0.11): the public key is `base64("Ed" ‖ key_id[8] ‖ ed25519_pk[32])`; the
//! signature file is an untrusted comment line, `base64(alg[2] ‖ key_id[8] ‖ sig[64])`, a
//! `trusted comment: …` line, and `base64(global_sig[64])` over `sig ‖ trusted_comment`. `alg` is
//! `ED` (the default: the signed message is BLAKE2b-512 of the file) or legacy `Ed` (the raw file).
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, VerifyingKey};

/// Upstream `bigunmd/leshiy` minisign public key.
///
/// Leshiy-AEGIS MUST NEVER trust this key for Android release verification — it is listed here
/// solely so we can detect and explicitly reject accidental reuse.
const UPSTREAM_BIGUNMD_MINISIGN_PUBKEY: &str =
    "RWTdtVTZBm+928JVtALfb1pBJf013uPjatAh3WwNV20EqaEoQmulZgXU";

/// Optional compile-time AEGIS minisign public key injected during signed builds
/// (`AEGIS_MINISIGN_PUBKEY`, either a bare `RW...` line or a 2-line minisign `.pub` file).
const COMPILED_AEGIS_MINISIGN_PUBKEY: Option<&str> = option_env!("AEGIS_MINISIGN_PUBKEY");

/// Decode a base64 minisign public key line (`"Ed" || key_id[8] || ed25519_pk[32]`).
fn decode_pubkey(pubkey_b64: &str) -> Option<([u8; 8], VerifyingKey)> {
    let pk = B64.decode(pubkey_b64.trim()).ok()?;
    if pk.len() != 42 || &pk[..2] != b"Ed" {
        return None;
    }
    let key_id: [u8; 8] = pk[2..10].try_into().ok()?;
    let key = VerifyingKey::from_bytes(pk[10..].try_into().ok()?).ok()?;
    Some((key_id, key))
}

/// Resolve and validate an AEGIS minisign public key from either a bare `RW...` line or a
/// 2-line minisign `.pub` file (extracting the last non-empty line).
///
/// Explicitly rejects empty strings, malformed keys, and upstream `bigunmd/leshiy`'s public key.
fn parse_aegis_pubkey(raw: &str) -> Option<&str> {
    let line = raw.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    if line == UPSTREAM_BIGUNMD_MINISIGN_PUBKEY {
        return None;
    }
    decode_pubkey(line)?;
    Some(line)
}

fn embedded_aegis_pubkey() -> Option<&'static str> {
    COMPILED_AEGIS_MINISIGN_PUBKEY.and_then(parse_aegis_pubkey)
}

fn verify_with_configured_key(configured: Option<&str>, sums: &[u8], minisig: &str) -> bool {
    configured
        .and_then(parse_aegis_pubkey)
        .is_some_and(|key| verify(key, sums, minisig).is_some())
}

/// True when this build embeds a valid, non-upstream AEGIS release signing key
/// (`AEGIS_MINISIGN_PUBKEY`).
#[uniffi::export]
pub fn is_release_signing_configured() -> bool {
    embedded_aegis_pubkey().is_some()
}

/// True only when a valid AEGIS release signing key is embedded at build time and `minisig` is
/// a valid signature of exactly `sums` by that key.
///
/// Fails closed (`false`) when `AEGIS_MINISIGN_PUBKEY` is unset, empty, malformed, or matches
/// upstream `bigunmd/leshiy`'s key.
#[uniffi::export]
pub fn verify_release_checksums(sums: Vec<u8>, minisig: String) -> bool {
    verify_with_configured_key(COMPILED_AEGIS_MINISIGN_PUBKEY, &sums, &minisig)
}

fn verify(pubkey_b64: &str, data: &[u8], minisig: &str) -> Option<()> {
    let pubkey = parse_aegis_pubkey(pubkey_b64)?;
    let (key_id, key) = decode_pubkey(pubkey)?;

    let mut lines = minisig.lines().map(|l| l.trim_end_matches('\r'));
    lines.next()?; // untrusted comment — by definition not covered by any signature
    let sig = B64.decode(lines.next()?.trim()).ok()?;
    if sig.len() != 74 || sig[2..10] != key_id {
        return None;
    }
    let file_sig = Signature::from_bytes(sig[10..].try_into().ok()?);
    let comment = lines.next()?.strip_prefix("trusted comment: ")?;
    let global = B64.decode(lines.next()?.trim()).ok()?;
    let global = Signature::from_bytes(global.as_slice().try_into().ok()?);

    match &sig[..2] {
        b"ED" => key.verify_strict(Blake2b512::digest(data).as_slice(), &file_sig),
        b"Ed" => key.verify_strict(data, &file_sig),
        _ => return None,
    }
    .ok()?;
    let mut signed = sig[10..].to_vec();
    signed.extend_from_slice(comment.as_bytes());
    key.verify_strict(&signed, &global).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors made with `minisign 0.11` and a throwaway key (never used for anything else).
    const TEST_PUB: &str = "RWRRMN6Co2BDmitECh/7zwDqKZWFAxf3Dg+sSh6UHMatS+n2KEWdnuUs";
    const SUMS: &[u8] = b"abc123  leshiy_v9.9.9.apk\n";
    const PREHASHED: &str = "untrusted comment: signature from minisign secret key
RURRMN6Co2BDmt4fYh1qq2OMIKlCCODQo9AlNe+j5W4LHU2c+ixuY6liKZcElyEA5NNkMKcFJfAq1+9f8gf8zZk0YgKdgXwyKwE=
trusted comment: timestamp:1 file:SHA256SUMS
o2pZ29fsLN0fR660rxP3f+OH2+rvAMkgD5qCQwUEHrt8Xokb60UK2GZZXhYc/xz8U5JmuhtBhzb8hX3psorTDA==
";
    const LEGACY: &str = "untrusted comment: signature from minisign secret key
RWRRMN6Co2BDmoye5iTfAZkuuKeRvZhH3XmtByVgBRmqtAaGIEJsb9mAItebwd0/frk7FvozRPTse9Ir0NXiaHcbWh5Zpwcusg4=
trusted comment: timestamp:1 file:SHA256SUMS
D6k3lWXxc+t7yBD0cADvoUgGGsnkL28G26A05rcdQO9jJc/akVhdgEpBS97O4RerxsgWeIvY4Y46IqSeO0hWCQ==
";

    #[test]
    fn fails_closed_when_aegis_pubkey_is_unset() {
        assert!(parse_aegis_pubkey("").is_none());
        assert!(parse_aegis_pubkey("   \r\n\t  ").is_none());
        assert!(!verify_with_configured_key(None, SUMS, PREHASHED));
        assert!(!verify_with_configured_key(Some(""), SUMS, PREHASHED));
        assert!(!verify_with_configured_key(Some("   \n"), SUMS, LEGACY));

        if COMPILED_AEGIS_MINISIGN_PUBKEY.is_none() {
            assert!(!is_release_signing_configured());
            assert!(!verify_release_checksums(SUMS.to_vec(), PREHASHED.into()));
            assert!(!verify_release_checksums(SUMS.to_vec(), LEGACY.into()));
        }
    }

    #[test]
    fn rejects_upstream_bigunmd_pubkey() {
        assert!(parse_aegis_pubkey(UPSTREAM_BIGUNMD_MINISIGN_PUBKEY).is_none());
        let two_line_upstream = format!(
            "untrusted comment: minisign public key DBBD6F06D954B5DD\n{UPSTREAM_BIGUNMD_MINISIGN_PUBKEY}\n"
        );
        assert!(parse_aegis_pubkey(&two_line_upstream).is_none());
        assert!(!verify_with_configured_key(
            Some(UPSTREAM_BIGUNMD_MINISIGN_PUBKEY),
            SUMS,
            PREHASHED
        ));
        assert!(!verify_with_configured_key(
            Some(&two_line_upstream),
            SUMS,
            PREHASHED
        ));
        assert!(verify(UPSTREAM_BIGUNMD_MINISIGN_PUBKEY, SUMS, PREHASHED).is_none());
    }

    #[test]
    fn parses_bare_and_two_line_pubkeys_and_accepts_prehashed_and_legacy_signatures() {
        assert_eq!(parse_aegis_pubkey(TEST_PUB), Some(TEST_PUB));
        let two_line = format!("untrusted comment: Leshiy-AEGIS test key\n{TEST_PUB}\n");
        assert_eq!(parse_aegis_pubkey(&two_line), Some(TEST_PUB));
        let two_line_crlf =
            format!("untrusted comment: Leshiy-AEGIS test key\r\n  {TEST_PUB}  \r\n\r\n");
        assert_eq!(parse_aegis_pubkey(&two_line_crlf), Some(TEST_PUB));

        assert!(verify(TEST_PUB, SUMS, PREHASHED).is_some());
        assert!(verify(TEST_PUB, SUMS, LEGACY).is_some());
        assert!(verify(TEST_PUB, SUMS, &PREHASHED.replace('\n', "\r\n")).is_some());
        assert!(verify(&two_line, SUMS, PREHASHED).is_some());
        assert!(verify_with_configured_key(Some(TEST_PUB), SUMS, PREHASHED));
        assert!(verify_with_configured_key(Some(&two_line), SUMS, PREHASHED));
        assert!(verify_with_configured_key(Some(&two_line), SUMS, LEGACY));
    }

    #[test]
    fn rejects_a_tampered_file() {
        assert!(verify(TEST_PUB, b"abc124  leshiy_v9.9.9.apk\n", PREHASHED).is_none());
        assert!(verify(TEST_PUB, b"abc124  leshiy_v9.9.9.apk\n", LEGACY).is_none());
        assert!(!verify_with_configured_key(
            Some(TEST_PUB),
            b"abc124  leshiy_v9.9.9.apk\n",
            PREHASHED
        ));
    }

    #[test]
    fn rejects_a_tampered_trusted_comment() {
        let forged = PREHASHED.replace("file:SHA256SUMS", "file:SHA256SUMZ");
        assert!(verify(TEST_PUB, SUMS, &forged).is_none());
        assert!(!verify_with_configured_key(Some(TEST_PUB), SUMS, &forged));
    }

    #[test]
    fn rejects_another_key_and_garbage() {
        let mut other_pk = B64.decode(TEST_PUB).unwrap();
        other_pk[2] ^= 0xff; // distinct valid 42-byte Ed25519 minisign pubkey with different key_id
        let other_pub = B64.encode(&other_pk);
        assert_eq!(parse_aegis_pubkey(&other_pub), Some(other_pub.as_str()));
        assert!(verify(&other_pub, SUMS, PREHASHED).is_none());

        assert!(parse_aegis_pubkey("not base64").is_none());
        assert!(parse_aegis_pubkey("untrusted comment: missing key line\n").is_none());
        assert!(verify(TEST_PUB, SUMS, "").is_none());
        assert!(verify(TEST_PUB, SUMS, "untrusted comment: x\nnot base64\n").is_none());
    }
}
