//! Declarative browser TLS fingerprint profiles. Values mirror a real capture
//! (see tests/fixtures/SOURCE.md); ordering is significant for JA3/JA4 reproduction.
//!
//! `Profile::yandex()` is the default profile, matching an **authentic** Yandex
//! Browser 26.4.0.0 (Chromium 146, Windows 11) ClientHello captured on 2026-06-10
//! via tls.peet.ws and browserleaks (see SOURCE.md). Both the hashed JA4 and the
//! raw `ja4_r` field lists were confirmed against ground truth:
//!   JA4 = t13d1516h2_8daaf6152771_d8a2da3f94cd
//! The field lists are chosen so that when projected into a `ClientHelloView`, the
//! computed JA4 equals the committed fixture `yandex.ja4`.

/// Primary GREASE placeholder value (RFC 8701, §3.1).
/// Any value where both bytes are equal and their lower nibble is 0xA is valid.
/// JA4/JA3 strip all GREASE values before hashing, so changing this constant
/// does not affect the computed fingerprint hashes.
const GREASE: u16 = 0x0a0a;

/// Secondary GREASE value used where a second GREASE entry is needed in the same
/// extension list (e.g. the trailing GREASE extension in the Yandex profile).
/// Must be a different GREASE value than `GREASE` so that rustls does not reject
/// the ClientHello with `DuplicateExtension`.  0x1a1a satisfies the GREASE
/// predicate: `(0x1a1a & 0x0f0f) == 0x0a0a` and `0x1a == 0x1a`.
const GREASE2: u16 = 0x1a1a;

/// Declarative browser TLS fingerprint profile.
///
/// All list fields carry their values in **wire order** including GREASE placeholders
/// at the positions a real browser would place them. The JA3/JA4 functions in `ja.rs`
/// automatically strip GREASE before computing fingerprint hashes.
#[derive(Clone, Debug)]
pub struct Profile {
    /// Identifying name for this profile (e.g. "yandex", "chrome").
    pub name: &'static str,
    /// Cipher suites in wire order; includes GREASE placeholder(s) in real positions.
    pub cipher_suites: Vec<u16>,
    /// Extension type IDs in wire order; includes GREASE placeholder(s) in real positions.
    pub extensions: Vec<u16>,
    /// Supported elliptic curve groups (extension 0x000A) in wire order.
    pub supported_groups: Vec<u16>,
    /// EC point formats (extension 0x000B): typically just `[0x00]` (uncompressed).
    pub ec_point_formats: Vec<u8>,
    /// Signature algorithms (extension 0x000D) in wire order (NOT sorted).
    pub sig_algs: Vec<u16>,
    /// Supported TLS versions (extension 0x002B) in wire order; first entry is often GREASE.
    pub supported_versions: Vec<u16>,
    /// ALPN protocols in wire order; e.g. `["h2", "http/1.1"]`.
    pub alpn: Vec<String>,
}

impl Profile {
    /// Default profile: Yandex Browser (Russia-blending camouflage).
    ///
    /// Field values are taken from an authentic Yandex Browser 26.4.0.0 (Chromium 146,
    /// Windows 11) capture documented in `tests/fixtures/SOURCE.md`.
    /// When these lists are projected into a `ClientHelloView` (with `has_sni = true`),
    /// `ja4(&view)` produces the exact JA4 string committed in `tests/fixtures/yandex.ja4`,
    /// and `ja4_r(&view)` matches `tests/fixtures/yandex.ja4_r`.
    ///
    /// JA4 part A breakdown: `t13d1516h2`
    ///   - protocol = `t` (TCP/TLS)
    ///   - version  = `13` (TLS 1.3, from supported_versions containing 0x0304)
    ///   - sni      = `d` (has_sni = true, domain present)
    ///   - ciphers  = `15` (15 non-GREASE cipher suites)
    ///   - exts     = `16` (16 non-GREASE extensions)
    ///   - alpn     = `h2` (first+last chars of "h2")
    pub fn yandex() -> Profile {
        Profile {
            name: "yandex",

            // 1 GREASE placeholder (position 0) + 15 real cipher suites.
            // Non-GREASE count = 15 → JA4 Part A nci = 15.
            // Source: SOURCE.md "Cipher Suites" table.
            cipher_suites: vec![
                GREASE, // position 0: GREASE placeholder (any 0x?A?A)
                4865,   // 0x1301 TLS_AES_128_GCM_SHA256
                4866,   // 0x1302 TLS_AES_256_GCM_SHA384
                4867,   // 0x1303 TLS_CHACHA20_POLY1305_SHA256
                49195,  // 0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                49199,  // 0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                49196,  // 0xC02C TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                49200,  // 0xC030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                52393,  // 0xCCA9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                52392,  // 0xCCA8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                49171,  // 0xC013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                49172,  // 0xC014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                156,    // 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
                157,    // 0x009D TLS_RSA_WITH_AES_256_GCM_SHA384
                47,     // 0x002F TLS_RSA_WITH_AES_128_CBC_SHA
                53,     // 0x0035 TLS_RSA_WITH_AES_256_CBC_SHA
            ],

            // GREASE at start, 16 real extensions, GREASE at end — as real Chrome does.
            // Non-GREASE count = 16 → JA4 Part A nex = 16.
            // Order from the observed JA3 capture in SOURCE.md:
            //   51,27,65281,18,45,0,35,5,11,43,16,65037,23,17613,13,10
            extensions: vec![
                GREASE, // position 0: GREASE extension (before first real extension)
                51,     // 0x0033 key_share
                27,     // 0x001B compress_certificate
                65281,  // 0xFF01 renegotiation_info
                18,     // 0x0012 signed_certificate_timestamp (SCT)
                45,     // 0x002D psk_key_exchange_modes
                0,      // 0x0000 server_name (SNI)
                35,     // 0x0023 session_ticket
                5,      // 0x0005 status_request
                11,     // 0x000B ec_point_formats
                43,     // 0x002B supported_versions
                16,     // 0x0010 ALPN
                65037,  // 0xFE0D encrypted_client_hello (ECH / GREASE outer in real Chrome)
                23,     // 0x0017 extended_master_secret
                17613,  // 0x44CD application_settings (ALPS)
                13,     // 0x000D signature_algorithms
                10,     // 0x000A supported_groups
                GREASE2, // position 17: second GREASE extension (after last real extension)
                        // Must differ from position-0 GREASE to avoid DuplicateExtension.
            ],

            // GREASE + 4 real groups.
            // Source: SOURCE.md "Supported Groups" table.
            supported_groups: vec![
                GREASE, // GREASE placeholder
                4588,   // 0x11EC X25519MLKEM768 (hybrid post-quantum)
                29,     // 0x001D x25519
                23,     // 0x0017 secp256r1 (P-256)
                24,     // 0x0018 secp384r1 (P-384)
            ],

            // Uncompressed only — the universal Chrome/Yandex ec_point_format.
            ec_point_formats: vec![0x00],

            // 8 signature algorithms in wire order (NOT sorted).
            // Source: SOURCE.md "Signature Algorithms" table.
            sig_algs: vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0804, // rsa_pss_rsae_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0805, // rsa_pss_rsae_sha384
                0x0501, // rsa_pkcs1_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0601, // rsa_pkcs1_sha512
            ],

            // GREASE + TLS 1.3 + TLS 1.2, as Chrome sends.
            supported_versions: vec![
                GREASE, // GREASE placeholder
                0x0304, // TLS 1.3
                0x0303, // TLS 1.2
            ],

            alpn: vec!["h2".into(), "http/1.1".into()],
        }
    }

    /// Secondary profile: Chrome (PQ).
    ///
    /// Delegates to `chrome_pq()` with `name = "chrome"` so existing callers and
    /// tests expecting `Profile::chrome()` keep working unchanged.
    pub fn chrome() -> Profile {
        let mut p = Profile::chrome_pq();
        p.name = "chrome";
        p
    }

    /// Chrome 138+ Post-Quantum profile (BoringSSL).
    ///
    /// Uses real GREASE slots, `X25519MLKEM768` (`0x11EC`) hybrid PQ group,
    /// ALPN `h2`/`http/1.1`, and Chrome 138's canonical extension order
    /// (distinct from `yandex()`'s captured order).
    pub fn chrome_pq() -> Profile {
        Profile {
            name: "chrome_pq",

            // 1 GREASE placeholder + 15 Chromium/BoringSSL cipher suites.
            cipher_suites: vec![
                GREASE, // position 0: GREASE placeholder
                4865,   // 0x1301 TLS_AES_128_GCM_SHA256
                4866,   // 0x1302 TLS_AES_256_GCM_SHA384
                4867,   // 0x1303 TLS_CHACHA20_POLY1305_SHA256
                49195,  // 0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                49199,  // 0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                49196,  // 0xC02C TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                49200,  // 0xC030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                52393,  // 0xCCA9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                52392,  // 0xCCA8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                49171,  // 0xC013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                49172,  // 0xC014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                156,    // 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
                157,    // 0x009D TLS_RSA_WITH_AES_256_GCM_SHA384
                47,     // 0x002F TLS_RSA_WITH_AES_128_CBC_SHA
                53,     // 0x0035 TLS_RSA_WITH_AES_256_CBC_SHA
            ],

            // Chrome 138+ canonical extension order (distinct from yandex()'s order):
            // leading GREASE + 16 real extensions + trailing GREASE2.
            extensions: vec![
                GREASE,  // leading GREASE extension
                0,       // 0x0000 server_name (SNI)
                23,      // 0x0017 extended_master_secret
                65281,   // 0xFF01 renegotiation_info
                10,      // 0x000A supported_groups
                11,      // 0x000B ec_point_formats
                35,      // 0x0023 session_ticket
                16,      // 0x0010 ALPN
                5,       // 0x0005 status_request
                13,      // 0x000D signature_algorithms
                18,      // 0x0012 signed_certificate_timestamp (SCT)
                51,      // 0x0033 key_share
                45,      // 0x002D psk_key_exchange_modes
                43,      // 0x002B supported_versions
                27,      // 0x001B compress_certificate
                17613,   // 0x44CD application_settings (ALPS new codepoint, Chrome 133+)
                65037,   // 0xFE0D encrypted_client_hello (GREASE-ECH outer)
                GREASE2, // trailing GREASE extension
            ],

            supported_groups: vec![
                GREASE, // GREASE placeholder
                4588,   // 0x11EC X25519MLKEM768 (hybrid post-quantum)
                29,     // 0x001D x25519
                23,     // 0x0017 secp256r1 (P-256)
                24,     // 0x0018 secp384r1 (P-384)
            ],

            ec_point_formats: vec![0x00],

            sig_algs: vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0804, // rsa_pss_rsae_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0805, // rsa_pss_rsae_sha384
                0x0501, // rsa_pkcs1_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0601, // rsa_pkcs1_sha512
            ],

            supported_versions: vec![
                GREASE, // GREASE placeholder
                0x0304, // TLS 1.3
                0x0303, // TLS 1.2
            ],

            alpn: vec!["h2".into(), "http/1.1".into()],
        }
    }

    /// Firefox 136+ Post-Quantum profile (NSS).
    ///
    /// Authentic Firefox/NSS TLS 1.3 fingerprint: no GREASE values anywhere,
    /// Firefox's 17-suite cipher order (ChaCha20 before AES-256-GCM, includes
    /// `0xC00A`/`0xC009`), `X25519MLKEM768` (`0x11EC`), Firefox's NSS extension
    /// set and deterministic order (`delegated_credentials`, `record_size_limit`,
    /// `compress_certificate`, GREASE-ECH; no ALPS/SCT), and Firefox's 11
    /// signature algorithms. Breaks Chromium/uTLS monoculture.
    pub fn firefox_pq() -> Profile {
        Profile {
            name: "firefox_pq",

            // 17 real Firefox/NSS cipher suites (no GREASE; ChaCha20 before AES-256-GCM).
            cipher_suites: vec![
                4865,  // 0x1301 TLS_AES_128_GCM_SHA256
                4867,  // 0x1303 TLS_CHACHA20_POLY1305_SHA256
                4866,  // 0x1302 TLS_AES_256_GCM_SHA384
                49195, // 0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                49199, // 0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                52393, // 0xCCA9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                52392, // 0xCCA8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                49196, // 0xC02C TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                49200, // 0xC030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                49162, // 0xC00A TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                49161, // 0xC009 TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                49171, // 0xC013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                49172, // 0xC014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                156,   // 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
                157,   // 0x009D TLS_RSA_WITH_AES_256_GCM_SHA384
                47,    // 0x002F TLS_RSA_WITH_AES_128_CBC_SHA
                53,    // 0x0035 TLS_RSA_WITH_AES_256_CBC_SHA
            ],

            // 16 real Firefox 136+ extensions in NSS wire order (no GREASE).
            extensions: vec![
                0,     // 0x0000 server_name (SNI)
                23,    // 0x0017 extended_master_secret
                65281, // 0xFF01 renegotiation_info
                10,    // 0x000A supported_groups
                11,    // 0x000B ec_point_formats
                35,    // 0x0023 session_ticket
                16,    // 0x0010 ALPN
                5,     // 0x0005 status_request
                34,    // 0x0022 delegated_credentials (RFC 9345)
                28,    // 0x001C record_size_limit (RFC 8449)
                51,    // 0x0033 key_share
                43,    // 0x002B supported_versions
                13,    // 0x000D signature_algorithms
                45,    // 0x002D psk_key_exchange_modes
                27,    // 0x001B compress_certificate (Firefox 130+)
                65037, // 0xFE0D encrypted_client_hello (GREASE-ECH outer)
            ],

            // Firefox 136+ PQ groups (no GREASE): X25519MLKEM768 + curves + FFDHE.
            supported_groups: vec![
                4588, // 0x11EC X25519MLKEM768 (hybrid post-quantum)
                29,   // 0x001D x25519
                23,   // 0x0017 secp256r1 (P-256)
                24,   // 0x0018 secp384r1 (P-384)
                25,   // 0x0019 secp521r1 (P-521)
                256,  // 0x0100 ffdhe2048
                257,  // 0x0101 ffdhe3072
            ],

            ec_point_formats: vec![0x00],

            // 11 authentic Firefox/NSS signature algorithms (ECDSA, RSA-PSS, RSA-PKCS1, SHA1).
            sig_algs: vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0603, // ecdsa_secp521r1_sha512
                0x0804, // rsa_pss_rsae_sha256
                0x0805, // rsa_pss_rsae_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0401, // rsa_pkcs1_sha256
                0x0501, // rsa_pkcs1_sha384
                0x0601, // rsa_pkcs1_sha512
                0x0203, // ecdsa_sha1
                0x0201, // rsa_pkcs1_sha1
            ],

            // TLS 1.3 + TLS 1.2 (no GREASE).
            supported_versions: vec![0x0304, 0x0303],

            alpn: vec!["h2".into(), "http/1.1".into()],
        }
    }

    /// Coherent non-PQ Chrome 120 profile (fits in a single TCP segment, ~517 B).
    ///
    /// Advertises only classical groups (`x25519`, `P-256`, `P-384`, plus GREASE)
    /// without `0x11EC`, and uses Chrome 120's pre-133 ALPS codepoint (`0x4469`).
    /// Used as a clean fallback when an ISP/DPI drops 2-segment PQ ClientHellos.
    pub fn chrome_classic() -> Profile {
        Profile {
            name: "chrome_classic",

            cipher_suites: vec![
                GREASE, // position 0: GREASE placeholder
                4865,   // 0x1301 TLS_AES_128_GCM_SHA256
                4866,   // 0x1302 TLS_AES_256_GCM_SHA384
                4867,   // 0x1303 TLS_CHACHA20_POLY1305_SHA256
                49195,  // 0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                49199,  // 0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                49196,  // 0xC02C TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                49200,  // 0xC030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                52393,  // 0xCCA9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                52392,  // 0xCCA8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                49171,  // 0xC013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                49172,  // 0xC014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                156,    // 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
                157,    // 0x009D TLS_RSA_WITH_AES_256_GCM_SHA384
                47,     // 0x002F TLS_RSA_WITH_AES_128_CBC_SHA
                53,     // 0x0035 TLS_RSA_WITH_AES_256_CBC_SHA
            ],

            // Chrome 120 extension set (with Chrome 120's ALPS 0x4469 = 17513).
            extensions: vec![
                GREASE,  // leading GREASE extension
                0,       // 0x0000 server_name (SNI)
                23,      // 0x0017 extended_master_secret
                65281,   // 0xFF01 renegotiation_info
                10,      // 0x000A supported_groups
                11,      // 0x000B ec_point_formats
                35,      // 0x0023 session_ticket
                16,      // 0x0010 ALPN
                5,       // 0x0005 status_request
                13,      // 0x000D signature_algorithms
                18,      // 0x0012 signed_certificate_timestamp (SCT)
                51,      // 0x0033 key_share
                45,      // 0x002D psk_key_exchange_modes
                43,      // 0x002B supported_versions
                27,      // 0x001B compress_certificate
                17513,   // 0x4469 application_settings (ALPS pre-Chrome 133 codepoint)
                65037,   // 0xFE0D encrypted_client_hello (GREASE-ECH outer)
                GREASE2, // trailing GREASE extension
            ],

            // Classical curves only (no 0x11EC ML-KEM).
            supported_groups: vec![
                GREASE, // GREASE placeholder
                29,     // 0x001D x25519
                23,     // 0x0017 secp256r1 (P-256)
                24,     // 0x0018 secp384r1 (P-384)
            ],

            ec_point_formats: vec![0x00],

            sig_algs: vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0804, // rsa_pss_rsae_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0805, // rsa_pss_rsae_sha384
                0x0501, // rsa_pkcs1_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0601, // rsa_pkcs1_sha512
            ],

            supported_versions: vec![
                GREASE, // GREASE placeholder
                0x0304, // TLS 1.3
                0x0303, // TLS 1.2
            ],

            alpn: vec!["h2".into(), "http/1.1".into()],
        }
    }

    /// Coherent non-PQ Firefox 120 profile (fits in a single TCP segment, ~510 B).
    ///
    /// Advertises only classical curves (`x25519`, `P-256`, `P-384`) without
    /// `0x11EC` and without GREASE, and omits `compress_certificate` (added in
    /// Firefox 130) so the profile remains historically self-consistent.
    pub fn firefox_classic() -> Profile {
        Profile {
            name: "firefox_classic",

            cipher_suites: vec![
                4865,  // 0x1301 TLS_AES_128_GCM_SHA256
                4867,  // 0x1303 TLS_CHACHA20_POLY1305_SHA256
                4866,  // 0x1302 TLS_AES_256_GCM_SHA384
                49195, // 0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                49199, // 0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                52393, // 0xCCA9 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                52392, // 0xCCA8 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                49196, // 0xC02C TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                49200, // 0xC030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                49162, // 0xC00A TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                49161, // 0xC009 TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                49171, // 0xC013 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                49172, // 0xC014 TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                156,   // 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
                157,   // 0x009D TLS_RSA_WITH_AES_256_GCM_SHA384
                47,    // 0x002F TLS_RSA_WITH_AES_128_CBC_SHA
                53,    // 0x0035 TLS_RSA_WITH_AES_256_CBC_SHA
            ],

            // 15 Firefox 120 extensions in NSS wire order (no GREASE, no compress_certificate).
            extensions: vec![
                0,     // 0x0000 server_name (SNI)
                23,    // 0x0017 extended_master_secret
                65281, // 0xFF01 renegotiation_info
                10,    // 0x000A supported_groups
                11,    // 0x000B ec_point_formats
                35,    // 0x0023 session_ticket
                16,    // 0x0010 ALPN
                5,     // 0x0005 status_request
                34,    // 0x0022 delegated_credentials (RFC 9345)
                51,    // 0x0033 key_share
                43,    // 0x002B supported_versions
                13,    // 0x000D signature_algorithms
                45,    // 0x002D psk_key_exchange_modes
                28,    // 0x001C record_size_limit (RFC 8449)
                65037, // 0xFE0D encrypted_client_hello (GREASE-ECH outer)
            ],

            // Classical curves only (no 0x11EC ML-KEM, no GREASE).
            supported_groups: vec![
                29, // 0x001D x25519
                23, // 0x0017 secp256r1 (P-256)
                24, // 0x0018 secp384r1 (P-384)
            ],

            ec_point_formats: vec![0x00],

            sig_algs: vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0603, // ecdsa_secp521r1_sha512
                0x0804, // rsa_pss_rsae_sha256
                0x0805, // rsa_pss_rsae_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0401, // rsa_pkcs1_sha256
                0x0501, // rsa_pkcs1_sha384
                0x0601, // rsa_pkcs1_sha512
                0x0203, // ecdsa_sha1
                0x0201, // rsa_pkcs1_sha1
            ],

            supported_versions: vec![0x0304, 0x0303],

            alpn: vec!["h2".into(), "http/1.1".into()],
        }
    }

    /// Returns `true` if this profile advertises the hybrid post-quantum group
    /// `X25519MLKEM768` (`0x11EC` / `4588`) in `supported_groups`.
    pub fn supports_mlkem(&self) -> bool {
        self.supported_groups.contains(&0x11ec)
    }

    /// Look up a built-in profile by canonical name or short alias.
    ///
    /// Recognized names: `"yandex"`, `"chrome"`, `"chrome_pq"`, `"firefox"`,
    /// `"firefox_pq"`, `"chrome_classic"`, `"firefox_classic"` (case-insensitive;
    /// hyphenated forms like `"chrome-classic"` are also accepted).
    pub fn by_name(name: &str) -> Option<Profile> {
        match name.trim().to_ascii_lowercase().as_str() {
            "yandex" => Some(Self::yandex()),
            "chrome" | "chrome_pq" | "chrome-pq" => Some(Self::chrome_pq()),
            "firefox" | "firefox_pq" | "firefox-pq" => Some(Self::firefox_pq()),
            "chrome_classic" | "chrome-classic" => Some(Self::chrome_classic()),
            "firefox_classic" | "firefox-classic" => Some(Self::firefox_classic()),
            _ => None,
        }
    }

    /// Return a coherent non-PQ fallback profile from the same browser family.
    ///
    /// Never mutates a modern PQ profile by stripping ML-KEM out (which would
    /// produce an anomalous "Frankenstein" fingerprint): instead transitions to
    /// an authentic pre-PQ release whose ClientHello fits in a single TCP segment.
    ///
    /// - `firefox*` -> [`Profile::firefox_classic`]
    /// - `yandex` / `chrome*` (and any other profile) -> [`Profile::chrome_classic`]
    pub fn non_pq_fallback(&self) -> Profile {
        if self.name.starts_with("firefox") {
            Self::firefox_classic()
        } else {
            Self::chrome_classic()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::camouflage::is_grease;
    use crate::client_hello::build_client_hello;
    use crate::ja::{ClientHelloView, ja3, ja4};

    fn fixture_str(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/{}",
            env!("CARGO_MANIFEST_DIR"),
            name
        ))
        .unwrap()
        .trim()
        .to_string()
    }

    fn profile_to_view(p: &Profile) -> ClientHelloView {
        ClientHelloView {
            legacy_version: 0x0303,
            cipher_suites: p.cipher_suites.clone(),
            extensions: p.extensions.clone(),
            supported_groups: p.supported_groups.clone(),
            ec_point_formats: p.ec_point_formats.clone(),
            sig_algs: p.sig_algs.clone(),
            alpn: p.alpn.clone(),
            has_sni: true,
            supported_versions: p.supported_versions.clone(),
        }
    }

    /// Build a ClientHelloView from the yandex Profile (has_sni=true) and assert that
    /// the computed JA4 equals the committed fixture in tests/fixtures/yandex.ja4.
    ///
    /// Expected JA4: t13d1516h2_8daaf6152771_d8a2da3f94cd
    ///   Part A: t=TCP/TLS  13=TLS1.3  d=SNI-domain  15=15-ciphers  16=16-exts  h2=ALPN
    #[test]
    fn yandex_profile_reproduces_fixture_ja4() {
        let p = Profile::yandex();
        let view = profile_to_view(&p);
        assert_eq!(ja4(&view), fixture_str("yandex.ja4"));
    }

    /// Verify the GREASE constant used in all lists is a valid GREASE value.
    #[test]
    fn grease_constant_is_valid() {
        // 0x0a0a: low nibbles of both bytes are 0xa, and both bytes are equal.
        assert_eq!(GREASE & 0x0f0f, 0x0a0a);
        assert_eq!(GREASE >> 8, GREASE & 0xff);
    }

    /// Verify that chrome() delegates to Chromium PQ with the same JA4 as yandex().
    #[test]
    fn chrome_profile_same_ja4_as_yandex() {
        let yandex_view = profile_to_view(&Profile::yandex());
        let chrome_view = profile_to_view(&Profile::chrome());
        assert_eq!(ja4(&yandex_view), ja4(&chrome_view));
    }

    /// Verify supports_mlkem() accurately reflects presence of 0x11EC across all 5 profiles.
    #[test]
    fn supports_mlkem_matches_profile_groups() {
        assert!(Profile::yandex().supports_mlkem());
        assert!(Profile::chrome_pq().supports_mlkem());
        assert!(Profile::firefox_pq().supports_mlkem());
        assert!(!Profile::chrome_classic().supports_mlkem());
        assert!(!Profile::firefox_classic().supports_mlkem());
    }

    /// Verify by_name() resolves all documented names and aliases and rejects unknown names.
    #[test]
    fn by_name_resolves_all_supported_profiles() {
        assert_eq!(Profile::by_name("yandex").unwrap().name, "yandex");
        assert_eq!(Profile::by_name("chrome").unwrap().name, "chrome_pq");
        assert_eq!(Profile::by_name("chrome_pq").unwrap().name, "chrome_pq");
        assert_eq!(Profile::by_name("firefox").unwrap().name, "firefox_pq");
        assert_eq!(Profile::by_name("firefox_pq").unwrap().name, "firefox_pq");
        assert_eq!(
            Profile::by_name("chrome_classic").unwrap().name,
            "chrome_classic"
        );
        assert_eq!(
            Profile::by_name("firefox_classic").unwrap().name,
            "firefox_classic"
        );
        assert!(Profile::by_name("safari").is_none());
        assert!(Profile::by_name("").is_none());
    }

    /// Verify non_pq_fallback() maps browser families coherently without mutating PQ profiles.
    #[test]
    fn non_pq_fallback_preserves_browser_family() {
        let y_fb = Profile::yandex().non_pq_fallback();
        assert_eq!(y_fb.name, "chrome_classic");
        assert!(!y_fb.supports_mlkem());

        let c_fb = Profile::chrome_pq().non_pq_fallback();
        assert_eq!(c_fb.name, "chrome_classic");
        assert!(!c_fb.supports_mlkem());

        let c_alias_fb = Profile::chrome().non_pq_fallback();
        assert_eq!(c_alias_fb.name, "chrome_classic");
        assert!(!c_alias_fb.supports_mlkem());

        let cc_fb = Profile::chrome_classic().non_pq_fallback();
        assert_eq!(cc_fb.name, "chrome_classic");

        let f_fb = Profile::firefox_pq().non_pq_fallback();
        assert_eq!(f_fb.name, "firefox_classic");
        assert!(!f_fb.supports_mlkem());

        let fc_fb = Profile::firefox_classic().non_pq_fallback();
        assert_eq!(fc_fb.name, "firefox_classic");
    }

    /// Verify JA4 diversity and browser-family fidelity across all 5 profiles.
    #[test]
    fn all_five_profiles_have_authentic_fingerprints() {
        let yandex = Profile::yandex();
        let chrome_pq = Profile::chrome_pq();
        let firefox_pq = Profile::firefox_pq();
        let chrome_classic = Profile::chrome_classic();
        let firefox_classic = Profile::firefox_classic();

        let ja4_yandex = ja4(&profile_to_view(&yandex));
        let ja4_chrome_pq = ja4(&profile_to_view(&chrome_pq));
        let ja4_firefox_pq = ja4(&profile_to_view(&firefox_pq));
        let ja4_chrome_classic = ja4(&profile_to_view(&chrome_classic));
        let ja4_firefox_classic = ja4(&profile_to_view(&firefox_classic));

        // Firefox PQ breaks Chromium monoculture: completely distinct JA4 from Yandex/Chrome.
        assert_ne!(ja4_firefox_pq, ja4_yandex);
        assert_ne!(ja4_firefox_pq, ja4_chrome_pq);
        assert!(
            ja4_firefox_pq.starts_with("t13d1716h2_"),
            "unexpected firefox_pq JA4: {ja4_firefox_pq}"
        );

        // Coherent classic profiles have their own authentic JA4 distinct from modern PQ releases.
        assert_ne!(ja4_chrome_classic, ja4_yandex);
        assert_ne!(ja4_firefox_classic, ja4_firefox_pq);
        assert_ne!(ja4_firefox_classic, ja4_chrome_classic);
        assert!(
            ja4_firefox_classic.starts_with("t13d1715h2_"),
            "unexpected firefox_classic JA4: {ja4_firefox_classic}"
        );

        // Chrome PQ has a distinct canonical extension order (and canonical JA3) from Yandex.
        assert_ne!(chrome_pq.extensions, yandex.extensions);
        assert_ne!(
            ja3(&profile_to_view(&chrome_pq)),
            ja3(&profile_to_view(&yandex))
        );

        // Firefox profiles must contain ZERO GREASE values in any field.
        for ff in [&firefox_pq, &firefox_classic] {
            assert!(
                !ff.cipher_suites.iter().any(|&c| is_grease(c)),
                "{} must not have GREASE ciphers",
                ff.name
            );
            assert!(
                !ff.extensions.iter().any(|&e| is_grease(e)),
                "{} must not have GREASE extensions",
                ff.name
            );
            assert!(
                !ff.supported_groups.iter().any(|&g| is_grease(g)),
                "{} must not have GREASE groups",
                ff.name
            );
            assert!(
                !ff.supported_versions.iter().any(|&v| is_grease(v)),
                "{} must not have GREASE versions",
                ff.name
            );
        }
    }

    /// Classic non-PQ profiles must produce compact ClientHello messages (< 650 bytes)
    /// that fit inside a single TCP segment, while PQ profiles carry the 1216-byte ML-KEM share.
    #[test]
    fn classic_profiles_are_compact_and_pq_profiles_carry_mlkem() {
        let ks = [0x42u8; 32];
        let ek = [0x11u8; 1184];
        let rnd = [0xAAu8; 32];

        for classic in [Profile::chrome_classic(), Profile::firefox_classic()] {
            let ch = build_client_hello(&classic, "www.example.com", &ks, &ek, rnd);
            assert!(
                ch.len() < 650,
                "{} ClientHello should fit in one TCP segment (< 650 B), got {} B",
                classic.name,
                ch.len()
            );
            let view = ClientHelloView::parse(&ch).expect("classic CH parses");
            assert_eq!(ja4(&view), ja4(&profile_to_view(&classic)));
        }

        for pq in [
            Profile::yandex(),
            Profile::chrome_pq(),
            Profile::firefox_pq(),
        ] {
            let ch = build_client_hello(&pq, "www.example.com", &ks, &ek, rnd);
            assert!(
                ch.len() > 1500,
                "{} PQ ClientHello should include ML-KEM share (> 1500 B), got {} B",
                pq.name,
                ch.len()
            );
            let view = ClientHelloView::parse(&ch).expect("PQ CH parses");
            assert_eq!(ja4(&view), ja4(&profile_to_view(&pq)));
        }
    }
}
