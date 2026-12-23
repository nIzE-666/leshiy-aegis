//! Local DNS `AAAA` suppression guard for IPv4-only VPN sessions.
//!
//! On mobile networks (especially Russian LTE / NAT64 carriers) and IPv4-only VPN tunnels,
//! applications such as Instagram, WhatsApp, and Telegram query `AAAA` alongside `A` and then
//! stall for 30–180 seconds waiting on broken/kill-switched IPv6 Happy-Eyeballs fallbacks.
//!
//! When [`crate::TunConfig::should_suppress_aaaa`] is enabled, UDP/53 `AAAA` queries are
//! answered locally in 0 RTT with a valid RFC 1035 `NOERROR` / NODATA (`ANCOUNT = 0`) reply
//! while `A`, `TXT`, `HTTPS`/`SVCB`, and all other DNS queries continue through the tunnel
//! untouched.

/// Standard DNS destination port intercepted by the guard.
pub const DNS_PORT: u16 = 53;

/// Fixed RFC 1035 DNS header size in bytes.
const DNS_HEADER_LEN: usize = 12;
/// Maximum RFC 1035 wire length of a domain name (including length prefixes and root zero byte).
const MAX_DNS_NAME_LEN: usize = 255;

/// DNS `QTYPE` for IPv6 address records (`AAAA`, RFC 3596).
const QTYPE_AAAA: u16 = 28;
/// DNS `QCLASS` for Internet (`IN`, RFC 1035).
const QCLASS_IN: u16 = 1;

// DNS header flag bitmasks (RFC 1035 §4.1.1).
const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

/// Validate that `udp_payload` is a well-formed standard single-question DNS query for
/// `QTYPE = AAAA (28)`, `QCLASS = IN (1)` and return the byte offset immediately after the
/// Question section.
fn parse_aaaa_question_end(udp_payload: &[u8]) -> Option<usize> {
    if udp_payload.len() < DNS_HEADER_LEN {
        return None;
    }

    let flags = u16::from_be_bytes([udp_payload[2], udp_payload[3]]);
    // Must be a non-truncated standard QUERY (QR = 0, OPCODE = 0, TC = 0).
    if (flags & (FLAG_QR | FLAG_OPCODE_MASK | FLAG_TC)) != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([udp_payload[4], udp_payload[5]]);
    let ancount = u16::from_be_bytes([udp_payload[6], udp_payload[7]]);
    let nscount = u16::from_be_bytes([udp_payload[8], udp_payload[9]]);
    let arcount = u16::from_be_bytes([udp_payload[10], udp_payload[11]]);

    // Only rewrite standard single-question queries with no pre-populated answer/authority RRs.
    // Additional records (ARCOUNT > 0, e.g. EDNS0 OPT) are allowed and stripped from the
    // synthesized NODATA reply.
    if qdcount != 1 || ancount != 0 || nscount != 0 {
        return None;
    }

    let mut offset = DNS_HEADER_LEN;
    let mut name_wire_len = 0usize;
    loop {
        let &label_len = udp_payload.get(offset)?;
        offset += 1;
        name_wire_len += 1;
        if name_wire_len > MAX_DNS_NAME_LEN {
            return None;
        }
        if label_len == 0 {
            break;
        }
        // Reject compression pointers (top two bits set) and invalid label lengths (> 63):
        // a single question at offset 12 has no earlier name to compress against.
        if (label_len & 0xC0) != 0 {
            return None;
        }
        let len = usize::from(label_len);
        name_wire_len += len;
        if name_wire_len > MAX_DNS_NAME_LEN {
            return None;
        }
        offset = offset.checked_add(len)?;
        if offset > udp_payload.len() {
            return None;
        }
    }

    let question_end = offset.checked_add(4)?;
    if question_end > udp_payload.len() {
        return None;
    }

    let qtype = u16::from_be_bytes([udp_payload[offset], udp_payload[offset + 1]]);
    let qclass = u16::from_be_bytes([udp_payload[offset + 2], udp_payload[offset + 3]]);
    if qtype != QTYPE_AAAA || qclass != QCLASS_IN {
        return None;
    }

    if arcount == 0 {
        if question_end != udp_payload.len() {
            return None;
        }
    } else if question_end == udp_payload.len() {
        return None;
    }

    Some(question_end)
}

/// Returns `true` if `udp_payload` is a valid standard DNS query asking for a single `AAAA`
/// (`IN`) record.
pub fn is_dns_aaaa_query(udp_payload: &[u8]) -> bool {
    parse_aaaa_question_end(udp_payload).is_some()
}

/// Synthesize a valid RFC 1035 empty `NOERROR` (`ANCOUNT = 0`) DNS response for an `AAAA`
/// query, or return `None` if `udp_query` is not a standard single-question `AAAA` query.
///
/// The response preserves the transaction ID, `RD` bit, and exact Question section while setting
/// `QR = 1`, `RA = 1`, `RCODE = 0` (`NOERROR`), `QDCOUNT = 1`, and `ANCOUNT = NSCOUNT = ARCOUNT = 0`.
pub fn synthesize_empty_aaaa_response(udp_query: &[u8]) -> Option<Vec<u8>> {
    let question_end = parse_aaaa_question_end(udp_query)?;
    let req_flags = u16::from_be_bytes([udp_query[2], udp_query[3]]);
    let resp_flags = FLAG_QR | FLAG_RA | (req_flags & FLAG_RD);

    let mut resp = Vec::with_capacity(question_end);
    resp.extend_from_slice(&udp_query[0..2]);
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(&udp_query[DNS_HEADER_LEN..question_end]);
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal RFC 1035 DNS query for `domain` with given `id`, `flags`, `qtype`, `qclass`.
    fn build_query(id: u16, flags: u16, domain: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
        for label in domain.split('.').filter(|s| !s.is_empty()) {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&qclass.to_be_bytes());
        buf
    }

    #[test]
    fn detects_and_synthesizes_empty_aaaa_response() {
        let query = build_query(0xBEEF, 0x0100, "instagram.com", QTYPE_AAAA, QCLASS_IN);
        assert!(is_dns_aaaa_query(&query));

        let resp = synthesize_empty_aaaa_response(&query).expect("must synthesize AAAA reply");
        assert_eq!(resp.len(), query.len());
        // Transaction ID preserved
        assert_eq!(&resp[0..2], &[0xBE, 0xEF]);
        // Flags: QR=1, OPCODE=0, AA=0, TC=0, RD=1 (copied), RA=1, Z=0, RCODE=0 (NOERROR)
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_ne!(flags & FLAG_QR, 0, "QR must be 1");
        assert_eq!(flags & FLAG_OPCODE_MASK, 0, "OPCODE must be 0");
        assert_ne!(flags & FLAG_RD, 0, "RD must be preserved");
        assert_ne!(flags & FLAG_RA, 0, "RA must be 1");
        assert_eq!(flags & 0x000F, 0, "RCODE must be NOERROR (0)");
        assert_eq!(flags, 0x8180);
        // Counts: QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(u16::from_be_bytes([resp[8], resp[9]]), 0);
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0);
        // Question section preserved verbatim
        assert_eq!(&resp[12..], &query[12..]);
    }

    #[test]
    fn preserves_rd_zero_when_query_has_no_recursion_desired() {
        let query = build_query(0x1234, 0x0000, "web.whatsapp.com", QTYPE_AAAA, QCLASS_IN);
        let resp = synthesize_empty_aaaa_response(&query).unwrap();
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags, 0x8080);
        assert_eq!(flags & FLAG_RD, 0);
    }

    #[test]
    fn leaves_a_queries_and_other_qtypes_untouched() {
        let a_query = build_query(0x0042, 0x0100, "telegram.org", 1, QCLASS_IN);
        assert!(!is_dns_aaaa_query(&a_query));
        assert!(synthesize_empty_aaaa_response(&a_query).is_none());

        let txt_query = build_query(0x0043, 0x0100, "telegram.org", 16, QCLASS_IN);
        assert!(!is_dns_aaaa_query(&txt_query));
        assert!(synthesize_empty_aaaa_response(&txt_query).is_none());

        let https_query = build_query(0x0044, 0x0100, "telegram.org", 65, QCLASS_IN);
        assert!(!is_dns_aaaa_query(&https_query));
        assert!(synthesize_empty_aaaa_response(&https_query).is_none());

        // Non-IN class (CHAOS = 3)
        let chaos_aaaa = build_query(0x0045, 0x0100, "version.bind", QTYPE_AAAA, 3);
        assert!(!is_dns_aaaa_query(&chaos_aaaa));
        assert!(synthesize_empty_aaaa_response(&chaos_aaaa).is_none());
    }

    #[test]
    fn handles_edns0_opt_additional_record_on_aaaa_query() {
        let mut query = build_query(0xCAFE, 0x0120, "api.telegram.org", QTYPE_AAAA, QCLASS_IN);
        let question_end = query.len();
        // Set ARCOUNT = 1 and append a minimal 11-byte EDNS0 OPT RR (RFC 6891).
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[
            0x00, // NAME: root
            0x00, 0x29, // TYPE: OPT (41)
            0x04, 0xD0, // CLASS: UDP payload size 1232
            0x00, 0x00, 0x00, 0x00, // Extended RCODE / flags
            0x00, 0x00, // RDLEN = 0
        ]);

        assert!(is_dns_aaaa_query(&query));
        let resp = synthesize_empty_aaaa_response(&query).expect("EDNS0 AAAA query must succeed");
        assert_eq!(resp.len(), question_end);
        assert_eq!(&resp[0..2], &[0xCA, 0xFE]);
        // AD bit from query is cleared; QR=1, RD=1, RA=1, RCODE=0.
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0);
        assert_eq!(&resp[12..], &query[12..question_end]);
    }

    #[test]
    fn rejects_malformed_or_non_query_packets() {
        // Too short
        assert!(!is_dns_aaaa_query(&[]));
        assert!(!is_dns_aaaa_query(&[0u8; 11]));

        // Already a response (QR = 1)
        let resp_pkt = build_query(0x1111, 0x8180, "example.com", QTYPE_AAAA, QCLASS_IN);
        assert!(!is_dns_aaaa_query(&resp_pkt));

        // Non-zero OPCODE (UPDATE = 5)
        let update_pkt = build_query(0x2222, 0x2800, "example.com", QTYPE_AAAA, QCLASS_IN);
        assert!(!is_dns_aaaa_query(&update_pkt));

        // Truncated query (TC = 1)
        let tc_pkt = build_query(0x3333, 0x0300, "example.com", QTYPE_AAAA, QCLASS_IN);
        assert!(!is_dns_aaaa_query(&tc_pkt));

        // Multi-question query (QDCOUNT = 2)
        let mut multi_q = build_query(0x4444, 0x0100, "example.com", QTYPE_AAAA, QCLASS_IN);
        multi_q[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(!is_dns_aaaa_query(&multi_q));

        // Truncated mid-label
        let mut trunc = build_query(0x5555, 0x0100, "example.com", QTYPE_AAAA, QCLASS_IN);
        trunc.truncate(16);
        assert!(!is_dns_aaaa_query(&trunc));

        // Compression pointer in question QNAME (invalid / DoS vector)
        let mut ptr_q = vec![0x66, 0x66, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        ptr_q.extend_from_slice(&[0xC0, 0x0C, 0x00, 28, 0x00, 1]);
        assert!(!is_dns_aaaa_query(&ptr_q));

        // Trailing garbage with ARCOUNT = 0
        let mut trailing = build_query(0x7777, 0x0100, "example.com", QTYPE_AAAA, QCLASS_IN);
        trailing.push(0xFF);
        assert!(!is_dns_aaaa_query(&trailing));

        // Claimed ARCOUNT = 1 with no additional bytes
        let mut missing_ar = build_query(0x8888, 0x0100, "example.com", QTYPE_AAAA, QCLASS_IN);
        missing_ar[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert!(!is_dns_aaaa_query(&missing_ar));
    }
}
