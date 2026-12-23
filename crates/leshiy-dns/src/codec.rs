//! RFC 1035 DNS wire codec, EDNS0 OPT support, RFC 7766 TCP/53 framing,
//! and RFC 4648 lowercase unpadded Base32 DNS label packing.

use crate::error::{DnsError, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// RFC 1035 fixed DNS header length in bytes.
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum length of a single DNS label (RFC 1035 §2.3.4).
pub const MAX_DNS_LABEL_LEN: usize = 63;

/// Maximum presentation length of a DNS domain name without trailing root dot.
pub const MAX_DNS_NAME_LEN: usize = 253;

/// Maximum wire-encoded length of a DNS domain name (including length octets and root `0x00`).
pub const MAX_DNS_WIRE_NAME_LEN: usize = 255;

/// Maximum size of a single `<character-string>` inside TXT RDATA (RFC 1035 §3.3.14).
pub const MAX_TXT_CHUNK_LEN: usize = 255;

/// Classic non-EDNS0 UDP DNS payload ceiling (RFC 1035 §4.2.1).
pub const LEGACY_UDP_PAYLOAD_SIZE: u16 = 512;

/// Recommended EDNS0 UDP payload size to avoid IPv4/IPv6 fragmentation (DNS Flag Day 2020 / RFC 9715).
pub const EDNS0_DEFAULT_UDP_PAYLOAD_SIZE: u16 = 1232;

/// Standard DNS class IN (Internet).
pub const CLASS_IN: u16 = 1;

/// Standard DNS RCODE values (RFC 1035 §4.1.1).
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

const MAX_COMPRESSION_JUMPS: usize = 32;
const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// DNS RR / Question type codes relevant to `leshiy-dns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordType {
    /// IPv4 address record (1).
    A,
    /// Experimental NULL record (10).
    Null,
    /// Text record (16).
    Txt,
    /// EDNS0 OPT pseudo-record (41, RFC 6891).
    Opt,
    /// Any other DNS record type code.
    Other(u16),
}

impl RecordType {
    pub fn to_u16(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Null => 10,
            RecordType::Txt => 16,
            RecordType::Opt => 41,
            RecordType::Other(v) => v,
        }
    }

    pub fn from_u16(value: u16) -> Self {
        match value {
            1 => RecordType::A,
            10 => RecordType::Null,
            16 => RecordType::Txt,
            41 => RecordType::Opt,
            other => RecordType::Other(other),
        }
    }
}

/// 12-byte RFC 1035 DNS message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct DnsHeader {
    pub id: u16,
    /// Query (`false`) or Response (`true`).
    pub qr: bool,
    /// 4-bit OPCODE (0 = standard query).
    pub opcode: u8,
    /// Authoritative Answer.
    pub aa: bool,
    /// Truncation flag (`TC=1` triggers automatic TCP/53 RFC 7766 fallback).
    pub tc: bool,
    /// Recursion Desired.
    pub rd: bool,
    /// Recursion Available.
    pub ra: bool,
    /// 3-bit Z/AD/CD reserved flags.
    pub z: u8,
    /// 4-bit response code.
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn encode(&self) -> [u8; DNS_HEADER_LEN] {
        let mut flags: u16 = 0;
        if self.qr {
            flags |= 1 << 15;
        }
        flags |= u16::from(self.opcode & 0x0F) << 11;
        if self.aa {
            flags |= 1 << 10;
        }
        if self.tc {
            flags |= 1 << 9;
        }
        if self.rd {
            flags |= 1 << 8;
        }
        if self.ra {
            flags |= 1 << 7;
        }
        flags |= u16::from(self.z & 0x07) << 4;
        flags |= u16::from(self.rcode & 0x0F);

        let mut out = [0u8; DNS_HEADER_LEN];
        out[0..2].copy_from_slice(&self.id.to_be_bytes());
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        out[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        out[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        out[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        out[10..12].copy_from_slice(&self.arcount.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < DNS_HEADER_LEN {
            return Err(DnsError::MalformedMessage(format!(
                "header too short: {} bytes",
                buf.len()
            )));
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        Ok(Self {
            id,
            qr: (flags & (1 << 15)) != 0,
            opcode: ((flags >> 11) & 0x0F) as u8,
            aa: (flags & (1 << 10)) != 0,
            tc: (flags & (1 << 9)) != 0,
            rd: (flags & (1 << 8)) != 0,
            ra: (flags & (1 << 7)) != 0,
            z: ((flags >> 4) & 0x07) as u8,
            rcode: (flags & 0x0F) as u8,
            qdcount: u16::from_be_bytes([buf[4], buf[5]]),
            ancount: u16::from_be_bytes([buf[6], buf[7]]),
            nscount: u16::from_be_bytes([buf[8], buf[9]]),
            arcount: u16::from_be_bytes([buf[10], buf[11]]),
        })
    }
}

/// DNS Question section entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Wire-encoded QNAME (length-prefixed labels terminated with `0x00`).
    pub qname: Vec<u8>,
    pub qtype: RecordType,
    pub qclass: u16,
}

/// DNS Resource Record (Answer / Authority / Additional, including EDNS0 OPT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRecord {
    /// Wire-encoded owner name (root `vec![0]` for EDNS0 OPT).
    pub name: Vec<u8>,
    pub rtype: RecordType,
    /// Class (`CLASS_IN = 1`), or UDP payload size for `RecordType::Opt`.
    pub rclass: u16,
    /// TTL in seconds, or extended RCODE/EDNS flags for `RecordType::Opt`.
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl ResourceRecord {
    /// Build an RFC 6891 EDNS0 OPT pseudo-record advertising `udp_payload_size`.
    pub fn edns0_opt(udp_payload_size: u16) -> Self {
        Self {
            name: vec![0],
            rtype: RecordType::Opt,
            rclass: udp_payload_size.max(LEGACY_UDP_PAYLOAD_SIZE),
            ttl: 0,
            rdata: Vec::new(),
        }
    }

    /// Build a TXT Resource Record, properly chunking `data` into <= 255-byte character strings.
    pub fn txt(name: Vec<u8>, ttl: u32, data: &[u8]) -> Self {
        Self {
            name,
            rtype: RecordType::Txt,
            rclass: CLASS_IN,
            ttl,
            rdata: encode_txt_rdata(data),
        }
    }

    /// Build a NULL Resource Record carrying raw binary `data`.
    pub fn null_rr(name: Vec<u8>, ttl: u32, data: Vec<u8>) -> Self {
        Self {
            name,
            rtype: RecordType::Null,
            rclass: CLASS_IN,
            ttl,
            rdata: data,
        }
    }

    /// Build an A Resource Record carrying an IPv4 address.
    pub fn a_record(name: Vec<u8>, ttl: u32, ipv4: [u8; 4]) -> Self {
        Self {
            name,
            rtype: RecordType::A,
            rclass: CLASS_IN,
            ttl,
            rdata: ipv4.to_vec(),
        }
    }
}

/// Complete RFC 1035 DNS message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<ResourceRecord>,
    pub authorities: Vec<ResourceRecord>,
    pub additionals: Vec<ResourceRecord>,
}

impl DnsMessage {
    /// Construct a standard recursive DNS query with optional EDNS0 OPT record.
    pub fn new_query(
        id: u16,
        qname: Vec<u8>,
        qtype: RecordType,
        edns0_payload_size: Option<u16>,
    ) -> Self {
        let mut additionals = Vec::new();
        if let Some(size) = edns0_payload_size {
            additionals.push(ResourceRecord::edns0_opt(size));
        }
        Self {
            header: DnsHeader {
                id,
                qr: false,
                opcode: 0,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                z: 0,
                rcode: RCODE_NOERROR,
                qdcount: 1,
                ancount: 0,
                nscount: 0,
                arcount: additionals.len() as u16,
            },
            questions: vec![DnsQuestion {
                qname,
                qtype,
                qclass: CLASS_IN,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals,
        }
    }

    /// Construct an authoritative DNS response echoing `query`'s ID and question section.
    pub fn new_response(
        query: &DnsMessage,
        rcode: u8,
        answers: Vec<ResourceRecord>,
        truncated: bool,
        edns0_payload_size: Option<u16>,
    ) -> Self {
        let mut additionals = Vec::new();
        if let Some(size) = edns0_payload_size {
            additionals.push(ResourceRecord::edns0_opt(size));
        }
        Self {
            header: DnsHeader {
                id: query.header.id,
                qr: true,
                opcode: query.header.opcode,
                aa: true,
                tc: truncated,
                rd: query.header.rd,
                ra: false,
                z: 0,
                rcode,
                qdcount: query.questions.len() as u16,
                ancount: answers.len() as u16,
                nscount: 0,
                arcount: additionals.len() as u16,
            },
            questions: query.questions.clone(),
            answers,
            authorities: Vec::new(),
            additionals,
        }
    }

    /// Returns `true` when the DNS header carries `TC=1` (truncated), signaling
    /// the client to escalate immediately to TCP/53 (RFC 7766).
    pub fn is_truncated(&self) -> bool {
        self.header.tc
    }

    /// Returns the advertised EDNS0 UDP payload size if an OPT record is present.
    pub fn edns0_payload_size(&self) -> Option<u16> {
        self.additionals
            .iter()
            .find(|rr| rr.rtype == RecordType::Opt)
            .map(|rr| rr.rclass.max(LEGACY_UDP_PAYLOAD_SIZE))
    }

    /// Extract and decode all TXT answer payloads in order.
    pub fn txt_answers(&self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for rr in &self.answers {
            if rr.rtype == RecordType::Txt {
                out.push(decode_txt_rdata(&rr.rdata)?);
            }
        }
        Ok(out)
    }

    /// Encode this DNS message to wire format.
    ///
    /// Answer/authority RR names matching `questions[0].qname` (when > 2 bytes) are
    /// compressed using the RFC 1035 pointer `0xC0 0x0C`, maximizing downlink TXT space.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let qdcount = u16::try_from(self.questions.len())
            .map_err(|_| DnsError::MalformedMessage("too many questions".into()))?;
        let ancount = u16::try_from(self.answers.len())
            .map_err(|_| DnsError::MalformedMessage("too many answers".into()))?;
        let nscount = u16::try_from(self.authorities.len())
            .map_err(|_| DnsError::MalformedMessage("too many authorities".into()))?;
        let arcount = u16::try_from(self.additionals.len())
            .map_err(|_| DnsError::MalformedMessage("too many additionals".into()))?;

        let mut hdr = self.header;
        hdr.qdcount = qdcount;
        hdr.ancount = ancount;
        hdr.nscount = nscount;
        hdr.arcount = arcount;

        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&hdr.encode());

        let first_qname = self.questions.first().map(|q| q.qname.as_slice());

        for q in &self.questions {
            validate_wire_name(&q.qname)?;
            buf.extend_from_slice(&q.qname);
            buf.extend_from_slice(&q.qtype.to_u16().to_be_bytes());
            buf.extend_from_slice(&q.qclass.to_be_bytes());
        }

        for rr in self
            .answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
        {
            encode_rr(rr, first_qname, &mut buf)?;
        }

        Ok(buf)
    }

    /// Decode a DNS message from RFC 1035 wire bytes (including compression pointers).
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let header = DnsHeader::decode(buf)?;
        let mut pos = DNS_HEADER_LEN;

        // Guard against adversarial counts triggering huge upfront allocations.
        let mut questions = Vec::with_capacity(usize::from(header.qdcount).min(16));
        for _ in 0..header.qdcount {
            let (qname, next_pos) = decode_wire_name(buf, pos)?;
            pos = next_pos;
            if pos + 4 > buf.len() {
                return Err(DnsError::MalformedMessage(
                    "truncated question type/class".into(),
                ));
            }
            let qtype = RecordType::from_u16(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            questions.push(DnsQuestion {
                qname,
                qtype,
                qclass,
            });
        }

        let answers = decode_rr_section(buf, &mut pos, header.ancount)?;
        let authorities = decode_rr_section(buf, &mut pos, header.nscount)?;
        let additionals = decode_rr_section(buf, &mut pos, header.arcount)?;

        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }
}

fn encode_rr(rr: &ResourceRecord, first_qname: Option<&[u8]>, buf: &mut Vec<u8>) -> Result<()> {
    validate_wire_name(&rr.name)?;
    let rdlen = u16::try_from(rr.rdata.len())
        .map_err(|_| DnsError::MalformedMessage("rdata exceeds u16::MAX".into()))?;

    if rr.rtype != RecordType::Opt && rr.name.len() > 2 && first_qname == Some(rr.name.as_slice()) {
        // RFC 1035 compression pointer to Question[0].qname at offset 12 (0x000C).
        buf.push(0xC0);
        buf.push(0x0C);
    } else {
        buf.extend_from_slice(&rr.name);
    }

    buf.extend_from_slice(&rr.rtype.to_u16().to_be_bytes());
    buf.extend_from_slice(&rr.rclass.to_be_bytes());
    buf.extend_from_slice(&rr.ttl.to_be_bytes());
    buf.extend_from_slice(&rdlen.to_be_bytes());
    buf.extend_from_slice(&rr.rdata);
    Ok(())
}

fn decode_rr_section(buf: &[u8], pos: &mut usize, count: u16) -> Result<Vec<ResourceRecord>> {
    let mut records = Vec::with_capacity(usize::from(count).min(32));
    for _ in 0..count {
        let (name, next_pos) = decode_wire_name(buf, *pos)?;
        *pos = next_pos;
        if *pos + 10 > buf.len() {
            return Err(DnsError::MalformedMessage(
                "truncated resource record header".into(),
            ));
        }
        let rtype = RecordType::from_u16(u16::from_be_bytes([buf[*pos], buf[*pos + 1]]));
        let rclass = u16::from_be_bytes([buf[*pos + 2], buf[*pos + 3]]);
        let ttl = u32::from_be_bytes([buf[*pos + 4], buf[*pos + 5], buf[*pos + 6], buf[*pos + 7]]);
        let rdlen = usize::from(u16::from_be_bytes([buf[*pos + 8], buf[*pos + 9]]));
        *pos += 10;

        if *pos + rdlen > buf.len() {
            return Err(DnsError::MalformedMessage(
                "truncated resource record rdata".into(),
            ));
        }
        let rdata = buf[*pos..*pos + rdlen].to_vec();
        *pos += rdlen;

        records.push(ResourceRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        });
    }
    Ok(records)
}

/// Validate an uncompressed wire-encoded DNS domain name.
pub fn validate_wire_name(wire: &[u8]) -> Result<()> {
    if wire.is_empty() || wire.len() > MAX_DNS_WIRE_NAME_LEN {
        return Err(DnsError::NameTooLong {
            len: wire.len(),
            max: MAX_DNS_WIRE_NAME_LEN,
        });
    }
    let mut pos = 0;
    while pos < wire.len() {
        let len = wire[pos];
        if len == 0 {
            if pos + 1 != wire.len() {
                return Err(DnsError::MalformedMessage(
                    "trailing bytes after root label".into(),
                ));
            }
            return Ok(());
        }
        if len > MAX_DNS_LABEL_LEN as u8 {
            return Err(DnsError::InvalidLabel(format!(
                "label length {len} exceeds {MAX_DNS_LABEL_LEN}"
            )));
        }
        let next = pos + 1 + usize::from(len);
        if next >= wire.len() {
            return Err(DnsError::MalformedMessage(
                "unterminated wire domain name".into(),
            ));
        }
        pos = next;
    }
    Err(DnsError::MalformedMessage("missing root zero label".into()))
}

/// Decode a possibly compressed RFC 1035 wire name starting at `offset` in `msg`.
/// Returns `(uncompressed_wire_name, next_offset_after_name_field)`.
pub fn decode_wire_name(msg: &[u8], offset: usize) -> Result<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut pos = offset;
    let mut jumped = false;
    let mut end_pos = offset;
    let mut jumps = 0usize;

    loop {
        if pos >= msg.len() {
            return Err(DnsError::MalformedMessage(
                "unexpected end of message in domain name".into(),
            ));
        }
        let b = msg[pos];
        match b & 0xC0 {
            0x00 => {
                if b == 0 {
                    if out.len() + 1 > MAX_DNS_WIRE_NAME_LEN {
                        return Err(DnsError::NameTooLong {
                            len: out.len() + 1,
                            max: MAX_DNS_WIRE_NAME_LEN,
                        });
                    }
                    out.push(0);
                    if !jumped {
                        end_pos = pos + 1;
                    }
                    return Ok((out, end_pos));
                }
                let label_len = usize::from(b);
                if pos + 1 + label_len > msg.len() {
                    return Err(DnsError::MalformedMessage("label extends past end".into()));
                }
                if out.len() + 1 + label_len + 1 > MAX_DNS_WIRE_NAME_LEN {
                    return Err(DnsError::NameTooLong {
                        len: out.len() + 1 + label_len + 1,
                        max: MAX_DNS_WIRE_NAME_LEN,
                    });
                }
                out.push(b);
                out.extend_from_slice(&msg[pos + 1..pos + 1 + label_len]);
                pos += 1 + label_len;
            }
            0xC0 => {
                if pos + 1 >= msg.len() {
                    return Err(DnsError::InvalidCompressionPointer);
                }
                let ptr = usize::from(u16::from_be_bytes([b & 0x3F, msg[pos + 1]]));
                if ptr >= msg.len() {
                    return Err(DnsError::InvalidCompressionPointer);
                }
                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return Err(DnsError::InvalidCompressionPointer);
                }
                if !jumped {
                    end_pos = pos + 2;
                    jumped = true;
                }
                pos = ptr;
            }
            _ => {
                return Err(DnsError::InvalidLabel(format!(
                    "reserved label header bits {b:#04x}"
                )));
            }
        }
    }
}

/// Encode bytes to RFC 4648 Base32 lowercase without `=` padding (DNS-label safe).
pub fn base32_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let out_len = (data.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }

    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }

    out
}

/// Decode unpadded RFC 4648 Base32 (case-insensitive for DNS 0x20 resolver resilience).
pub fn base32_decode(encoded: &str) -> Result<Vec<u8>> {
    if encoded.is_empty() {
        return Ok(Vec::new());
    }

    // Valid unpadded RFC 4648 Base32 lengths have remainder in {0, 2, 4, 5, 7}.
    if matches!(encoded.len() % 8, 1 | 3 | 6) {
        return Err(DnsError::InvalidBase32(format!(
            "impossible unpadded length {}",
            encoded.len()
        )));
    }

    let mut out = Vec::with_capacity((encoded.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for &b in encoded.as_bytes() {
        let val: u32 = match b {
            b'a'..=b'z' => u32::from(b - b'a'),
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => {
                return Err(DnsError::InvalidBase32(format!("invalid byte {b:#04x}")));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
            buffer &= (1u32 << bits_left) - 1;
        }
    }

    // Canonical RFC 4648 requires unused trailing bits to be zero.
    if bits_left > 0 && buffer != 0 {
        return Err(DnsError::InvalidBase32(
            "non-zero trailing padding bits".into(),
        ));
    }

    Ok(out)
}

/// Parse and validate a dot-separated domain name into lowercase ASCII label slices.
fn parse_base_domain_labels(base_domain: &str) -> Result<Vec<&str>> {
    let trimmed = base_domain.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(DnsError::InvalidLabel(
            "base domain must not be empty".into(),
        ));
    }
    if trimmed.len() > MAX_DNS_NAME_LEN {
        return Err(DnsError::NameTooLong {
            len: trimmed.len(),
            max: MAX_DNS_NAME_LEN,
        });
    }
    let mut labels = Vec::new();
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(DnsError::InvalidLabel(format!(
                "invalid base domain label '{label}'"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DnsError::InvalidLabel(format!(
                "non-dns character in label '{label}'"
            )));
        }
        labels.push(label);
    }
    Ok(labels)
}

/// Encode a dot-separated domain name (e.g. `"t.example.com"`) into RFC 1035 wire format.
pub fn encode_domain_name(domain: &str) -> Result<Vec<u8>> {
    let labels = parse_base_domain_labels(domain)?;
    let mut wire = Vec::with_capacity(domain.len() + 2);
    for label in labels {
        wire.push(label.len() as u8);
        for b in label.bytes() {
            wire.push(b.to_ascii_lowercase());
        }
    }
    wire.push(0);
    if wire.len() > MAX_DNS_WIRE_NAME_LEN {
        return Err(DnsError::NameTooLong {
            len: wire.len().saturating_sub(2),
            max: MAX_DNS_NAME_LEN,
        });
    }
    Ok(wire)
}

/// Decode an uncompressed wire-encoded DNS name into a lowercase dot-separated string.
pub fn decode_domain_name(wire: &[u8]) -> Result<String> {
    validate_wire_name(wire)?;
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < wire.len() {
        let len = usize::from(wire[pos]);
        if len == 0 {
            break;
        }
        let label = std::str::from_utf8(&wire[pos + 1..pos + 1 + len])
            .map_err(|_| DnsError::InvalidLabel("non-utf8 label".into()))?;
        parts.push(label.to_ascii_lowercase());
        pos += 1 + len;
    }
    Ok(parts.join("."))
}

/// Compute the maximum raw payload byte length that fits inside a QNAME under `base_domain`
/// while respecting the 63-byte label limit and 253-byte presentation name limit.
pub fn max_qname_payload_bytes(base_domain: &str) -> Result<usize> {
    let base_labels = parse_base_domain_labels(base_domain)?;
    let base_presentation_len: usize =
        base_labels.iter().map(|l| l.len()).sum::<usize>() + base_labels.len() - 1;
    // Account for the dot separating data labels from base_domain.
    if base_presentation_len + 1 >= MAX_DNS_NAME_LEN {
        return Ok(0);
    }
    let avail_chars_with_dots = MAX_DNS_NAME_LEN - base_presentation_len - 1;
    // Each full 63-char label plus its dot takes 64 chars (the last label has no trailing dot
    // within `avail_chars_with_dots`).
    let full_labels = (avail_chars_with_dots + 1) / (MAX_DNS_LABEL_LEN + 1);
    let used_with_dots = full_labels * (MAX_DNS_LABEL_LEN + 1);
    let rem_chars = avail_chars_with_dots.saturating_sub(used_with_dots);
    let max_b32_chars = full_labels * MAX_DNS_LABEL_LEN + rem_chars;
    Ok((max_b32_chars * 5) / 8)
}

/// Pack raw `payload` bytes into Base32 DNS labels (<= 63 bytes each) prefixed to `base_domain`,
/// validating the RFC 1035 total length limit (<= 253 presentation bytes / <= 255 wire bytes).
pub fn encode_qname(payload: &[u8], base_domain: &str) -> Result<Vec<u8>> {
    let base_labels = parse_base_domain_labels(base_domain)?;
    let encoded = base32_encode(payload);

    let mut data_labels: Vec<&[u8]> = Vec::new();
    if !encoded.is_empty() {
        for chunk in encoded.as_bytes().chunks(MAX_DNS_LABEL_LEN) {
            data_labels.push(chunk);
        }
    }

    let total_labels = data_labels.len() + base_labels.len();
    let total_label_chars: usize = data_labels.iter().map(|l| l.len()).sum::<usize>()
        + base_labels.iter().map(|l| l.len()).sum::<usize>();
    let presentation_len = total_label_chars + total_labels.saturating_sub(1);

    if presentation_len > MAX_DNS_NAME_LEN {
        return Err(DnsError::NameTooLong {
            len: presentation_len,
            max: MAX_DNS_NAME_LEN,
        });
    }

    let mut wire = Vec::with_capacity(presentation_len + 2);
    for label in data_labels {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
    }
    for label in base_labels {
        wire.push(label.len() as u8);
        for b in label.bytes() {
            wire.push(b.to_ascii_lowercase());
        }
    }
    wire.push(0);
    debug_assert!(wire.len() <= MAX_DNS_WIRE_NAME_LEN);
    Ok(wire)
}

/// Extract and Base32-decode the tunnel payload from a wire-encoded QNAME under `base_domain`.
///
/// Suffix comparison and Base32 decoding are case-insensitive to survive DNS 0x20 randomization.
pub fn decode_qname(qname: &[u8], base_domain: &str) -> Result<Vec<u8>> {
    validate_wire_name(qname)?;
    let base_labels = parse_base_domain_labels(base_domain)?;

    let mut labels: Vec<&[u8]> = Vec::new();
    let mut pos = 0;
    while pos < qname.len() {
        let len = usize::from(qname[pos]);
        if len == 0 {
            break;
        }
        labels.push(&qname[pos + 1..pos + 1 + len]);
        pos += 1 + len;
    }

    if labels.len() < base_labels.len() {
        return Err(DnsError::DomainMismatch);
    }

    let split_idx = labels.len() - base_labels.len();
    for (wire_lbl, base_lbl) in labels[split_idx..].iter().zip(base_labels.iter()) {
        if !wire_lbl.eq_ignore_ascii_case(base_lbl.as_bytes()) {
            return Err(DnsError::DomainMismatch);
        }
    }

    if split_idx == 0 {
        return Ok(Vec::new());
    }

    let total_b32_len: usize = labels[..split_idx].iter().map(|l| l.len()).sum();
    let mut joined = String::with_capacity(total_b32_len);
    for lbl in &labels[..split_idx] {
        let s = std::str::from_utf8(lbl)
            .map_err(|_| DnsError::InvalidBase32("non-utf8 data label".into()))?;
        joined.push_str(s);
    }

    base32_decode(&joined)
}

/// Encode arbitrary bytes into RFC 1035 TXT RDATA (`<character-string>` chunks <= 255 bytes each).
///
/// An empty slice encodes as a single zero-length `<character-string>` (`[0x00]`), as RFC 1035
/// requires TXT RDATA to contain at least one character-string.
pub fn encode_txt_rdata(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return vec![0];
    }
    let chunks = data.len().div_ceil(MAX_TXT_CHUNK_LEN);
    let mut out = Vec::with_capacity(data.len() + chunks);
    for chunk in data.chunks(MAX_TXT_CHUNK_LEN) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
    out
}

/// Decode RFC 1035 TXT RDATA by concatenating all length-prefixed `<character-string>` chunks.
pub fn decode_txt_rdata(rdata: &[u8]) -> Result<Vec<u8>> {
    if rdata.is_empty() {
        return Err(DnsError::MalformedMessage(
            "empty TXT RDATA (must have >= 1 character-string)".into(),
        ));
    }
    let mut out = Vec::with_capacity(rdata.len());
    let mut pos = 0;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        if pos + len > rdata.len() {
            return Err(DnsError::MalformedMessage(
                "truncated TXT character-string".into(),
            ));
        }
        out.extend_from_slice(&rdata[pos..pos + len]);
        pos += len;
    }
    Ok(out)
}

/// Wrap an encoded DNS message with a 2-byte big-endian length prefix per RFC 7766 (TCP/53).
pub fn encode_tcp_dns_frame(dns_msg: &[u8]) -> Result<Vec<u8>> {
    let len =
        u16::try_from(dns_msg.len()).map_err(|_| DnsError::TcpFrameTooLarge(dns_msg.len()))?;
    let mut framed = Vec::with_capacity(2 + dns_msg.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(dns_msg);
    Ok(framed)
}

/// Write a single RFC 7766 length-prefixed DNS message over an async TCP stream.
pub async fn write_tcp_dns_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dns_msg: &[u8],
) -> Result<()> {
    let framed = encode_tcp_dns_frame(dns_msg)?;
    writer.write_all(&framed).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single RFC 7766 length-prefixed DNS message from an async TCP stream.
pub async fn read_tcp_dns_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len < DNS_HEADER_LEN {
        return Err(DnsError::MalformedMessage(format!(
            "tcp dns frame shorter than header ({len} bytes)"
        )));
    }
    let mut msg = vec![0u8; len];
    reader.read_exact(&mut msg).await?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn base32_rfc4648_vectors_lowercase_unpadded() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "my");
        assert_eq!(base32_encode(b"fo"), "mzxq");
        assert_eq!(base32_encode(b"foo"), "mzxw6");
        assert_eq!(base32_encode(b"foob"), "mzxw6yq");
        assert_eq!(base32_encode(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");

        // Case-insensitive decode (DNS 0x20 resilience)
        assert_eq!(base32_decode("MzXw6YtBoI").unwrap(), b"foobar");
        // Reject impossible unpadded length and non-zero trailing bits
        assert!(base32_decode("a").is_err());
        assert!(base32_decode("mb").is_err()); // 0b01100_00001 -> low 2 bits non-zero
    }

    #[test]
    fn qname_max_payload_and_case_randomization() {
        let domain = "t.leshiy.example";
        let max_len = max_qname_payload_bytes(domain).unwrap();
        assert!((100..=160).contains(&max_len), "max_len = {max_len}");

        let payload: Vec<u8> = (0..max_len).map(|i| (i * 37) as u8).collect();
        let mut wire = encode_qname(&payload, domain).unwrap();
        assert!(wire.len() <= MAX_DNS_WIRE_NAME_LEN);
        assert_eq!(decode_qname(&wire, domain).unwrap(), payload);

        // Exceeding max_len must be rejected.
        let oversized = vec![0xAA; max_len + 1];
        assert!(matches!(
            encode_qname(&oversized, domain),
            Err(DnsError::NameTooLong { .. })
        ));

        // Flip ASCII case in labels to simulate 0x20 DNS resolvers.
        let mut pos = 0;
        while pos < wire.len() {
            let l = usize::from(wire[pos]);
            if l == 0 {
                break;
            }
            for b in &mut wire[pos + 1..pos + 1 + l] {
                if b.is_ascii_lowercase() && (pos % 2 == 0) {
                    b.make_ascii_uppercase();
                }
            }
            pos += 1 + l;
        }
        assert_eq!(decode_qname(&wire, domain).unwrap(), payload);
    }

    #[test]
    fn txt_rdata_multi_chunk_roundtrip() {
        assert_eq!(encode_txt_rdata(b""), vec![0]);
        assert_eq!(decode_txt_rdata(&[0]).unwrap(), b"");
        assert!(decode_txt_rdata(&[]).is_err());

        let data: Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();
        let rdata = encode_txt_rdata(&data);
        // 255 + 255 + 190 -> 3 length prefixes
        assert_eq!(rdata.len(), 700 + 3);
        assert_eq!(rdata[0], 255);
        assert_eq!(rdata[256], 255);
        assert_eq!(rdata[512], 190);
        assert_eq!(decode_txt_rdata(&rdata).unwrap(), data);
    }

    #[test]
    fn dns_message_edns0_tc_and_compression_roundtrip() {
        let qname = encode_qname(b"hello-leshiy", "t.example.org").unwrap();
        let query = DnsMessage::new_query(
            0x1337,
            qname.clone(),
            RecordType::Txt,
            Some(EDNS0_DEFAULT_UDP_PAYLOAD_SIZE),
        );
        let q_bytes = query.encode().unwrap();
        let q_dec = DnsMessage::decode(&q_bytes).unwrap();
        assert_eq!(q_dec, query);
        assert!(!q_dec.is_truncated());
        assert_eq!(
            q_dec.edns0_payload_size(),
            Some(EDNS0_DEFAULT_UDP_PAYLOAD_SIZE)
        );

        let payload = vec![0x5A; 600];
        let answer = ResourceRecord::txt(qname.clone(), 0, &payload);
        let resp = DnsMessage::new_response(
            &query,
            RCODE_NOERROR,
            vec![answer],
            false,
            Some(EDNS0_DEFAULT_UDP_PAYLOAD_SIZE),
        );
        let r_bytes = resp.encode().unwrap();
        // Verify answer name was compressed to 2 bytes instead of full qname.
        assert!(r_bytes.len() < q_bytes.len() + payload.len() + 30);
        let r_dec = DnsMessage::decode(&r_bytes).unwrap();
        assert_eq!(r_dec, resp);
        assert_eq!(r_dec.txt_answers().unwrap(), vec![payload]);

        // Verify TC=1 truncation flag survives encode/decode.
        let tc_resp = DnsMessage::new_response(
            &query,
            RCODE_NOERROR,
            vec![],
            true,
            Some(EDNS0_DEFAULT_UDP_PAYLOAD_SIZE),
        );
        let tc_dec = DnsMessage::decode(&tc_resp.encode().unwrap()).unwrap();
        assert!(tc_dec.is_truncated());
        assert_eq!(tc_dec.header.id, 0x1337);
    }

    #[test]
    fn dns_decoder_rejects_compression_pointer_loop() {
        let mut bad = DnsHeader {
            id: 1,
            qdcount: 1,
            ..DnsHeader::default()
        }
        .encode()
        .to_vec();
        // Self-referential pointer at offset 12 -> 0xC0 0x0C
        bad.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01]);
        assert!(matches!(
            DnsMessage::decode(&bad),
            Err(DnsError::InvalidCompressionPointer)
        ));
    }

    #[test]
    fn dns_supports_a_and_null_record_types() {
        let qname = encode_domain_name("probe.example.com").unwrap();
        let q = DnsMessage::new_query(42, qname.clone(), RecordType::Null, None);
        let r = DnsMessage::new_response(
            &q,
            RCODE_NOERROR,
            vec![
                ResourceRecord::null_rr(qname.clone(), 5, vec![1, 2, 3, 4]),
                ResourceRecord::a_record(qname, 60, [203, 0, 113, 7]),
            ],
            false,
            None,
        );
        let dec = DnsMessage::decode(&r.encode().unwrap()).unwrap();
        assert_eq!(dec, r);
    }

    proptest! {
        #[test]
        fn prop_base32_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let enc = base32_encode(&data);
            prop_assert!(enc.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')));
            let dec = base32_decode(&enc).unwrap();
            prop_assert_eq!(dec, data);
        }

        #[test]
        fn prop_qname_roundtrip(payload in proptest::collection::vec(any::<u8>(), 0..140)) {
            let domain = "t.leshiy.net";
            let wire = encode_qname(&payload, domain).unwrap();
            prop_assert!(wire.len() <= MAX_DNS_WIRE_NAME_LEN);
            // Verify every single label <= 63 bytes.
            let mut pos = 0;
            while pos < wire.len() {
                let len = usize::from(wire[pos]);
                prop_assert!(len <= MAX_DNS_LABEL_LEN);
                if len == 0 {
                    break;
                }
                pos += 1 + len;
            }
            let dec = decode_qname(&wire, domain).unwrap();
            prop_assert_eq!(dec, payload);
        }

        #[test]
        fn prop_txt_rdata_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let rdata = encode_txt_rdata(&data);
            let dec = decode_txt_rdata(&rdata).unwrap();
            prop_assert_eq!(dec, data);
        }

        #[test]
        fn prop_dns_message_roundtrip(
            id in any::<u16>(),
            tc in any::<bool>(),
            q_payload in proptest::collection::vec(any::<u8>(), 0..120),
            a_payload in proptest::collection::vec(any::<u8>(), 0..900),
            edns_size in 512u16..4096u16,
        ) {
            let qname = encode_qname(&q_payload, "d.example.net").unwrap();
            let query = DnsMessage::new_query(id, qname.clone(), RecordType::Txt, Some(edns_size));
            let resp = DnsMessage::new_response(
                &query,
                RCODE_NOERROR,
                vec![ResourceRecord::txt(qname, 0, &a_payload)],
                tc,
                Some(edns_size),
            );
            let wire = resp.encode().unwrap();
            let decoded = DnsMessage::decode(&wire).unwrap();
            prop_assert_eq!(decoded.is_truncated(), tc);
            prop_assert_eq!(decoded.edns0_payload_size(), Some(edns_size));
            prop_assert_eq!(decoded.txt_answers().unwrap(), vec![a_payload]);
            prop_assert_eq!(decoded, resp);
        }
    }
}
