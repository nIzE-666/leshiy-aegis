//! Indestructible Control-Plane Bootstrap over DNS TXT using Ed25519-signed
//! server manifests and rateless Luby Transform (LT / XOR) Fountain Codes.
//!
//! Even if a censor drops 50%+ of DNS packets, a client reconstructs the full
//! signed [`ServerManifest`] from any sufficient subset of received TXT droplets
//! and verifies both its Ed25519 authenticity and monotonic `seq` / `expires_at`.

use crate::codec::{
    DnsMessage, EDNS0_DEFAULT_UDP_PAYLOAD_SIZE, RCODE_NOERROR, RecordType, ResourceRecord,
    decode_txt_rdata, encode_qname, encode_txt_rdata,
};
use crate::error::{DnsError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Default source block size in bytes (~120 bytes fits comfortably in one TXT chunk).
pub const DEFAULT_FOUNTAIN_BLOCK_SIZE: usize = 120;

/// Maximum allowed source blocks per fountain-encoded manifest (memory DoS guard).
pub const MAX_FOUNTAIN_BLOCKS: usize = 4096;

/// Maximum allowed block payload size in bytes.
pub const MAX_FOUNTAIN_BLOCK_SIZE: usize = 1024;

const SIGNED_MANIFEST_VERSION: u8 = 1;
const MANIFEST_SIGNING_DOMAIN: &[u8] = b"leshiy-dns-manifest-v1\0";
const DROPLET_WIRE_VERSION: u8 = 1;
const DROPLET_HEADER_LEN: usize = 23; // version(1) + id(4) + k(2) + total_len(4) + block_size(2) + seed(8) + degree(2)

/// Single transport entry published inside a [`ServerManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Transport identifier (e.g. `"reality"`, `"quic-h3"`, `"dns-tcp"`, `"dns-udp"`).
    pub transport: String,
    /// Reachable server endpoint (`"ip:port"` or `"host:port"`).
    pub endpoint: String,
    /// Optional SNI, masquerade host, or DNS tunnel base domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Optional hex/base64 public key, short_id, or bootstrap token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Selection priority (lower values are preferred).
    #[serde(default)]
    pub priority: u16,
}

/// Control-plane server manifest protected by Ed25519 signature, monotonic `seq`,
/// and UNIX timestamp expiration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerManifest {
    /// Strictly increasing manifest revision for rollback protection.
    pub seq: u64,
    /// UNIX epoch timestamp (seconds) at which this manifest expires.
    pub expires_at: u64,
    /// Published fallback / entry endpoints.
    pub entries: Vec<ManifestEntry>,
}

impl ServerManifest {
    /// Serialize this manifest to compact JSON and sign it with `signing_key`.
    pub fn sign(&self, signing_key: &SigningKey) -> Result<SignedManifest> {
        let payload = serde_json::to_vec(self)?;
        let msg = signing_preimage(&payload);
        let sig: Signature = signing_key.sign(&msg);
        Ok(SignedManifest {
            signature: sig.to_bytes(),
            payload,
        })
    }

    /// Verify raw signed manifest bytes directly against `verifying_key`, `min_seq`, and `now_secs`.
    pub fn verify_signed_bytes(
        bytes: &[u8],
        verifying_key: &VerifyingKey,
        min_seq: u64,
        now_secs: u64,
    ) -> Result<Self> {
        let signed = SignedManifest::from_bytes(bytes)?;
        signed.verify(verifying_key, min_seq, now_secs)
    }
}

/// Wire envelope holding an Ed25519 signature over the exact serialized JSON payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedManifest {
    pub signature: [u8; 64],
    pub payload: Vec<u8>,
}

impl SignedManifest {
    /// Serialize to compact binary form: `[version (1B) | signature (64B) | json_payload...]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 64 + self.payload.len());
        out.push(SIGNED_MANIFEST_VERSION);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Deserialize from binary form produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + 64 + 2 {
            return Err(DnsError::InvalidFountainDroplet(
                "signed manifest shorter than envelope".into(),
            ));
        }
        if bytes[0] != SIGNED_MANIFEST_VERSION {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "unsupported signed manifest version {}",
                bytes[0]
            )));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[1..65]);
        let payload = bytes[65..].to_vec();
        Ok(Self { signature, payload })
    }

    /// Strictly verify the Ed25519 signature, decode the [`ServerManifest`], and enforce
    /// both anti-rollback (`manifest.seq >= min_seq`) and freshness (`manifest.expires_at > now_secs`).
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        min_seq: u64,
        now_secs: u64,
    ) -> Result<ServerManifest> {
        let sig = Signature::from_bytes(&self.signature);
        let msg = signing_preimage(&self.payload);
        verifying_key
            .verify_strict(&msg, &sig)
            .map_err(|_| DnsError::ManifestSignatureInvalid)?;

        let manifest: ServerManifest = serde_json::from_slice(&self.payload)?;
        if manifest.seq < min_seq {
            return Err(DnsError::ManifestRollback {
                got: manifest.seq,
                min_seq,
            });
        }
        if manifest.expires_at <= now_secs {
            return Err(DnsError::ManifestExpired {
                expires_at: manifest.expires_at,
                now_secs,
            });
        }
        Ok(manifest)
    }
}

fn signing_preimage(payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MANIFEST_SIGNING_DOMAIN.len() + payload.len());
    msg.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
    msg.extend_from_slice(payload);
    msg
}

/// Deterministic, dependency-independent SplitMix64 PRNG so encoder and decoder derive
/// identical source block indices from `(seed, k, degree)` across all platforms/builds.
#[derive(Clone, Copy, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        // 53 bits of uniform mantissa in [0, 1).
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

/// Compute Robust Soliton CDF over degrees `1..=k` (Luby 2002, `c = 0.2`, `delta = 0.05`).
fn robust_soliton_cdf(k: usize) -> Vec<f64> {
    if k <= 1 {
        return vec![1.0];
    }
    if k == 2 {
        return vec![0.55, 1.0];
    }

    let kf = k as f64;
    let c = 0.2_f64;
    let delta = 0.05_f64;

    let mut weights = vec![0.0_f64; k];
    // Ideal Soliton rho(d)
    weights[0] = 1.0 / kf;
    for d in 2..=k {
        let df = d as f64;
        weights[d - 1] = 1.0 / (df * (df - 1.0));
    }

    // Robust spike tau(d)
    let r = (c * (kf / delta).ln() * kf.sqrt()).clamp(1.0, kf);
    let spike = ((kf / r).floor() as usize).clamp(1, k);
    for (idx, w) in weights.iter_mut().enumerate().take(spike.saturating_sub(1)) {
        let d = (idx + 1) as f64;
        *w += r / (d * kf);
    }
    weights[spike - 1] += r * (r / delta).max(1.0).ln() / kf;

    let total: f64 = weights.iter().sum();
    let mut cdf = Vec::with_capacity(k);
    let mut acc = 0.0;
    for w in weights {
        acc += w / total;
        cdf.push(acc);
    }
    if let Some(last) = cdf.last_mut() {
        *last = 1.0;
    }
    cdf
}

/// Deterministically select `degree` distinct source block indices in `0..k` from `seed`.
pub fn select_block_indices(seed: u64, k: usize, degree: usize) -> Vec<usize> {
    debug_assert!(degree >= 1 && degree <= k);
    let mut rng = SplitMix64::new(seed ^ 0xA076_1D64_78BD_642F);
    let mut pool: Vec<usize> = (0..k).collect();
    // Partial Fisher-Yates shuffle for uniform sampling without replacement.
    for i in 0..degree {
        let remaining = k - i;
        let pick = i + (rng.next_u64() as usize % remaining);
        pool.swap(i, pick);
    }
    pool.truncate(degree);
    pool.sort_unstable();
    pool
}

/// A single self-describing LT / XOR fountain droplet suitable for DNS TXT transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FountainDroplet {
    pub droplet_id: u32,
    pub k: u16,
    pub total_len: u32,
    pub block_size: u16,
    pub seed: u64,
    pub degree: u16,
    pub payload: Vec<u8>,
}

impl FountainDroplet {
    /// Encode the droplet into a compact binary wire payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DROPLET_HEADER_LEN + self.payload.len());
        out.push(DROPLET_WIRE_VERSION);
        out.extend_from_slice(&self.droplet_id.to_be_bytes());
        out.extend_from_slice(&self.k.to_be_bytes());
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.block_size.to_be_bytes());
        out.extend_from_slice(&self.seed.to_be_bytes());
        out.extend_from_slice(&self.degree.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a droplet from binary wire bytes and validate all structural bounds.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < DROPLET_HEADER_LEN {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "droplet shorter than header ({} < {DROPLET_HEADER_LEN})",
                buf.len()
            )));
        }
        if buf[0] != DROPLET_WIRE_VERSION {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "unsupported droplet wire version {}",
                buf[0]
            )));
        }
        let droplet_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let k = u16::from_be_bytes([buf[5], buf[6]]);
        let total_len = u32::from_be_bytes([buf[7], buf[8], buf[9], buf[10]]);
        let block_size = u16::from_be_bytes([buf[11], buf[12]]);
        let seed = u64::from_be_bytes([
            buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19], buf[20],
        ]);
        let degree = u16::from_be_bytes([buf[21], buf[22]]);
        let payload = buf[DROPLET_HEADER_LEN..].to_vec();

        let droplet = Self {
            droplet_id,
            k,
            total_len,
            block_size,
            seed,
            degree,
            payload,
        };
        droplet.validate()?;
        Ok(droplet)
    }

    /// Validate metadata consistency and DoS bounds.
    pub fn validate(&self) -> Result<()> {
        let k = usize::from(self.k);
        let block_size = usize::from(self.block_size);
        let degree = usize::from(self.degree);
        let total_len = self.total_len as usize;

        if k == 0 || k > MAX_FOUNTAIN_BLOCKS {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "invalid block count k={k}"
            )));
        }
        if block_size == 0 || block_size > MAX_FOUNTAIN_BLOCK_SIZE {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "invalid block_size={block_size}"
            )));
        }
        if degree == 0 || degree > k {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "invalid degree={degree} for k={k}"
            )));
        }
        if self.payload.len() != block_size {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "payload length {} != block_size {block_size}",
                self.payload.len()
            )));
        }
        let max_total = k.saturating_mul(block_size);
        let min_total = (k - 1).saturating_mul(block_size) + 1;
        if total_len < min_total || total_len > max_total {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "total_len {total_len} inconsistent with k={k}, block_size={block_size}"
            )));
        }
        Ok(())
    }

    /// Encode this droplet as RFC 1035 TXT RDATA.
    pub fn to_txt_rdata(&self) -> Vec<u8> {
        encode_txt_rdata(&self.encode())
    }

    /// Decode a droplet from RFC 1035 TXT RDATA.
    pub fn from_txt_rdata(rdata: &[u8]) -> Result<Self> {
        let raw = decode_txt_rdata(rdata)?;
        Self::decode(&raw)
    }

    /// Build a DNS TXT response answering `query` with this droplet.
    pub fn to_dns_response(&self, query: &DnsMessage, ttl: u32) -> DnsMessage {
        let qname = query
            .questions
            .first()
            .map(|q| q.qname.clone())
            .unwrap_or_else(|| vec![0]);
        let rr = ResourceRecord::txt(qname, ttl, &self.encode());
        let edns = query.edns0_payload_size();
        DnsMessage::new_response(query, RCODE_NOERROR, vec![rr], false, edns)
    }

    /// Extract all valid fountain droplets carried in TXT answers of a DNS response.
    pub fn from_dns_response(resp: &DnsMessage) -> Result<Vec<Self>> {
        let txts = resp.txt_answers()?;
        let mut droplets = Vec::with_capacity(txts.len());
        for raw in txts {
            droplets.push(Self::decode(&raw)?);
        }
        Ok(droplets)
    }
}

/// Build a cache-busting DNS TXT query for a fountain bootstrap droplet under `bootstrap_domain`.
///
/// The 8-byte query payload carries `droplet_hint (u32 BE) || nonce (u32 BE)` packed into Base32
/// labels so recursive resolvers never serve stale cached droplets.
pub fn build_fountain_query(
    dns_id: u16,
    droplet_hint: u32,
    nonce: u32,
    bootstrap_domain: &str,
) -> Result<DnsMessage> {
    let mut q_payload = [0u8; 8];
    q_payload[0..4].copy_from_slice(&droplet_hint.to_be_bytes());
    q_payload[4..8].copy_from_slice(&nonce.to_be_bytes());
    let qname = encode_qname(&q_payload, bootstrap_domain)?;
    Ok(DnsMessage::new_query(
        dns_id,
        qname,
        RecordType::Txt,
        Some(EDNS0_DEFAULT_UDP_PAYLOAD_SIZE),
    ))
}

/// Parse `(droplet_hint, nonce)` from an incoming bootstrap query QNAME.
pub fn parse_fountain_query_hint(qname: &[u8], bootstrap_domain: &str) -> Result<(u32, u32)> {
    let raw = crate::codec::decode_qname(qname, bootstrap_domain)?;
    if raw.len() != 8 {
        return Err(DnsError::InvalidFountainDroplet(format!(
            "expected 8-byte bootstrap query payload, got {}",
            raw.len()
        )));
    }
    let hint = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let nonce = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    Ok((hint, nonce))
}

/// Rateless LT / XOR Fountain Encoder emitting an unbounded stream of droplets.
#[derive(Clone, Debug)]
pub struct FountainEncoder {
    blocks: Vec<Vec<u8>>,
    total_len: u32,
    block_size: u16,
    cdf: Vec<f64>,
    base_seed: u64,
    next_id: u32,
}

impl FountainEncoder {
    /// Partition `data` into `K` equal-sized blocks of `block_size` bytes (final block zero-padded).
    pub fn new(data: &[u8], block_size: usize) -> Result<Self> {
        Self::with_seed(data, block_size, 0x4C45_5348_4959_464E)
    }

    /// Construct an encoder with an explicit deterministic `base_seed`.
    pub fn with_seed(data: &[u8], block_size: usize, base_seed: u64) -> Result<Self> {
        if data.is_empty() {
            return Err(DnsError::InvalidFountainDroplet(
                "cannot fountain-encode empty payload".into(),
            ));
        }
        if block_size == 0 || block_size > MAX_FOUNTAIN_BLOCK_SIZE {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "invalid block_size {block_size}"
            )));
        }
        let k = data.len().div_ceil(block_size);
        if k > MAX_FOUNTAIN_BLOCKS {
            return Err(DnsError::InvalidFountainDroplet(format!(
                "payload requires {k} blocks (max {MAX_FOUNTAIN_BLOCKS})"
            )));
        }
        let total_len = u32::try_from(data.len())
            .map_err(|_| DnsError::InvalidFountainDroplet("payload exceeds u32::MAX".into()))?;

        let mut blocks = Vec::with_capacity(k);
        for chunk in data.chunks(block_size) {
            let mut blk = vec![0u8; block_size];
            blk[..chunk.len()].copy_from_slice(chunk);
            blocks.push(blk);
        }

        let cdf = robust_soliton_cdf(k);
        Ok(Self {
            blocks,
            total_len,
            block_size: block_size as u16,
            cdf,
            base_seed,
            next_id: 0,
        })
    }

    /// Convenience constructor directly from a [`SignedManifest`].
    pub fn from_signed_manifest(signed: &SignedManifest, block_size: usize) -> Result<Self> {
        Self::new(&signed.to_bytes(), block_size)
    }

    /// Number of source blocks `K`.
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Source payload length in bytes before block padding.
    pub fn total_len(&self) -> usize {
        self.total_len as usize
    }

    /// Emit the next XOR fountain droplet in the infinite sequence.
    pub fn next_droplet(&mut self) -> FountainDroplet {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.droplet_for_id(id)
    }

    /// Statelessly generate a deterministic XOR droplet for any `droplet_id`.
    ///
    /// Safe to share across concurrent DNS server workers without locking.
    pub fn droplet_for_id(&self, droplet_id: u32) -> FountainDroplet {
        let k = self.blocks.len();
        let mut seed_gen = SplitMix64::new(
            self.base_seed ^ u64::from(droplet_id).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let seed = seed_gen.next_u64();
        let u = seed_gen.next_f64();

        let degree = self.sample_degree(u);
        let indices = select_block_indices(seed, k, degree);

        let mut payload = vec![0u8; usize::from(self.block_size)];
        for idx in indices {
            xor_in_place(&mut payload, &self.blocks[idx]);
        }

        FountainDroplet {
            droplet_id,
            k: k as u16,
            total_len: self.total_len,
            block_size: self.block_size,
            seed,
            degree: degree as u16,
            payload,
        }
    }

    fn sample_degree(&self, u: f64) -> usize {
        match self.cdf.binary_search_by(|p| p.total_cmp(&u)) {
            Ok(i) => (i + 1).min(self.blocks.len()),
            Err(i) => (i + 1).min(self.blocks.len()),
        }
    }
}

struct PendingDroplet {
    neighbors: Vec<usize>,
    payload: Vec<u8>,
}

/// Peeling decoder for LT / XOR Fountain Codes.
#[derive(Default)]
pub struct FountainDecoder {
    k: Option<usize>,
    total_len: usize,
    block_size: usize,
    solved: Vec<Option<Vec<u8>>>,
    solved_count: usize,
    pending: Vec<PendingDroplet>,
    assembled: Option<Vec<u8>>,
}

impl FountainDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all decoder state to accept a fresh manifest generation.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Number of source blocks solved so far.
    pub fn solved_blocks(&self) -> usize {
        self.solved_count
    }

    /// Total source blocks `K` once the first valid droplet has been observed.
    pub fn total_blocks(&self) -> Option<usize> {
        self.k
    }

    /// Returns `true` once all `K` source blocks have been recovered.
    pub fn is_complete(&self) -> bool {
        self.assembled.is_some()
    }

    /// Borrow the reassembled bytes once decoding has completed.
    pub fn assembled(&self) -> Option<&[u8]> {
        self.assembled.as_deref()
    }

    /// Feed a received [`FountainDroplet`] into the peeling decoder.
    ///
    /// Returns `Ok(Some(assembled_bytes))` as soon as all `K` source blocks are recovered.
    pub fn add_droplet(&mut self, droplet: FountainDroplet) -> Result<Option<Vec<u8>>> {
        droplet.validate()?;

        if let Some(done) = &self.assembled {
            return Ok(Some(done.clone()));
        }

        let k = usize::from(droplet.k);
        let total_len = droplet.total_len as usize;
        let block_size = usize::from(droplet.block_size);

        match self.k {
            None => {
                self.k = Some(k);
                self.total_len = total_len;
                self.block_size = block_size;
                self.solved = vec![None; k];
                self.solved_count = 0;
            }
            Some(prev_k) => {
                if prev_k != k || self.total_len != total_len || self.block_size != block_size {
                    return Err(DnsError::FountainMetadataMismatch);
                }
            }
        }

        let mut neighbors = select_block_indices(droplet.seed, k, usize::from(droplet.degree));
        let mut payload = droplet.payload;

        // Reduce immediately against all already-solved source blocks.
        neighbors.retain(|&idx| {
            if let Some(blk) = &self.solved[idx] {
                xor_in_place(&mut payload, blk);
                false
            } else {
                true
            }
        });

        let mut ripple: VecDeque<(usize, Vec<u8>)> = VecDeque::new();
        match neighbors.len() {
            0 => return Ok(None),
            1 => ripple.push_back((neighbors[0], payload)),
            _ => {
                let max_pending = k.saturating_mul(8).saturating_add(64);
                if self.pending.len() < max_pending {
                    self.pending.push(PendingDroplet { neighbors, payload });
                }
            }
        }

        // Peeling cascade: resolve every degree-1 block and propagate XOR reductions.
        while let Some((solved_idx, solved_data)) = ripple.pop_front() {
            if self.solved[solved_idx].is_some() {
                continue;
            }
            self.solved[solved_idx] = Some(solved_data);
            self.solved_count += 1;

            let solved_ref = self.solved[solved_idx]
                .as_ref()
                .expect("just inserted solved block");

            let mut next_pending = Vec::with_capacity(self.pending.len());
            for mut entry in self.pending.drain(..) {
                if let Ok(pos) = entry.neighbors.binary_search(&solved_idx) {
                    entry.neighbors.remove(pos);
                    xor_in_place(&mut entry.payload, solved_ref);
                }
                match entry.neighbors.len() {
                    0 => {}
                    1 => ripple.push_back((entry.neighbors[0], entry.payload)),
                    _ => next_pending.push(entry),
                }
            }
            self.pending = next_pending;
        }

        if self.solved_count == k {
            let mut out = Vec::with_capacity(k * self.block_size);
            for data in self.solved.iter().flatten() {
                out.extend_from_slice(data);
            }
            out.truncate(self.total_len);
            self.pending.clear();
            self.assembled = Some(out.clone());
            return Ok(Some(out));
        }

        Ok(None)
    }

    /// Feed a droplet and, once full reassembly completes, verify the Ed25519 signature,
    /// `min_seq` anti-rollback bound, and `expires_at > now_secs`.
    pub fn add_droplet_and_verify(
        &mut self,
        droplet: FountainDroplet,
        verifying_key: &VerifyingKey,
        min_seq: u64,
        now_secs: u64,
    ) -> Result<Option<ServerManifest>> {
        if let Some(bytes) = self.add_droplet(droplet)? {
            let manifest =
                ServerManifest::verify_signed_bytes(&bytes, verifying_key, min_seq, now_secs)?;
            Ok(Some(manifest))
        } else {
            Ok(None)
        }
    }
}

fn xor_in_place(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn sample_manifest(seq: u64, expires_at: u64, count: usize) -> ServerManifest {
        let entries = (0..count)
            .map(|i| ManifestEntry {
                transport: if i % 2 == 0 {
                    "reality".into()
                } else {
                    "dns-tcp".into()
                },
                endpoint: format!("198.51.100.{}:{}", (i % 250) + 1, 443 + i),
                sni: Some(format!("edge-{i}.cdn.example.org")),
                public_key: Some(format!("{:064x}", i + 1)),
                priority: i as u16,
            })
            .collect();
        ServerManifest {
            seq,
            expires_at,
            entries,
        }
    }

    #[test]
    fn ed25519_verify_rejects_forgery_rollback_and_expiry() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let other_key = SigningKey::generate(&mut OsRng).verifying_key();

        let manifest = sample_manifest(10, 2_000_000_000, 4);
        let signed = manifest.sign(&signing_key).unwrap();
        let wire = signed.to_bytes();

        // Valid verification
        let verified =
            ServerManifest::verify_signed_bytes(&wire, &verifying_key, 10, 1_900_000_000).unwrap();
        assert_eq!(verified, manifest);

        // Wrong verifying key rejected
        assert!(matches!(
            ServerManifest::verify_signed_bytes(&wire, &other_key, 1, 1_900_000_000),
            Err(DnsError::ManifestSignatureInvalid)
        ));

        // Tampered payload rejected
        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            ServerManifest::verify_signed_bytes(&tampered, &verifying_key, 1, 1_900_000_000),
            Err(DnsError::ManifestSignatureInvalid)
        ));

        // Rollback rejected (seq 10 < min_seq 11)
        assert!(matches!(
            ServerManifest::verify_signed_bytes(&wire, &verifying_key, 11, 1_900_000_000),
            Err(DnsError::ManifestRollback {
                got: 10,
                min_seq: 11
            })
        ));

        // Expired manifest rejected (expires_at <= now_secs)
        assert!(matches!(
            ServerManifest::verify_signed_bytes(&wire, &verifying_key, 1, 2_000_000_000),
            Err(DnsError::ManifestExpired { .. })
        ));
    }

    #[test]
    fn fountain_survives_50_percent_dns_txt_packet_loss() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        // ~1.8 KB manifest -> ~16 blocks at 120 bytes/block
        let manifest = sample_manifest(42, 2_500_000_000, 12);
        let signed = manifest.sign(&signing_key).unwrap();

        let mut encoder =
            FountainEncoder::from_signed_manifest(&signed, DEFAULT_FOUNTAIN_BLOCK_SIZE).unwrap();
        assert!(encoder.block_count() >= 10);

        let mut decoder = FountainDecoder::new();
        let mut sent = 0usize;
        let mut received = 0usize;
        let mut recovered = None;

        // Deterministic PRNG simulating a hostile censor dropping 50% of DNS TXT responses.
        let mut drop_rng = SplitMix64::new(0x5050_D109_C350_BEEF);

        for attempt in 0..500 {
            let query = build_fountain_query(
                attempt as u16,
                attempt as u32,
                attempt as u32 ^ 0x55AA,
                "boot.leshiy.example",
            )
            .unwrap();
            let droplet = encoder.next_droplet();
            let dns_resp = droplet.to_dns_response(&query, 0);
            let wire_resp = dns_resp.encode().unwrap();
            sent += 1;

            // Drop 50% of responses!
            if (drop_rng.next_u64() & 1) == 0 {
                continue;
            }
            received += 1;

            let decoded_dns = DnsMessage::decode(&wire_resp).unwrap();
            let droplets = FountainDroplet::from_dns_response(&decoded_dns).unwrap();
            assert_eq!(droplets.len(), 1);

            if let Some(m) = decoder
                .add_droplet_and_verify(
                    droplets.into_iter().next().unwrap(),
                    &verifying_key,
                    40,
                    2_000_000_000,
                )
                .unwrap()
            {
                recovered = Some(m);
                break;
            }
        }

        let recovered =
            recovered.expect("fountain decoder must reconstruct manifest under 50% loss");
        assert_eq!(recovered, manifest);
        assert!(sent > received);
        assert!(received < encoder.block_count() * 6);
    }

    #[test]
    fn fountain_single_block_and_odd_sizes() {
        for len in [1usize, 7, 119, 120, 121, 240, 241, 1000] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) & 0xFF) as u8).collect();
            let mut enc = FountainEncoder::new(&data, DEFAULT_FOUNTAIN_BLOCK_SIZE).unwrap();
            let mut dec = FountainDecoder::new();
            let mut out = None;
            for _ in 0..(enc.block_count() * 15 + 10) {
                let d = enc.next_droplet();
                let rdata = d.to_txt_rdata();
                let d2 = FountainDroplet::from_txt_rdata(&rdata).unwrap();
                if let Some(assembled) = dec.add_droplet(d2).unwrap() {
                    out = Some(assembled);
                    break;
                }
            }
            assert_eq!(out.expect("must decode"), data, "failed for len={len}");
        }
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_fountain_roundtrip_with_loss(
            data in proptest::collection::vec(any::<u8>(), 1..1500),
            seed in any::<u64>(),
        ) {
            let mut enc = FountainEncoder::with_seed(&data, DEFAULT_FOUNTAIN_BLOCK_SIZE, seed).unwrap();
            let mut dec = FountainDecoder::new();
            let mut decoded = None;
            let limit = enc.block_count() * 20 + 40;
            for i in 0..limit {
                let d = enc.next_droplet();
                // Drop every 3rd droplet to exercise rateless peeling recovery.
                if i % 3 == 1 {
                    continue;
                }
                let wire = d.to_txt_rdata();
                let d2 = FountainDroplet::from_txt_rdata(&wire).unwrap();
                if let Some(assembled) = dec.add_droplet(d2).unwrap() {
                    decoded = Some(assembled);
                    break;
                }
            }
            prop_assert_eq!(decoded, Some(data));
        }
    }
}
