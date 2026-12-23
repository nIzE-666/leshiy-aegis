//! Adaptive streaming GF(2^8) Reed-Solomon Forward Error Correction (FEC) for QUIC datagrams.
//!
//! Pure safe Rust (`std` only, zero external crates, `#![forbid(unsafe_code)]`).
//!
//! Implements systematic `(K, P)` erasure coding over GF(2^8) with primitive polynomial `0x11D`
//! (`x^8 + x^4 + x^3 + x^2 + 1`, generator `α = 2`) for datagram groups of `K ∈ 2..=8` data
//! shards and `P ∈ 0..=2` parity shards:
//! - When `P = 0`: zero-overhead bypass mode (single `0x00` mode byte, no buffering or parity).
//! - When `P = 1`: XOR parity (`P_0 = ⊕ S_i`) recovering any 1 lost datagram in 0 RTT.
//! - When `P = 2`: XOR + Vandermonde parity (`P_0 = ⊕ S_i`, `P_1 = ⊕ α^i · S_i`) recovering any
//!   1 or 2 lost datagrams in 0 RTT, regardless of variable datagram lengths.
//!
//! Each data shard carries its exact unpadded payload on the wire; the parity math operates over
//! virtual `[u16_be(len) || payload || zero_pad]` vectors so every recovered datagram regains its
//! exact original length (including empty payloads and payloads ending with zero bytes).

use std::collections::{HashMap, VecDeque};
use std::fmt;

/// Primitive polynomial for GF(2^8): `x^8 + x^4 + x^3 + x^2 + 1`.
const GF_POLY: u16 = 0x11D;

/// Minimum number of data shards per coded FEC block.
pub const MIN_DATA_SHARDS: u8 = 2;
/// Maximum number of data shards per coded FEC block.
pub const MAX_DATA_SHARDS: u8 = 8;
/// Maximum number of parity shards per coded FEC block.
pub const MAX_PARITY_SHARDS: u8 = 2;
/// Maximum payload length per datagram (fits in the 2-byte big-endian length prefix).
pub const MAX_PAYLOAD_LEN: usize = u16::MAX as usize;

/// 1-byte wire mode prefix for uncoded bypass datagrams (`parity_shards == 0`).
pub const MODE_BYPASS: u8 = 0x00;
/// 1-byte wire mode prefix for FEC-coded shards (`parity_shards ∈ 1..=2`).
pub const MODE_CODED: u8 = 0x01;
/// Wire header length for coded shards: `[mode(1)][block_id(4)][k(1)][p(1)][idx(1)]`.
pub const CODED_HEADER_LEN: usize = 8;

/// Default sliding window of tracked FEC blocks in [`FecDecoder`].
const DEFAULT_DECODER_WINDOW: usize = 64;

/// Compile-time GF(2^8) exponential and logarithm lookup tables (generator `α = 2`, poly `0x11D`).
const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();
const GF_EXP: &[u8; 512] = &GF_TABLES.0;
const GF_LOG: &[u8; 256] = &GF_TABLES.1;

/// Multiply two elements in GF(2^8) modulo `0x11D`.
#[inline]
pub(crate) fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[usize::from(GF_LOG[usize::from(a)]) + usize::from(GF_LOG[usize::from(b)])]
    }
}

/// Multiplicative inverse in GF(2^8) modulo `0x11D` (panics if `a == 0`).
#[inline]
pub(crate) fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "cannot invert zero in GF(2^8)");
    GF_EXP[255 - usize::from(GF_LOG[usize::from(a)])]
}

/// Generator power `α^exp` in GF(2^8) (`α = 2`).
#[inline]
pub(crate) fn gf_alpha_pow(exp: usize) -> u8 {
    GF_EXP[exp % 255]
}

/// Errors produced by FEC encoding or decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FecError {
    /// `data_shards` outside `2..=8` or `parity_shards` outside `0..=2`.
    InvalidParams { data_shards: u8, parity_shards: u8 },
    /// Datagram payload exceeds [`MAX_PAYLOAD_LEN`] (`u16::MAX`).
    PayloadTooLarge(usize),
    /// Block encode called with `datagrams.len() != data_shards`.
    BlockSizeMismatch { expected: usize, actual: usize },
    /// Malformed, truncated, or inconsistent FEC wire packet.
    CorruptPacket(&'static str),
    /// Fewer than `data_shards` unique shards were received for a block.
    InsufficientShards { needed: usize, received: usize },
}

impl fmt::Display for FecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams {
                data_shards,
                parity_shards,
            } => write!(
                f,
                "invalid FEC params: data_shards={data_shards} (expected {MIN_DATA_SHARDS}..={MAX_DATA_SHARDS}), parity_shards={parity_shards} (expected 0..={MAX_PARITY_SHARDS})"
            ),
            Self::PayloadTooLarge(n) => {
                write!(
                    f,
                    "datagram payload too large for FEC ({n} > {MAX_PAYLOAD_LEN})"
                )
            }
            Self::BlockSizeMismatch { expected, actual } => {
                write!(
                    f,
                    "FEC block size mismatch: expected {expected} datagrams, got {actual}"
                )
            }
            Self::CorruptPacket(msg) => write!(f, "corrupt FEC packet: {msg}"),
            Self::InsufficientShards { needed, received } => {
                write!(
                    f,
                    "insufficient FEC shards to recover block: received {received}/{needed}"
                )
            }
        }
    }
}

impl std::error::Error for FecError {}

fn validate_params(data_shards: u8, parity_shards: u8) -> Result<(), FecError> {
    if !(MIN_DATA_SHARDS..=MAX_DATA_SHARDS).contains(&data_shards)
        || parity_shards > MAX_PARITY_SHARDS
    {
        return Err(FecError::InvalidParams {
            data_shards,
            parity_shards,
        });
    }
    Ok(())
}

/// Active `(data_shards, parity_shards)` FEC operating parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecParams {
    pub data_shards: u8,
    pub parity_shards: u8,
}

/// Exponential moving average (EMA) packet-loss controller that adapts FEC redundancy for
/// real-time datagram flows (VoIP / gaming):
/// - `loss < 1%` (`< 0.01`): `parity_shards = 0` (zero-overhead bypass)
/// - `1% <= loss < 6%` (`0.01..0.06`): `parity_shards = 1` (single-loss XOR recovery)
/// - `loss >= 6%` (`6%..18%` operating band and above): `parity_shards = 2` (dual-loss GF(256) RS)
#[derive(Clone, Debug)]
pub struct AdaptiveFecController {
    data_shards: u8,
    alpha: f64,
    ema_loss: f64,
}

impl Default for AdaptiveFecController {
    fn default() -> Self {
        Self::new(6)
    }
}

impl AdaptiveFecController {
    /// Loss threshold below which FEC stays bypassed (`1%`).
    pub const LOSS_LOW_THRESHOLD: f64 = 0.01;
    /// Loss threshold above which dual-parity GF(256) RS activates (`6%`).
    pub const LOSS_HIGH_THRESHOLD: f64 = 0.06;
    /// Upper bound of the normal FEC operating envelope (`18%`).
    pub const LOSS_MAX_ENVELOPE: f64 = 0.18;

    /// Create an adaptive controller with the given `data_shards` (clamped to `2..=8`) and default
    /// EMA smoothing factor `alpha = 0.15`.
    pub fn new(data_shards: u8) -> Self {
        Self::with_alpha(data_shards, 0.15)
    }

    /// Create an adaptive controller with a custom EMA smoothing factor `alpha` (clamped to
    /// `(0.0, 1.0]`).
    pub fn with_alpha(data_shards: u8, alpha: f64) -> Self {
        let data_shards = data_shards.clamp(MIN_DATA_SHARDS, MAX_DATA_SHARDS);
        let alpha = if alpha.is_finite() {
            alpha.clamp(0.01, 1.0)
        } else {
            0.15
        };
        Self {
            data_shards,
            alpha,
            ema_loss: 0.0,
        }
    }

    /// Update the EMA loss estimate from a batch observation of `lost` packets out of `total`.
    pub fn record_sample(&mut self, lost: u64, total: u64) {
        if total == 0 {
            return;
        }
        let sample = (lost.min(total) as f64) / (total as f64);
        self.ema_loss = self.alpha * sample + (1.0 - self.alpha) * self.ema_loss;
    }

    /// Update the EMA loss estimate from a single packet outcome (`true` = delivered, `false` = lost).
    pub fn record_packet(&mut self, delivered: bool) {
        self.record_sample(u64::from(!delivered), 1);
    }

    /// Current smoothed packet-loss ratio in `[0.0, 1.0]`.
    pub fn ema_loss(&self) -> f64 {
        self.ema_loss
    }

    /// Configured data shard group size (`2..=8`).
    pub fn data_shards(&self) -> u8 {
        self.data_shards
    }

    /// Recommended parity shard count (`0`, `1`, or `2`) for the current EMA loss rate.
    pub fn parity_shards(&self) -> u8 {
        if self.ema_loss < Self::LOSS_LOW_THRESHOLD {
            0
        } else if self.ema_loss < Self::LOSS_HIGH_THRESHOLD {
            1
        } else {
            2
        }
    }

    /// Returns `true` when loss exceeds the 18% FEC recovery envelope (caller may consider port
    /// hopping or path migration).
    pub fn is_excessive_loss(&self) -> bool {
        self.ema_loss > Self::LOSS_MAX_ENVELOPE
    }

    /// Current recommended [`FecParams`].
    pub fn params(&self) -> FecParams {
        FecParams {
            data_shards: self.data_shards,
            parity_shards: self.parity_shards(),
        }
    }
}

/// Streaming and block-oriented GF(2^8) Reed-Solomon FEC encoder.
#[derive(Clone, Debug)]
pub struct FecEncoder {
    data_shards: u8,
    parity_shards: u8,
    next_parity_shards: Option<u8>,
    block_id: u32,
    pending: Vec<Vec<u8>>,
}

impl FecEncoder {
    /// Construct a new encoder for `data_shards ∈ 2..=8` and `parity_shards ∈ 0..=2`.
    pub fn new(data_shards: u8, parity_shards: u8) -> Result<Self, FecError> {
        validate_params(data_shards, parity_shards)?;
        Ok(Self {
            data_shards,
            parity_shards,
            next_parity_shards: None,
            block_id: 0,
            pending: Vec::with_capacity(usize::from(data_shards)),
        })
    }

    /// Current active `(data_shards, parity_shards)`.
    pub fn params(&self) -> FecParams {
        FecParams {
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
        }
    }

    /// Update parity shard count (`0..=2`). If a streaming block is partially buffered, the change
    /// takes effect cleanly at the next block boundary so headers within a block stay consistent.
    pub fn set_parity_shards(&mut self, parity_shards: u8) -> Result<(), FecError> {
        validate_params(self.data_shards, parity_shards)?;
        if self.pending.is_empty() {
            self.parity_shards = parity_shards;
            self.next_parity_shards = None;
        } else {
            self.next_parity_shards = Some(parity_shards);
        }
        Ok(())
    }

    /// Number of data shards currently buffered in an open streaming block.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Discard any partially buffered streaming block and apply any pending parity update.
    pub fn reset(&mut self) {
        self.pending.clear();
        if let Some(p) = self.next_parity_shards.take() {
            self.parity_shards = p;
        }
    }

    /// Push one datagram into the streaming encoder.
    ///
    /// - When `parity_shards == 0`: immediately returns a single 1-byte-header bypass packet
    ///   (`0x00 || payload`) with zero buffering.
    /// - When `parity_shards ∈ 1..=2`: immediately emits the coded data shard packet (0 buffering
    ///   delay for the receiver), and on every `K`-th datagram also emits the `P` parity shard
    ///   packets for the completed block.
    pub fn push_datagram(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, FecError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(FecError::PayloadTooLarge(payload.len()));
        }
        if self.parity_shards == 0 {
            return Ok(vec![encode_bypass(payload)]);
        }

        let shard_idx = self.pending.len() as u8;
        let data_pkt = encode_coded_packet(
            self.block_id,
            self.data_shards,
            self.parity_shards,
            shard_idx,
            payload,
        );
        self.pending.push(payload.to_vec());

        let mut out = Vec::with_capacity(1 + usize::from(self.parity_shards));
        out.push(data_pkt);

        if self.pending.len() == usize::from(self.data_shards) {
            let refs: Vec<&[u8]> = self.pending.iter().map(Vec::as_slice).collect();
            let parities = compute_parities(&refs, self.parity_shards);
            for (p_idx, parity_bytes) in parities.into_iter().enumerate() {
                out.push(encode_coded_packet(
                    self.block_id,
                    self.data_shards,
                    self.parity_shards,
                    self.data_shards + p_idx as u8,
                    &parity_bytes,
                ));
            }
            self.pending.clear();
            self.block_id = self.block_id.wrapping_add(1);
            if let Some(next_p) = self.next_parity_shards.take() {
                self.parity_shards = next_p;
            }
        }

        Ok(out)
    }

    /// Encode a complete block of `K` (`self.data_shards`) variable-length datagrams into `K + P`
    /// wire packets (or `K` 1-byte-overhead bypass packets when `parity_shards == 0`).
    pub fn encode_block(&mut self, datagrams: &[&[u8]]) -> Result<Vec<Vec<u8>>, FecError> {
        let expected = usize::from(self.data_shards);
        if datagrams.len() != expected {
            return Err(FecError::BlockSizeMismatch {
                expected,
                actual: datagrams.len(),
            });
        }
        for dg in datagrams {
            if dg.len() > MAX_PAYLOAD_LEN {
                return Err(FecError::PayloadTooLarge(dg.len()));
            }
        }

        if self.parity_shards == 0 {
            return Ok(datagrams.iter().map(|d| encode_bypass(d)).collect());
        }

        let block_id = self.block_id;
        self.block_id = self.block_id.wrapping_add(1);

        let mut out = Vec::with_capacity(expected + usize::from(self.parity_shards));
        for (idx, dg) in datagrams.iter().enumerate() {
            out.push(encode_coded_packet(
                block_id,
                self.data_shards,
                self.parity_shards,
                idx as u8,
                dg,
            ));
        }
        let parities = compute_parities(datagrams, self.parity_shards);
        for (p_idx, parity_bytes) in parities.into_iter().enumerate() {
            out.push(encode_coded_packet(
                block_id,
                self.data_shards,
                self.parity_shards,
                self.data_shards + p_idx as u8,
                &parity_bytes,
            ));
        }

        if let Some(next_p) = self.next_parity_shards.take() {
            self.parity_shards = next_p;
        }
        Ok(out)
    }
}

fn encode_bypass(payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(1 + payload.len());
    pkt.push(MODE_BYPASS);
    pkt.extend_from_slice(payload);
    pkt
}

fn encode_coded_packet(
    block_id: u32,
    data_shards: u8,
    parity_shards: u8,
    shard_index: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(CODED_HEADER_LEN + payload.len());
    pkt.push(MODE_CODED);
    pkt.extend_from_slice(&block_id.to_be_bytes());
    pkt.push(data_shards);
    pkt.push(parity_shards);
    pkt.push(shard_index);
    pkt.extend_from_slice(payload);
    pkt
}

/// Build the virtual length-prefixed symbol slice for data shard `dg`:
/// byte 0..2 = `u16::to_be_bytes(dg.len())`, byte 2..2+len = `dg`, remaining bytes = 0.
#[inline]
fn virtual_symbol_byte(dg: &[u8], pos: usize) -> u8 {
    match pos {
        0 => (dg.len() as u16).to_be_bytes()[0],
        1 => (dg.len() as u16).to_be_bytes()[1],
        p => dg.get(p - 2).copied().unwrap_or(0),
    }
}

/// Compute `parity_shards` (`1` or `2`) systematic RS parity vectors over GF(2^8) (`0x11D`).
/// - Parity 0 (`P`): `P[b] = ⊕_{i=0..K-1} S_i[b]`
/// - Parity 1 (`Q`): `Q[b] = ⊕_{i=0..K-1} (α^i · S_i[b])`
fn compute_parities(datagrams: &[&[u8]], parity_shards: u8) -> Vec<Vec<u8>> {
    let max_len = datagrams.iter().map(|d| d.len()).max().unwrap_or(0);
    let parity_len = 2 + max_len;
    let mut result = Vec::with_capacity(usize::from(parity_shards));

    if parity_shards >= 1 {
        let mut p = vec![0u8; parity_len];
        for dg in datagrams {
            let len_bytes = (dg.len() as u16).to_be_bytes();
            p[0] ^= len_bytes[0];
            p[1] ^= len_bytes[1];
            for (dst, &src) in p[2..2 + dg.len()].iter_mut().zip(dg.iter()) {
                *dst ^= src;
            }
        }
        result.push(p);
    }

    if parity_shards >= 2 {
        let mut q = vec![0u8; parity_len];
        for (i, dg) in datagrams.iter().enumerate() {
            let coeff = gf_alpha_pow(i);
            let len_bytes = (dg.len() as u16).to_be_bytes();
            q[0] ^= gf_mul(coeff, len_bytes[0]);
            q[1] ^= gf_mul(coeff, len_bytes[1]);
            for (dst, &src) in q[2..2 + dg.len()].iter_mut().zip(dg.iter()) {
                *dst ^= gf_mul(coeff, src);
            }
        }
        result.push(q);
    }

    result
}

struct BlockState {
    data_shards: u8,
    parity_shards: u8,
    data: [Option<Vec<u8>>; MAX_DATA_SHARDS as usize],
    parity: [Option<Vec<u8>>; MAX_PARITY_SHARDS as usize],
    emitted: [bool; MAX_DATA_SHARDS as usize],
    data_received: usize,
    parity_received: usize,
    emitted_count: usize,
}

impl BlockState {
    fn new(data_shards: u8, parity_shards: u8) -> Self {
        Self {
            data_shards,
            parity_shards,
            data: Default::default(),
            parity: Default::default(),
            emitted: [false; MAX_DATA_SHARDS as usize],
            data_received: 0,
            parity_received: 0,
            emitted_count: 0,
        }
    }

    fn is_complete(&self) -> bool {
        self.emitted_count == usize::from(self.data_shards)
    }

    fn parity_len(&self) -> Option<usize> {
        self.parity.iter().flatten().next().map(Vec::len)
    }

    /// Attempt 0-RTT erasure recovery of all missing data shards when at least `K` total shards
    /// are present. Returns `(shard_index, recovered_payload)` pairs in ascending index order.
    fn try_recover(&mut self) -> Result<Vec<(usize, Vec<u8>)>, FecError> {
        let k = usize::from(self.data_shards);
        if self.data_received == k {
            return Ok(Vec::new());
        }
        let missing: Vec<usize> = (0..k).filter(|&i| self.data[i].is_none()).collect();
        let missing_count = missing.len();
        if missing_count == 0 || self.parity_received < missing_count {
            return Ok(Vec::new());
        }

        let parity_len = self
            .parity_len()
            .ok_or(FecError::CorruptPacket("missing parity length"))?;
        if parity_len < 2 {
            return Err(FecError::CorruptPacket(
                "parity shard shorter than length prefix",
            ));
        }
        // Validate every received data shard fits inside the parity vector.
        for d in self.data.iter().take(k).flatten() {
            if 2 + d.len() > parity_len {
                return Err(FecError::CorruptPacket("data shard exceeds parity length"));
            }
        }
        // If both parities are present, they must share the exact same length.
        if let (Some(p0), Some(p1)) = (&self.parity[0], &self.parity[1])
            && p0.len() != p1.len()
        {
            return Err(FecError::CorruptPacket("parity shard lengths disagree"));
        }

        let recovered_symbols: Vec<(usize, Vec<u8>)> = match missing_count {
            1 => {
                let x = missing[0];
                if let Some(p0) = &self.parity[0] {
                    // Single erasure using XOR parity P.
                    let mut sx = p0.clone();
                    for d in self.data.iter().take(k).flatten() {
                        let len_b = (d.len() as u16).to_be_bytes();
                        sx[0] ^= len_b[0];
                        sx[1] ^= len_b[1];
                        for (dst, &src) in sx[2..2 + d.len()].iter_mut().zip(d.iter()) {
                            *dst ^= src;
                        }
                    }
                    vec![(x, sx)]
                } else if let Some(q) = &self.parity[1] {
                    // Single erasure when P was also lost, using Vandermonde parity Q.
                    let mut syn_q = q.clone();
                    for (i, slot) in self.data.iter().enumerate().take(k) {
                        if let Some(d) = slot {
                            let c = gf_alpha_pow(i);
                            let len_b = (d.len() as u16).to_be_bytes();
                            syn_q[0] ^= gf_mul(c, len_b[0]);
                            syn_q[1] ^= gf_mul(c, len_b[1]);
                            for (dst, &src) in syn_q[2..2 + d.len()].iter_mut().zip(d.iter()) {
                                *dst ^= gf_mul(c, src);
                            }
                        }
                    }
                    let inv_ax = gf_inv(gf_alpha_pow(x));
                    for b in &mut syn_q {
                        *b = gf_mul(inv_ax, *b);
                    }
                    vec![(x, syn_q)]
                } else {
                    return Ok(Vec::new());
                }
            }
            2 => {
                let (x, y) = (missing[0], missing[1]);
                let (Some(p0), Some(q)) = (&self.parity[0], &self.parity[1]) else {
                    return Ok(Vec::new());
                };
                // Compute syndromes:
                //   syn_p = S_x ^ S_y
                //   syn_q = α^x * S_x ^ α^y * S_y
                let mut syn_p = p0.clone();
                let mut syn_q = q.clone();
                for (i, slot) in self.data.iter().enumerate().take(k) {
                    if let Some(d) = slot {
                        let c = gf_alpha_pow(i);
                        for b in 0..2 + d.len() {
                            let sym = virtual_symbol_byte(d, b);
                            syn_p[b] ^= sym;
                            syn_q[b] ^= gf_mul(c, sym);
                        }
                    }
                }
                // Solve 2x2 Vandermonde system over GF(2^8):
                //   S_x = (α^y * syn_p ^ syn_q) / (α^x ^ α^y)
                //   S_y = syn_p ^ S_x
                let ax = gf_alpha_pow(x);
                let ay = gf_alpha_pow(y);
                let inv_denom = gf_inv(ax ^ ay);
                let coeff_p = gf_mul(ay, inv_denom);
                let coeff_q = inv_denom;

                let mut sx = vec![0u8; parity_len];
                let mut sy = vec![0u8; parity_len];
                for b in 0..parity_len {
                    let vx = gf_mul(coeff_p, syn_p[b]) ^ gf_mul(coeff_q, syn_q[b]);
                    sx[b] = vx;
                    sy[b] = syn_p[b] ^ vx;
                }
                vec![(x, sx), (y, sy)]
            }
            _ => return Ok(Vec::new()),
        };

        // Validate recovered length prefixes before mutating block state.
        let mut payloads = Vec::with_capacity(recovered_symbols.len());
        for (idx, sym) in recovered_symbols {
            let orig_len = usize::from(u16::from_be_bytes([sym[0], sym[1]]));
            if 2 + orig_len > sym.len() {
                return Err(FecError::CorruptPacket(
                    "recovered datagram length exceeds parity size",
                ));
            }
            payloads.push((idx, sym[2..2 + orig_len].to_vec()));
        }

        let mut newly_emitted = Vec::with_capacity(payloads.len());
        for (idx, payload) in payloads {
            self.data[idx] = Some(payload.clone());
            self.data_received += 1;
            if !self.emitted[idx] {
                self.emitted[idx] = true;
                self.emitted_count += 1;
                newly_emitted.push((idx, payload));
            }
        }
        Ok(newly_emitted)
    }
}

/// Streaming GF(2^8) Reed-Solomon FEC decoder with a bounded sliding block window.
///
/// Delivers received data shards immediately (0 buffering delay) and reconstructs any 1 or 2
/// lost data shards in 0 RTT as soon as sufficient shards arrive for a block.
pub struct FecDecoder {
    max_blocks: usize,
    blocks: HashMap<u32, BlockState>,
    order: VecDeque<u32>,
}

impl Default for FecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecDecoder {
    /// Construct a decoder with the default 64-block sliding window.
    pub fn new() -> Self {
        Self::with_window(DEFAULT_DECODER_WINDOW)
    }

    /// Construct a decoder keeping at most `max_blocks` active/completed blocks in memory.
    pub fn with_window(max_blocks: usize) -> Self {
        let max_blocks = max_blocks.max(1);
        Self {
            max_blocks,
            blocks: HashMap::with_capacity(max_blocks),
            order: VecDeque::with_capacity(max_blocks),
        }
    }

    /// Feed one wire packet (bypass or FEC-coded) into the decoder.
    ///
    /// Returns zero, one, or more original datagram payloads in recovery order:
    /// - Bypass (`0x00`): returns the single payload immediately.
    /// - Coded data shard (`0x01`): emits the payload immediately if unseen, plus any previously
    ///   missing shards now recoverable with already-buffered parity.
    /// - Coded parity shard (`0x01`): returns any missing data shards recovered by this parity.
    /// - Duplicate / late shards for already-delivered indices: returns an empty `Vec`.
    pub fn push_packet(&mut self, packet: &[u8]) -> Result<Vec<Vec<u8>>, FecError> {
        let Some(&mode) = packet.first() else {
            return Err(FecError::CorruptPacket("empty FEC packet"));
        };
        if mode == MODE_BYPASS {
            return Ok(vec![packet[1..].to_vec()]);
        }
        if mode != MODE_CODED {
            return Err(FecError::CorruptPacket("unknown FEC mode byte"));
        }
        if packet.len() < CODED_HEADER_LEN {
            return Err(FecError::CorruptPacket("truncated coded FEC header"));
        }

        let block_id = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let data_shards = packet[5];
        let parity_shards = packet[6];
        let shard_index = packet[7];
        if !(MIN_DATA_SHARDS..=MAX_DATA_SHARDS).contains(&data_shards)
            || !(1..=MAX_PARITY_SHARDS).contains(&parity_shards)
        {
            return Err(FecError::CorruptPacket(
                "invalid FEC shard counts in header",
            ));
        }
        if shard_index >= data_shards + parity_shards {
            return Err(FecError::CorruptPacket("shard_index out of range"));
        }
        let payload = &packet[CODED_HEADER_LEN..];

        if !self.blocks.contains_key(&block_id) {
            if self.order.len() >= self.max_blocks
                && let Some(evicted) = self.order.pop_front()
            {
                self.blocks.remove(&evicted);
            }
            self.order.push_back(block_id);
            self.blocks
                .insert(block_id, BlockState::new(data_shards, parity_shards));
        }

        let state = self
            .blocks
            .get_mut(&block_id)
            .expect("block just inserted or already present");
        if state.data_shards != data_shards || state.parity_shards != parity_shards {
            return Err(FecError::CorruptPacket(
                "mismatched shard counts within same block_id",
            ));
        }
        if state.is_complete() {
            return Ok(Vec::new());
        }

        let mut out = Vec::new();
        let idx = usize::from(shard_index);
        if shard_index < data_shards {
            if payload.len() > MAX_PAYLOAD_LEN {
                return Err(FecError::PayloadTooLarge(payload.len()));
            }
            if state.data[idx].is_none() {
                state.data[idx] = Some(payload.to_vec());
                state.data_received += 1;
                if !state.emitted[idx] {
                    state.emitted[idx] = true;
                    state.emitted_count += 1;
                    out.push(payload.to_vec());
                }
            }
        } else {
            let p_idx = usize::from(shard_index - data_shards);
            if payload.len() < 2 {
                return Err(FecError::CorruptPacket("parity shard shorter than 2 bytes"));
            }
            if state.parity[p_idx].is_none() {
                state.parity[p_idx] = Some(payload.to_vec());
                state.parity_received += 1;
            }
        }

        for (_idx, recovered) in state.try_recover()? {
            out.push(recovered);
        }

        Ok(out)
    }

    /// Stateless convenience helper: decode a single FEC block's received packets and return all
    /// `K` original datagrams in exact index order `0..K` (recovering any 1 or 2 lost shards).
    pub fn decode_block(packets: &[&[u8]]) -> Result<Vec<Vec<u8>>, FecError> {
        if packets.is_empty() {
            return Err(FecError::InsufficientShards {
                needed: 1,
                received: 0,
            });
        }
        // Pure bypass block.
        if packets.iter().all(|p| p.first() == Some(&MODE_BYPASS)) {
            return Ok(packets.iter().map(|p| p[1..].to_vec()).collect());
        }

        let first = packets[0];
        if first.len() < CODED_HEADER_LEN || first[0] != MODE_CODED {
            return Err(FecError::CorruptPacket("expected coded FEC packet"));
        }
        let block_id = u32::from_be_bytes([first[1], first[2], first[3], first[4]]);
        let data_shards = first[5];
        let parity_shards = first[6];
        if !(MIN_DATA_SHARDS..=MAX_DATA_SHARDS).contains(&data_shards)
            || !(1..=MAX_PARITY_SHARDS).contains(&parity_shards)
        {
            return Err(FecError::CorruptPacket("invalid FEC header counts"));
        }

        let mut state = BlockState::new(data_shards, parity_shards);
        for pkt in packets {
            if pkt.len() < CODED_HEADER_LEN || pkt[0] != MODE_CODED {
                return Err(FecError::CorruptPacket(
                    "mixed or truncated packet in block",
                ));
            }
            let pid = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
            if pid != block_id || pkt[5] != data_shards || pkt[6] != parity_shards {
                return Err(FecError::CorruptPacket("inconsistent block metadata"));
            }
            let s_idx = pkt[7];
            if s_idx >= data_shards + parity_shards {
                return Err(FecError::CorruptPacket("shard_index out of range"));
            }
            let payload = &pkt[CODED_HEADER_LEN..];
            if s_idx < data_shards {
                let idx = usize::from(s_idx);
                if state.data[idx].is_none() {
                    state.data[idx] = Some(payload.to_vec());
                    state.data_received += 1;
                    state.emitted[idx] = true;
                    state.emitted_count += 1;
                }
            } else {
                let p_idx = usize::from(s_idx - data_shards);
                if payload.len() < 2 {
                    return Err(FecError::CorruptPacket("parity shard shorter than 2 bytes"));
                }
                if state.parity[p_idx].is_none() {
                    state.parity[p_idx] = Some(payload.to_vec());
                    state.parity_received += 1;
                }
            }
        }

        let _ = state.try_recover()?;
        let k = usize::from(data_shards);
        if state.data_received < k {
            return Err(FecError::InsufficientShards {
                needed: k,
                received: state.data_received + state.parity_received,
            });
        }
        let mut ordered = Vec::with_capacity(k);
        for slot in state.data.iter_mut().take(k) {
            ordered.push(slot.take().expect("all K data shards present"));
        }
        Ok(ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference shift-and-XOR multiplication in GF(2^8) mod `0x11D` to verify const tables.
    fn gf_mul_ref(mut a: u8, mut b: u8) -> u8 {
        let mut prod = 0u8;
        for _ in 0..8 {
            if (b & 1) != 0 {
                prod ^= a;
            }
            let hi = (a & 0x80) != 0;
            a <<= 1;
            if hi {
                a ^= (GF_POLY & 0xFF) as u8;
            }
            b >>= 1;
        }
        prod
    }

    #[test]
    fn gf256_tables_match_reference_for_all_65536_pairs_and_inverses() {
        for a in 0u8..=255 {
            if a != 0 {
                assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse failed for {a}");
            }
            for b in 0u8..=255 {
                assert_eq!(gf_mul(a, b), gf_mul_ref(a, b), "mul failed for ({a}, {b})");
            }
        }
    }

    #[test]
    fn bypass_mode_has_one_byte_overhead_and_immediate_delivery() {
        let mut enc = FecEncoder::new(6, 0).unwrap();
        let mut dec = FecDecoder::new();

        for msg in [
            b"".as_slice(),
            b"a",
            b"hello-zero-overhead-bypass",
            &[0x00, 0xFF, 0x00, 0x00],
        ] {
            let pkts = enc.push_datagram(msg).unwrap();
            assert_eq!(pkts.len(), 1);
            assert_eq!(pkts[0].len(), msg.len() + 1);
            assert_eq!(pkts[0][0], MODE_BYPASS);
            let out = dec.push_packet(&pkts[0]).unwrap();
            assert_eq!(out, vec![msg.to_vec()]);
        }
    }

    #[test]
    fn adaptive_fec_controller_thresholds_match_spec() {
        let mut ctrl = AdaptiveFecController::with_alpha(6, 0.5);
        assert_eq!(ctrl.data_shards(), 6);
        assert_eq!(ctrl.parity_shards(), 0);
        assert!(!ctrl.is_excessive_loss());

        // 0.5% loss (< 1%) -> stays at parity 0.
        for _ in 0..20 {
            ctrl.record_sample(1, 200);
        }
        assert!(ctrl.ema_loss() < 0.01);
        assert_eq!(ctrl.parity_shards(), 0);

        // 3% loss (1%..6%) -> activates parity 1.
        for _ in 0..20 {
            ctrl.record_sample(3, 100);
        }
        assert!((0.01..0.06).contains(&ctrl.ema_loss()));
        assert_eq!(ctrl.parity_shards(), 1);

        // 12% loss (6%..18%) -> activates parity 2.
        for _ in 0..20 {
            ctrl.record_sample(12, 100);
        }
        assert!((0.06..=0.18).contains(&ctrl.ema_loss()));
        assert_eq!(ctrl.parity_shards(), 2);
        assert!(!ctrl.is_excessive_loss());

        // > 18% loss -> keeps parity 2 and signals excessive loss.
        for _ in 0..20 {
            ctrl.record_sample(30, 100);
        }
        assert!(ctrl.is_excessive_loss());
        assert_eq!(ctrl.parity_shards(), 2);

        // Clean path recovers back down to parity 0.
        for _ in 0..20 {
            ctrl.record_sample(0, 100);
        }
        assert!(ctrl.ema_loss() < 0.01);
        assert_eq!(ctrl.parity_shards(), 0);
    }

    fn variable_length_six_datagrams() -> Vec<Vec<u8>> {
        vec![
            vec![],                                               // 0 bytes
            vec![0x00],                                           // 1 zero byte
            vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00],       // 7 bytes, trailing zeros
            (0..=255u8).collect::<Vec<u8>>(),                     // 256 bytes, all byte values
            b"voip-opus-frame-42-bytes-0123456789abcde".to_vec(), // 42 bytes
            (0..1200usize)
                .map(|i| ((i * 73 + 19) & 0xff) as u8)
                .collect(), // 1200 bytes MTU-sized
        ]
    }

    #[test]
    fn recovers_any_single_lost_datagram_out_of_six_with_parity_1() {
        let originals = variable_length_six_datagrams();
        let refs: Vec<&[u8]> = originals.iter().map(Vec::as_slice).collect();

        let mut enc = FecEncoder::new(6, 1).unwrap();
        let packets = enc.encode_block(&refs).unwrap();
        assert_eq!(packets.len(), 7);

        // Drop each single data shard in turn (0..6).
        for drop_idx in 0..6 {
            let received: Vec<&[u8]> = packets
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != drop_idx)
                .map(|(_, p)| p.as_slice())
                .collect();
            let recovered = FecDecoder::decode_block(&received).unwrap();
            assert_eq!(
                recovered, originals,
                "failed to recover single lost shard {drop_idx}"
            );
        }
    }

    #[test]
    fn recovers_any_one_or_two_lost_datagrams_out_of_six_with_parity_2() {
        let originals = variable_length_six_datagrams();
        let refs: Vec<&[u8]> = originals.iter().map(Vec::as_slice).collect();

        let mut enc = FecEncoder::new(6, 2).unwrap();
        let packets = enc.encode_block(&refs).unwrap();
        assert_eq!(packets.len(), 8);

        // Exhaustively test EVERY single loss (8 cases, including dropping parity 0 or 1).
        for drop_a in 0..8 {
            let received: Vec<&[u8]> = packets
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != drop_a)
                .map(|(_, p)| p.as_slice())
                .collect();
            let recovered = FecDecoder::decode_block(&received).unwrap();
            assert_eq!(
                recovered, originals,
                "failed to recover single drop ({drop_a})"
            );
        }

        // Exhaustively test EVERY pair of 2 lost packets out of 8 (C(8, 2) = 28 cases):
        // - all 15 pairs of 2 lost data shards (0..6)
        // - all 12 pairs of 1 lost data shard + 1 lost parity shard (recovering via P alone OR Q alone!)
        // - 1 pair of both parity shards lost (all 6 data shards intact)
        for drop_a in 0..8 {
            for drop_b in (drop_a + 1)..8 {
                let received: Vec<&[u8]> = packets
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != drop_a && i != drop_b)
                    .map(|(_, p)| p.as_slice())
                    .collect();
                let recovered = FecDecoder::decode_block(&received).unwrap();
                assert_eq!(
                    recovered, originals,
                    "failed to recover dual drop ({drop_a}, {drop_b})"
                );
            }
        }

        // Losing 3 packets out of 8 must fail cleanly with InsufficientShards.
        let too_few: Vec<&[u8]> = packets[3..].iter().map(Vec::as_slice).collect();
        assert!(matches!(
            FecDecoder::decode_block(&too_few),
            Err(FecError::InsufficientShards { .. })
        ));
    }

    #[test]
    fn streaming_encoder_and_decoder_deliver_0rtt_and_ignore_duplicates() {
        let originals = variable_length_six_datagrams();
        let mut enc = FecEncoder::new(6, 2).unwrap();
        let mut dec = FecDecoder::new();

        // Stream datagrams one by one; first 5 produce 1 packet each, 6th produces data + 2 parities.
        let mut wire = Vec::new();
        for (i, dg) in originals.iter().enumerate() {
            let emitted = enc.push_datagram(dg).unwrap();
            if i < 5 {
                assert_eq!(emitted.len(), 1);
            } else {
                assert_eq!(emitted.len(), 3); // shard 5 + parity 0 + parity 1
            }
            wire.extend(emitted);
        }
        assert_eq!(wire.len(), 8);

        // Simulate dropping data shards 1 and 5, reordering remaining packets, and sending duplicates.
        let delivered_order = [0, 3, 2, 2, 4, 6, 7, 1, 7];
        let mut received_set = Vec::new();
        for &idx in &delivered_order {
            let out = dec.push_packet(&wire[idx]).unwrap();
            received_set.extend(out);
        }

        // Exactly 6 unique datagrams must be emitted (no duplicates from repeated shard 2, late 1, or dup 7).
        assert_eq!(received_set.len(), 6);
        for orig in &originals {
            assert!(
                received_set.contains(orig),
                "missing original datagram of len {}",
                orig.len()
            );
        }
    }

    #[test]
    fn works_for_every_supported_group_size_2_through_8() {
        for k in MIN_DATA_SHARDS..=MAX_DATA_SHARDS {
            let originals: Vec<Vec<u8>> = (0..usize::from(k))
                .map(|i| vec![(i as u8).wrapping_mul(37).wrapping_add(11); i * 17])
                .collect();
            let refs: Vec<&[u8]> = originals.iter().map(Vec::as_slice).collect();

            let mut enc = FecEncoder::new(k, 2).unwrap();
            let packets = enc.encode_block(&refs).unwrap();
            assert_eq!(packets.len(), usize::from(k) + 2);

            // Drop first and last data shard.
            let kept: Vec<&[u8]> = packets
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != 0 && i != usize::from(k) - 1)
                .map(|(_, p)| p.as_slice())
                .collect();
            assert_eq!(FecDecoder::decode_block(&kept).unwrap(), originals);
        }
    }

    #[test]
    fn rejects_invalid_params_and_malformed_packets_without_panicking() {
        assert!(FecEncoder::new(1, 1).is_err());
        assert!(FecEncoder::new(9, 1).is_err());
        assert!(FecEncoder::new(4, 3).is_err());

        let mut dec = FecDecoder::new();
        assert!(dec.push_packet(&[]).is_err());
        assert!(dec.push_packet(&[0x99, 1, 2, 3]).is_err());
        assert!(dec.push_packet(&[MODE_CODED, 0, 0]).is_err());
        // Invalid k=1 in coded header
        assert!(dec.push_packet(&[MODE_CODED, 0, 0, 0, 1, 1, 1, 0]).is_err());
        // shard_index out of range (k=4, p=1 -> valid 0..5, send 5)
        assert!(dec.push_packet(&[MODE_CODED, 0, 0, 0, 1, 4, 1, 5]).is_err());
        // Parity shard shorter than 2-byte length prefix
        assert!(
            dec.push_packet(&[MODE_CODED, 0, 0, 0, 2, 4, 1, 4, 0xaa])
                .is_err()
        );
    }
}
