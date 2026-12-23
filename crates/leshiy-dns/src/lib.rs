#![forbid(unsafe_code)]
//! Emergency Tier-4 Multipath DNS / TCP-53 (RFC 7766) covert transport and
//! Ed25519-signed Fountain-Code Control-Plane Bootstrap for whitelist survival.

pub mod auth;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod fountain;
pub mod transport;

pub use auth::{
    DnsCredentialStore, DnsDeviceCredential, InMemoryDnsCredentials, derive_device_psk,
};
pub use codec::{
    DnsHeader, DnsMessage, DnsQuestion, EDNS0_DEFAULT_UDP_PAYLOAD_SIZE, RecordType, ResourceRecord,
    base32_decode, base32_encode, decode_qname, decode_txt_rdata, encode_qname, encode_txt_rdata,
    max_qname_payload_bytes,
};
pub use crypto::{
    CryptoRole, DnsSessionCrypto, FLAG_ACK, FLAG_CLOSE, FLAG_DATA, FLAG_INIT, FLAG_MORE, FLAG_POLL,
    PACKET_HEADER_LEN, PACKET_OVERHEAD, PacketHeader, ReplayWindow,
};
pub use error::{DnsError, Result};
pub use fountain::{
    DEFAULT_FOUNTAIN_BLOCK_SIZE, FountainDecoder, FountainDroplet, FountainEncoder, ManifestEntry,
    ServerManifest, SignedManifest, build_fountain_query,
};
pub use transport::{
    BootstrapClientConfig, BootstrapZone, DnsClientConfig, DnsFrameReader, DnsFrameWriter,
    DnsServerConfig, DnsTransportMode, DnsTunnelClient, DnsTunnelServer, DnsTunnelStream,
    ResolverEndpoint, ResolverHealthSnapshot, ResolverTransport, TunnelStats, TunnelStatsHandle,
    fetch_bootstrap_manifest,
};
