#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-env-changed=AEGIS_MINISIGN_PUBKEY");
}
