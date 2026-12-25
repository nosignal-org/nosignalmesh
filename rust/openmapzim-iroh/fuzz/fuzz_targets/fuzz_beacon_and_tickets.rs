#![no_main]

use libfuzzer_sys::fuzz_target;
use openmapzim_iroh::{
    bootstrap_client::canonical_json_bytes_sorted,
    private_sync::LiveBeacon,
    ticket::{decode_mission_qr_uri, CompactIrohUri},
    updater::verify_release_manifest,
};

fuzz_target!(|data: &[u8]| {
    let _ = LiveBeacon::decode(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = CompactIrohUri::parse(s);
        let _ = decode_mission_qr_uri(s);
        let _ = canonical_json_bytes_sorted(s);
        let _ = verify_release_manifest(s, &["00".repeat(32)], false);
    }
});
