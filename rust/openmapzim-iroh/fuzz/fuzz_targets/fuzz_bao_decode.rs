#![no_main]

use libfuzzer_sys::fuzz_target;
use openmapzim_iroh::blob_store::BlobStore;

fuzz_target!(|data: &[u8]| {
    if data.len() < 56 {
        return;
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[0..32]);
    let total_size = u64::from_le_bytes(data[32..40].try_into().unwrap_or([0u8; 8]));
    let offset = u64::from_le_bytes(data[40..48].try_into().unwrap_or([0u8; 8]));
    let len = u64::from_le_bytes(data[48..56].try_into().unwrap_or([0u8; 8]));
    let encoded = &data[56..];

    if let Ok(dir) = tempfile::tempdir() {
        if let Ok(store) = BlobStore::open(dir.path()) {
            let _ = store.decode_and_verify_bao_range(&root, total_size, offset, len, encoded);
        }
    }
});
