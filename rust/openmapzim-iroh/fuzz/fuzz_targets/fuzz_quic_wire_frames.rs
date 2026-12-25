#![no_main]

use libfuzzer_sys::fuzz_target;
use openmapzim_iroh::{
    leaderboard::{verify_receipt_frame, RECEIPT_FRAME_BYTES},
    policy::PriorityTier,
};

fuzz_target!(|data: &[u8]| {
    // Fuzz 140-byte NSR1 receipt verification
    if data.len() >= 32 + RECEIPT_FRAME_BYTES {
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&data[0..32]);
        let mut frame = [0u8; RECEIPT_FRAME_BYTES];
        frame.copy_from_slice(&data[32..32 + RECEIPT_FRAME_BYTES]);
        let _ = verify_receipt_frame(&frame, &pubkey);
    }

    // Fuzz 49-byte BaoRange request wire framing
    if data.len() >= 49 {
        let _offset = u64::from_le_bytes(data[32..40].try_into().unwrap_or([0u8; 8]));
        let _len = u64::from_le_bytes(data[40..48].try_into().unwrap_or([0u8; 8]));
        let _prio = PriorityTier::from_u8(data[48]);
    }
});
