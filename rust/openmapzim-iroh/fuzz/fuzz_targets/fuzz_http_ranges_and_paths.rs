#![no_main]

use libfuzzer_sys::fuzz_target;
use openmapzim_iroh::{
    auth::{is_allowed_browser_origin, is_allowed_loopback_host},
    mobile_http::is_allowed_loopback_origin,
    remote_range::parse_content_range,
    storage_mgr::{validate_directory_path, validate_safe_pack_filename},
};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_content_range(s);
        let _ = validate_safe_pack_filename(s);
        let _ = validate_directory_path(s, false);
        let _ = is_allowed_loopback_host(s);
        let _ = is_allowed_browser_origin(s, Some("127.0.0.1:8094"), true);
        let _ = is_allowed_loopback_origin(s);
    }
});
