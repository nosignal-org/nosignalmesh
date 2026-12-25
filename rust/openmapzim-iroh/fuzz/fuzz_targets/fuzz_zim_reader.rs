#![no_main]

use std::io::Write;
use libfuzzer_sys::fuzz_target;
use openmapzim_iroh::zim_reader::ZimArchive;

fuzz_target!(|data: &[u8]| {
    let Ok(mut tmp) = tempfile::NamedTempFile::new() else {
        return;
    };
    if tmp.write_all(data).is_err() {
        return;
    }
    if let Ok(archive) = ZimArchive::open(tmp.path()) {
        let _ = archive.get_content("index.html");
        let _ = archive.get_content("map-config.json");
        let _ = archive.read_map_config_json();
    }
});
