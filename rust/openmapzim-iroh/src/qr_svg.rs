//! Zero-dependency ISO/IEC 18004 QR Code SVG encoder (Byte mode, ECC Level L, Versions 1–15)
//! plus `/api/mesh/qr` and `/api/mesh/files/{filename}/qr` Axum handlers.

#[cfg(feature = "server")]
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
#[cfg(feature = "server")]
use serde::Deserialize;
#[cfg(feature = "server")]
use serde_json::json;

#[cfg(feature = "server")]
use crate::{
    sidecar::{build_inventory_json_pub, SidecarState},
    storage_mgr::validate_safe_pack_filename,
    ticket::{MissionQrPayload, OpenMapZimTicket},
};

#[derive(Clone, Copy)]
struct QrSpec {
    version: u8,
    size: usize,
    ec_per_block: usize,
    blocks_g1: usize,
    data_per_b1: usize,
    blocks_g2: usize,
    data_per_b2: usize,
    align_centers: &'static [usize],
}

// ISO/IEC 18004 ECC Level L parameters (up to ~520 UTF-8 bytes at Version 15).
const QR_SPECS_L: &[QrSpec] = &[
    QrSpec { version: 1,  size: 21, ec_per_block: 7,  blocks_g1: 1, data_per_b1: 19,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[] },
    QrSpec { version: 2,  size: 25, ec_per_block: 10, blocks_g1: 1, data_per_b1: 34,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 18] },
    QrSpec { version: 3,  size: 29, ec_per_block: 15, blocks_g1: 1, data_per_b1: 55,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 22] },
    QrSpec { version: 4,  size: 33, ec_per_block: 20, blocks_g1: 1, data_per_b1: 80,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 26] },
    QrSpec { version: 5,  size: 37, ec_per_block: 26, blocks_g1: 1, data_per_b1: 108, blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 30] },
    QrSpec { version: 6,  size: 41, ec_per_block: 18, blocks_g1: 2, data_per_b1: 68,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 34] },
    QrSpec { version: 7,  size: 45, ec_per_block: 20, blocks_g1: 2, data_per_b1: 78,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 22, 38] },
    QrSpec { version: 8,  size: 49, ec_per_block: 24, blocks_g1: 2, data_per_b1: 97,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 24, 42] },
    QrSpec { version: 9,  size: 53, ec_per_block: 30, blocks_g1: 2, data_per_b1: 116, blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 26, 46] },
    QrSpec { version: 10, size: 57, ec_per_block: 18, blocks_g1: 2, data_per_b1: 68,  blocks_g2: 2, data_per_b2: 69, align_centers: &[6, 28, 50] },
    QrSpec { version: 11, size: 61, ec_per_block: 20, blocks_g1: 4, data_per_b1: 81,  blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 30, 54] },
    QrSpec { version: 12, size: 65, ec_per_block: 24, blocks_g1: 2, data_per_b1: 92,  blocks_g2: 2, data_per_b2: 93, align_centers: &[6, 32, 58] },
    QrSpec { version: 13, size: 69, ec_per_block: 26, blocks_g1: 4, data_per_b1: 107, blocks_g2: 0, data_per_b2: 0,  align_centers: &[6, 34, 62] },
    QrSpec { version: 14, size: 73, ec_per_block: 30, blocks_g1: 3, data_per_b1: 115, blocks_g2: 1, data_per_b2: 116, align_centers: &[6, 26, 46, 66] },
    QrSpec { version: 15, size: 77, ec_per_block: 22, blocks_g1: 5, data_per_b1: 87,  blocks_g2: 1, data_per_b2: 88, align_centers: &[6, 26, 48, 70] },
];

struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
        }
    }

    fn rs_encode(&self, data: &[u8], ec_count: usize) -> Vec<u8> {
        let mut poly = vec![1u8];
        for i in 0..ec_count {
            let mut next = vec![0u8; poly.len() + 1];
            let root = self.exp[i];
            for (j, &coeff) in poly.iter().enumerate() {
                next[j] ^= coeff;
                next[j + 1] ^= self.mul(coeff, root);
            }
            poly = next;
        }
        let mut res = vec![0u8; ec_count];
        for &byte in data {
            let factor = byte ^ res[0];
            res.rotate_left(1);
            res[ec_count - 1] = 0;
            if factor != 0 {
                for j in 0..ec_count {
                    res[j] ^= self.mul(poly[j + 1], factor);
                }
            }
        }
        res
    }
}

fn compute_format_bits(mask: u8) -> u16 {
    let data = ((0b01u16) << 3) | ((mask as u16) & 0x7);
    let mut rem = data << 10;
    let gen: u16 = 0x537;
    for bit in (10..=14).rev() {
        if ((rem >> bit) & 1) != 0 {
            rem ^= gen << (bit - 10);
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn compute_version_bits(version: u8) -> u32 {
    let mut rem = (version as u32) << 12;
    let gen: u32 = 0x1f25;
    for bit in (12..=17).rev() {
        if ((rem >> bit) & 1) != 0 {
            rem ^= gen << (bit - 12);
        }
    }
    ((version as u32) << 12) | rem
}

fn place_finder(mat: &mut [i8], size: usize, r0: isize, c0: isize) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let r = r0 + dr;
            let c = c0 + dc;
            if r < 0 || r >= size as isize || c < 0 || c >= size as isize {
                continue;
            }
            let in_outer = (0..=6).contains(&dr) && (0..=6).contains(&dc);
            let dark = in_outer
                && (dr == 0
                    || dr == 6
                    || dc == 0
                    || dc == 6
                    || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
            mat[r as usize * size + c as usize] = if dark { 2 } else { -2 };
        }
    }
}

fn place_alignment(mat: &mut [i8], size: usize, r0: usize, c0: usize) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
            let r = (r0 as isize + dr) as usize;
            let c = (c0 as isize + dc) as usize;
            mat[r * size + c] = if dark { 2 } else { -2 };
        }
    }
}

/// Encodes `text` into a QR matrix (`version`, `modules[row][col]`).
pub fn encode_qr_matrix(text: &str) -> Result<(u8, Vec<Vec<bool>>), String> {
    let bytes = text.as_bytes();
    let spec = QR_SPECS_L
        .iter()
        .find(|s| {
            let cap_cw = s.blocks_g1 * s.data_per_b1 + s.blocks_g2 * s.data_per_b2;
            let header_bits = if s.version <= 9 { 12 } else { 20 };
            let needed_cw = (header_bits + bytes.len() * 8 + 7) / 8;
            needed_cw <= cap_cw
        })
        .ok_or_else(|| format!("QR payload too large ({} bytes; max ~520 bytes)", bytes.len()))?;

    let total_data_cw = spec.blocks_g1 * spec.data_per_b1 + spec.blocks_g2 * spec.data_per_b2;
    let mut bits: Vec<u8> = Vec::with_capacity(total_data_cw * 8);
    let push_bits = |out: &mut Vec<u8>, val: usize, len: usize| {
        for i in (0..len).rev() {
            out.push(((val >> i) & 1) as u8);
        }
    };
    push_bits(&mut bits, 0b0100, 4); // Byte mode
    push_bits(&mut bits, bytes.len(), if spec.version <= 9 { 8 } else { 16 });
    for &b in bytes {
        push_bits(&mut bits, b as usize, 8);
    }
    let total_bits = total_data_cw * 8;
    let term = 4.min(total_bits.saturating_sub(bits.len()));
    push_bits(&mut bits, 0, term);
    while bits.len() % 8 != 0 {
        bits.push(0);
    }
    let pad_bytes = [0xecusize, 0x11usize];
    let mut pad_idx = 0usize;
    while bits.len() < total_bits {
        push_bits(&mut bits, pad_bytes[pad_idx % 2], 8);
        pad_idx += 1;
    }

    let mut data_cw = vec![0u8; total_data_cw];
    for (i, slot) in data_cw.iter_mut().enumerate() {
        let mut b = 0u8;
        for k in 0..8 {
            b = (b << 1) | bits[i * 8 + k];
        }
        *slot = b;
    }

    let gf = Gf256::new();
    let mut blocks: Vec<&[u8]> = Vec::new();
    let mut ec_blocks: Vec<Vec<u8>> = Vec::new();
    let mut cursor = 0usize;
    for _ in 0..spec.blocks_g1 {
        let slice = &data_cw[cursor..cursor + spec.data_per_b1];
        cursor += spec.data_per_b1;
        blocks.push(slice);
        ec_blocks.push(gf.rs_encode(slice, spec.ec_per_block));
    }
    for _ in 0..spec.blocks_g2 {
        let slice = &data_cw[cursor..cursor + spec.data_per_b2];
        cursor += spec.data_per_b2;
        blocks.push(slice);
        ec_blocks.push(gf.rs_encode(slice, spec.ec_per_block));
    }

    let mut interleaved: Vec<u8> = Vec::with_capacity(total_data_cw + (blocks.len() * spec.ec_per_block));
    let max_data_len = spec.data_per_b1.max(spec.data_per_b2);
    for i in 0..max_data_len {
        for blk in &blocks {
            if i < blk.len() {
                interleaved.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            if i < ec.len() {
                interleaved.push(ec[i]);
            }
        }
    }

    let size = spec.size;
    let mut mat = vec![0i8; size * size];
    place_finder(&mut mat, size, 0, 0);
    place_finder(&mut mat, size, 0, size as isize - 7);
    place_finder(&mut mat, size, size as isize - 7, 0);

    for i in 8..size - 8 {
        let v = if i % 2 == 0 { 2 } else { -2 };
        if mat[6 * size + i] == 0 {
            mat[6 * size + i] = v;
        }
        if mat[i * size + 6] == 0 {
            mat[i * size + 6] = v;
        }
    }
    for &r in spec.align_centers {
        for &c in spec.align_centers {
            if mat[r * size + c] == 0 {
                place_alignment(&mut mat, size, r, c);
            }
        }
    }
    mat[(4 * spec.version as usize + 9) * size + 8] = 2;
    for i in 0..9 {
        if mat[8 * size + i] == 0 {
            mat[8 * size + i] = -2;
        }
        if mat[i * size + 8] == 0 {
            mat[i * size + 8] = -2;
        }
    }
    for i in 0..8 {
        if mat[8 * size + (size - 1 - i)] == 0 {
            mat[8 * size + (size - 1 - i)] = -2;
        }
        if mat[(size - 1 - i) * size + 8] == 0 {
            mat[(size - 1 - i) * size + 8] = -2;
        }
    }
    if spec.version >= 7 {
        let v_bits = compute_version_bits(spec.version);
        for i in 0..18usize {
            let bit = if ((v_bits >> i) & 1) != 0 { 2 } else { -2 };
            let a = i / 3;
            let b = i % 3;
            mat[a * size + (size - 11 + b)] = bit;
            mat[(size - 11 + b) * size + a] = bit;
        }
    }

    let mut bit_idx = 0usize;
    let total_payload_bits = interleaved.len() * 8;
    let mut up = true;
    let mut col = size as isize - 1;
    while col >= 1 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..size {
            let row = if up { size - 1 - step } else { step };
            for c in [col as usize, (col - 1) as usize] {
                if mat[row * size + c] != 0 {
                    continue;
                }
                let bit_val = if bit_idx < total_payload_bits {
                    let byte = interleaved[bit_idx >> 3];
                    ((byte >> (7 - (bit_idx & 7))) & 1) != 0
                } else {
                    false
                };
                bit_idx += 1;
                mat[row * size + c] = if bit_val { 1 } else { -1 };
            }
        }
        up = !up;
        col -= 2;
    }

    let eval_mask = |mask_id: u8| -> (Vec<Vec<bool>>, isize) {
        let mut masked = mat.clone();
        for r in 0..size {
            for c in 0..size {
                let cur = masked[r * size + c];
                if cur == 1 || cur == -1 {
                    let flip = match mask_id {
                        0 => (r + c) % 2 == 0,
                        1 => r % 2 == 0,
                        2 => c % 3 == 0,
                        _ => (r + c) % 3 == 0,
                    };
                    if flip {
                        masked[r * size + c] = -cur;
                    }
                }
            }
        }
        let fmt = compute_format_bits(mask_id);
        for i in 0..=5usize {
            let v = if ((fmt >> i) & 1) != 0 { 2 } else { -2 };
            masked[8 * size + i] = v;
            masked[(size - 1 - i) * size + 8] = v;
        }
        let b6 = if ((fmt >> 6) & 1) != 0 { 2 } else { -2 };
        masked[8 * size + 7] = b6;
        masked[(size - 7) * size + 8] = b6;
        masked[8 * size + 8] = if ((fmt >> 7) & 1) != 0 { 2 } else { -2 };
        masked[7 * size + 8] = if ((fmt >> 8) & 1) != 0 { 2 } else { -2 };
        for i in 9..15usize {
            let v = if ((fmt >> i) & 1) != 0 { 2 } else { -2 };
            masked[(14 - i) * size + 8] = v;
            masked[8 * size + (size - 15 + i)] = v;
        }
        let mut grid = Vec::with_capacity(size);
        let mut dark = 0isize;
        for r in 0..size {
            let mut row_vec = Vec::with_capacity(size);
            for c in 0..size {
                let is_dark = masked[r * size + c] > 0;
                if is_dark {
                    dark += 1;
                }
                row_vec.push(is_dark);
            }
            grid.push(row_vec);
        }
        let penalty = ((dark * 100) / (size * size) as isize - 50).abs();
        (grid, penalty)
    };

    let mut best = eval_mask(0);
    for m in [1u8, 2, 3] {
        let cand = eval_mask(m);
        if cand.1 < best.1 {
            best = cand;
        }
    }
    Ok((spec.version, best.0))
}

/// Renders `text` as a crisp monochrome SVG QR code with white quiet zone.
pub fn encode_qr_svg(text: &str, size_px: u32, margin_modules: usize) -> Result<(u8, String), String> {
    let (version, mat) = encode_qr_matrix(text)?;
    let n = mat.len();
    let vb = n + margin_modules * 2;
    let mut rects = String::with_capacity(n * n * 16);
    for (r, row) in mat.iter().enumerate() {
        for (c, &dark) in row.iter().enumerate() {
            if dark {
                rects.push_str(&format!(
                    r#"<rect x="{}" y="{}" width="1" height="1"/>"#,
                    c + margin_modules,
                    r + margin_modules
                ));
            }
        }
    }
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{size_px}" height="{size_px}" viewBox="0 0 {vb} {vb}" shape-rendering="crispEdges" role="img" aria-label="NoSignalMesh QR Code"><rect width="{vb}" height="{vb}" fill="#ffffff"/><g fill="#0a0e12">{rects}</g></svg>"##
    );
    Ok((version, svg))
}

#[cfg(feature = "server")]
#[derive(Debug, Deserialize)]
pub struct NodeQrQuery {
    pub format: Option<String>,
    pub size: Option<u32>,
}

#[cfg(feature = "server")]
#[derive(Debug, Deserialize)]
pub struct FileQrQuery {
    pub mode: Option<String>,
    pub format: Option<String>,
    pub size: Option<u32>,
}

#[cfg(feature = "server")]
pub async fn handle_node_qr(
    State(state): State<SidecarState>,
    Query(q): Query<NodeQrQuery>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let endpoint_id = hex::encode(state.mesh_router.endpoint.id().as_bytes());
    let mut uri = format!("nosignalmesh://node/{endpoint_id}");
    if let Some(ref relay) = state.mesh_router.custom_relay_url {
        let trimmed = relay.trim();
        if !trimmed.is_empty() {
            uri.push_str("?relay=");
            uri.push_str(&url_encode_query(trimmed));
        }
    }
    let size_px = q.size.unwrap_or(240).clamp(96, 1024);
    let (version, svg) = match encode_qr_svg(&uri, size_px, 4) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": e, "code": "QR_ENCODE_FAILED" })),
            )
                .into_response();
        }
    };
    if matches!(q.format.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(), Some("json")) {
        return (
            StatusCode::OK,
            Json(json!({
                "mode": "node",
                "uri": uri,
                "bytes": uri.len(),
                "qr_version": version,
                "svg": svg,
            })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        svg,
    )
        .into_response()
}

#[cfg(feature = "server")]
pub async fn handle_file_qr(
    State(state): State<SidecarState>,
    AxumPath(raw_filename): AxumPath<String>,
    Query(q): Query<FileQrQuery>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let filename = match validate_safe_pack_filename(&raw_filename) {
        Ok(n) => n,
        Err((st, msg)) => {
            return (st, Json(json!({ "error": msg, "code": "VALIDATION_ERROR" }))).into_response();
        }
    };
    let inv = build_inventory_json_pub(&state);
    let Some(entry) = inv
        .get("archives")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.iter().find(|a| a.get("filename").and_then(|v| v.as_str()) == Some(filename.as_str())))
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Archive not found: {filename}"), "code": "FILE_NOT_FOUND" })),
        )
            .into_response();
    };

    let endpoint_id = hex::encode(state.mesh_router.endpoint.id().as_bytes());
    let short_id = &endpoint_id[..12.min(endpoint_id.len())];
    let blake3_root = entry.get("blake3_root").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if blake3_root.is_empty() {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "Archive has not been indexed with a BLAKE3 root yet.", "code": "BLAKE3_PENDING" })),
        )
            .into_response();
    }
    let size_bytes = entry.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let mode = match q.mode.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("mission") => "mission",
        _ => "blob",
    };

    let uri = if mode == "mission" {
        let bounds = entry
            .get("bounds")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == 4)
            .map(|a| {
                [
                    a[0].as_f64().unwrap_or(0.0),
                    a[1].as_f64().unwrap_or(0.0),
                    a[2].as_f64().unwrap_or(0.0),
                    a[3].as_f64().unwrap_or(0.0),
                ]
            });
        let compact_ticket = format!("iroh://{short_id}@mesh/{}", &blake3_root[..16.min(blake3_root.len())]);
        let title = entry
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&filename);
        let payload = MissionQrPayload {
            iroh: compact_ticket,
            n: Some(title.chars().take(48).collect()),
            b: bounds,
            l: entry.get("project").and_then(|v| v.as_str()).map(|p| vec![p.to_string()]),
            z: None,
            r: None,
            s: None,
            t: None,
            ..Default::default()
        };
        match payload.encode_uri() {
            Ok(u) => u,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string(), "code": "MISSION_QR_FAILED" })),
                )
                    .into_response();
            }
        }
    } else {
        match (OpenMapZimTicket {
            endpoint_id: endpoint_id.clone(),
            blake3_root,
            size_bytes,
            filename: Some(filename.clone()),
            relay_url: state.mesh_router.custom_relay_url.clone(),
            alpn: state.mesh_router.custom_alpn.clone(),
        })
        .to_uri()
        {
            Ok(u) => u,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string(), "code": "BLOB_TICKET_FAILED" })),
                )
                    .into_response();
            }
        }
    };

    let size_px = q.size.unwrap_or(240).clamp(96, 1024);
    let (version, svg) = match encode_qr_svg(&uri, size_px, 4) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": e, "code": "QR_ENCODE_FAILED" })),
            )
                .into_response();
        }
    };

    if matches!(q.format.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(), Some("json")) {
        return (
            StatusCode::OK,
            Json(json!({
                "filename": filename,
                "mode": mode,
                "uri": uri,
                "bytes": uri.len(),
                "qr_version": version,
                "svg": svg,
            })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        svg,
    )
        .into_response()
}

#[cfg(feature = "server")]
fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_versions_1_through_15_svg() {
        for (sample, min_ver) in [
            ("hello", 1u8),
            ("nosignalmesh://node/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", 5),
            (&"a".repeat(380), 13),
        ] {
            let (ver, svg) = encode_qr_svg(sample, 200, 4).expect("qr encode");
            assert!(ver >= min_ver, "expected version >= {min_ver}, got {ver}");
            assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
            assert!(svg.contains("fill=\"#ffffff\""));
            assert!(svg.contains("<rect x="));
        }
    }
}
