use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::UNIX_EPOCH,
};

use anyhow::{bail, Context, Result};
use bao_tree::{
    blake3,
    io::{
        round_up_to_chunks,
        sync::{decode_ranges, encode_ranges_validated, outboard as build_outboard, Outboard, OutboardMut},
    },
    BaoTree, BlockSize, ByteRanges, ChunkNum, ChunkRanges, TreeNode,
};
use parking_lot::RwLock;
use positioned_io::{ReadAt, WriteAt};
use serde::{Deserialize, Serialize};

/// 16 KiB BAO chunk group (`2^4 * 1024 = 16384` bytes), matching `iroh-blobs`.
pub const BAO_CHUNK_GROUP_LOG: u8 = 4;
pub const BAO_CHUNK_GROUP_BYTES: usize = 16_384;
pub const BAO_CHUNK_BYTES: usize = 1024;
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(BAO_CHUNK_GROUP_LOG);

/// Maximum single range request size (`4 MiB`), matching `MESH_API_SPEC.md`.
pub const MAX_RANGE_LENGTH_BYTES: usize = 4_194_304;
/// Hard upper bound on a single BAO-encoded wire range payload (`4 MiB` plaintext + `256 KiB` Merkle proof ceiling).
pub const MAX_BAO_ENCODED_RANGE_BYTES: usize = MAX_RANGE_LENGTH_BYTES + (256 * 1024);
/// Hard upper bound on a single blob size (`128 GiB`, capping bitfield allocation <= 1 MiB).
pub const MAX_BLOB_SIZE_BYTES: u64 = 128 * 1024 * 1024 * 1024;
/// Default swarm piece size (`4 MiB` = 256 x 16 KiB BAO chunk groups).
pub const DEFAULT_PIECE_SIZE_BYTES: usize = 4_194_304;
/// Minimum swarm piece size (`1 MiB` = 64 x 16 KiB BAO chunk groups).
pub const MIN_PIECE_SIZE_BYTES: usize = 1_048_576;

const BITFIELD_MAGIC: &[u8; 8] = b"TZBITF01";
const BITFIELD_HEADER_LEN: usize = 24;
const IMPORT_INDEX_FILE: &str = "import_index.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportIndexEntry {
    pub size_bytes: u64,
    pub mtime_ns: u128,
    pub blake3_root: String,
}

static ATOMIC_LINK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn unique_tmp_suffix() -> String {
    let seq = ATOMIC_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}.{}", std::process::id(), seq)
}

/// Atomically links `src` to `dest` via `fs::hard_link` + `fs::rename` on the same filesystem,
/// falling back to a 256 KiB buffered copy + `sync_all()` + `fs::rename` on cross-device (`EXDEV`)
/// or link errors.
fn atomic_link_or_copy(src: &Path, dest: &Path) -> Result<()> {
    let seq = ATOMIC_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("blob");
    let tmp = parent.join(format!(".{name}.tmp.{pid}.{seq}"));

    if fs::hard_link(src, &tmp).is_ok() {
        if let Err(err) = fs::rename(&tmp, dest) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        return Ok(());
    }
    let _ = fs::remove_file(&tmp);

    let copy_res = (|| -> Result<()> {
        let mut r = File::open(src)?;
        let mut w = File::create(&tmp)?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n])?;
        }
        w.sync_all()?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn file_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn load_import_index(root_dir: &Path) -> HashMap<String, ImportIndexEntry> {
    let path = root_dir.join(IMPORT_INDEX_FILE);
    let Ok(raw) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    serde_json::from_str::<HashMap<String, ImportIndexEntry>>(&raw).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPaths {
    pub data_path: PathBuf,
    pub outboard_path: PathBuf,
    pub bitfield_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobMeta {
    pub blake3_root: String,
    pub size_bytes: u64,
    pub chunk_group_bytes: usize,
    pub num_groups: usize,
    pub verified_groups: usize,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub blake3_root: String,
    pub verified: bool,
    pub size_bytes: u64,
    pub chunk_group_bytes: usize,
    pub num_groups: usize,
    pub verified_groups: usize,
}

/// Persistent bitfield for tracking verified `16 KiB` BAO chunk groups.
#[derive(Debug, Clone)]
pub struct ChunkGroupBitfield {
    pub size_bytes: u64,
    pub chunk_group_bytes: u32,
    pub num_groups: u32,
    pub bytes: Vec<u8>,
}

impl ChunkGroupBitfield {
    pub fn empty(size_bytes: u64) -> Self {
        let num_groups = if size_bytes == 0 {
            0
        } else {
            size_bytes.div_ceil(BAO_CHUNK_GROUP_BYTES as u64) as u32
        };
        let byte_len = (num_groups as usize).div_ceil(8);
        Self {
            size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES as u32,
            num_groups,
            bytes: vec![0u8; byte_len],
        }
    }

    pub fn complete(size_bytes: u64) -> Self {
        let mut bf = Self::empty(size_bytes);
        for g in 0..bf.num_groups {
            bf.set(g as usize, true);
        }
        bf
    }

    pub fn get(&self, group_idx: usize) -> bool {
        if group_idx >= self.num_groups as usize {
            return false;
        }
        let byte_idx = group_idx / 8;
        let bit_idx = group_idx % 8;
        (self.bytes[byte_idx] & (1u8 << bit_idx)) != 0
    }

    pub fn set(&mut self, group_idx: usize, valid: bool) {
        if group_idx >= self.num_groups as usize {
            return;
        }
        let byte_idx = group_idx / 8;
        let bit_idx = group_idx % 8;
        if valid {
            self.bytes[byte_idx] |= 1u8 << bit_idx;
        } else {
            self.bytes[byte_idx] &= !(1u8 << bit_idx);
        }
    }

    pub fn verified_count(&self) -> usize {
        (0..self.num_groups as usize)
            .filter(|&i| self.get(i))
            .count()
    }

    pub fn is_complete(&self) -> bool {
        self.verified_count() == self.num_groups as usize
    }

    pub fn is_byte_range_verified(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        if offset >= self.size_bytes {
            return false;
        }
        let end = offset.saturating_add(len).min(self.size_bytes);
        let first_group = (offset / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        let last_group = ((end - 1) / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        (first_group..=last_group).all(|g| self.get(g))
    }

    /// Piece bitfield where each piece is `piece_size_bytes` (aligned to `16 KiB` chunk groups).
    pub fn to_piece_bitfield(&self, piece_size_bytes: usize) -> Vec<bool> {
        let aligned_piece = align_piece_size(piece_size_bytes);
        if self.size_bytes == 0 {
            return Vec::new();
        }
        let num_pieces = (self.size_bytes as usize).div_ceil(aligned_piece);
        let groups_per_piece = aligned_piece / BAO_CHUNK_GROUP_BYTES;
        (0..num_pieces)
            .map(|p| {
                let start_g = p * groups_per_piece;
                let end_g = ((p + 1) * groups_per_piece).min(self.num_groups as usize);
                start_g < end_g && (start_g..end_g).all(|g| self.get(g))
            })
            .collect()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BITFIELD_HEADER_LEN + self.bytes.len());
        out.extend_from_slice(BITFIELD_MAGIC);
        out.extend_from_slice(&self.size_bytes.to_le_bytes());
        out.extend_from_slice(&self.chunk_group_bytes.to_le_bytes());
        out.extend_from_slice(&self.num_groups.to_le_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < BITFIELD_HEADER_LEN {
            bail!("truncated bitfield file");
        }
        if &raw[0..8] != BITFIELD_MAGIC {
            bail!("invalid bitfield magic");
        }
        let size_bytes = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let chunk_group_bytes = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let num_groups = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        if chunk_group_bytes as usize != BAO_CHUNK_GROUP_BYTES {
            bail!("unexpected chunk_group_bytes: {chunk_group_bytes}");
        }
        let expected_len = (num_groups as usize).div_ceil(8);
        if raw.len() < BITFIELD_HEADER_LEN + expected_len {
            bail!("truncated bitfield bitmap");
        }
        Ok(Self {
            size_bytes,
            chunk_group_bytes,
            num_groups,
            bytes: raw[BITFIELD_HEADER_LEN..BITFIELD_HEADER_LEN + expected_len].to_vec(),
        })
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = self.encode();
        let tmp_path = path.with_extension(format!("bitfield.tmp.{}", unique_tmp_suffix()));
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path)?;
        Self::decode(&raw)
    }
}

/// Aligns a piece size to a multiple of `BAO_CHUNK_GROUP_BYTES` (`16 KiB`), clamped to `[16 KiB, 4 MiB]`.
pub fn align_piece_size(requested: usize) -> usize {
    let clamped = requested.clamp(BAO_CHUNK_GROUP_BYTES, MAX_RANGE_LENGTH_BYTES);
    let groups = (clamped / BAO_CHUNK_GROUP_BYTES).max(1);
    groups * BAO_CHUNK_GROUP_BYTES
}

/// Disk-backed pre-order BAO outboard stored in `<root>.outboard`.
struct PreOrderFileOutboard {
    root: blake3::Hash,
    tree: BaoTree,
    file: File,
}

impl PreOrderFileOutboard {
    fn open(path: &Path, root: blake3::Hash, size_bytes: u64, write: bool) -> Result<Self> {
        let tree = BaoTree::new(size_bytes, BAO_BLOCK_SIZE);
        let required = tree.outboard_size();
        let file = OpenOptions::new()
            .read(true)
            .write(write)
            .create(write)
            .truncate(false)
            .open(path)
            .with_context(|| format!("opening outboard {}", path.display()))?;
        if write && file.metadata()?.len() < required {
            file.set_len(required)?;
        }
        Ok(Self { root, tree, file })
    }
}

impl Outboard for PreOrderFileOutboard {
    fn root(&self) -> blake3::Hash {
        self.root
    }

    fn tree(&self) -> BaoTree {
        self.tree
    }

    fn load(&self, node: TreeNode) -> io::Result<Option<(blake3::Hash, blake3::Hash)>> {
        let Some(offset) = self.tree.pre_order_offset(node) else {
            return Ok(None);
        };
        let byte_off = offset * 64;
        let mut buf = [0u8; 64];
        match self.file.read_exact_at(byte_off, &mut buf) {
            Ok(()) => {
                let l = blake3::Hash::from(<[u8; 32]>::try_from(&buf[..32]).unwrap());
                let r = blake3::Hash::from(<[u8; 32]>::try_from(&buf[32..64]).unwrap());
                Ok(Some((l, r)))
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                Ok(Some((blake3::Hash::from([0u8; 32]), blake3::Hash::from([0u8; 32]))))
            }
            Err(e) => Err(e),
        }
    }
}

impl OutboardMut for PreOrderFileOutboard {
    fn save(&mut self, node: TreeNode, pair: &(blake3::Hash, blake3::Hash)) -> io::Result<()> {
        let Some(offset) = self.tree.pre_order_offset(node) else {
            return Ok(());
        };
        let byte_off = offset * 64;
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(pair.0.as_bytes());
        buf[32..64].copy_from_slice(pair.1.as_bytes());
        self.file.write_all_at(byte_off, &buf)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }
}

type RootLockMap = Arc<parking_lot::Mutex<HashMap<[u8; 32], Arc<parking_lot::Mutex<()>>>>>;

/// No-op `OutboardMut` adapter for verified raw HTTP Range writes where `<root>.outboard` is
/// already installed locally and verified read-only via `encode_ranges_validated`.
struct NoopOutboardMut {
    root: blake3::Hash,
    tree: BaoTree,
}

impl Outboard for NoopOutboardMut {
    fn root(&self) -> blake3::Hash {
        self.root
    }

    fn tree(&self) -> BaoTree {
        self.tree
    }

    fn load(&self, _node: TreeNode) -> io::Result<Option<(blake3::Hash, blake3::Hash)>> {
        Ok(None)
    }
}

impl OutboardMut for NoopOutboardMut {
    fn save(&mut self, _node: TreeNode, _pair: &(blake3::Hash, blake3::Hash)) -> io::Result<()> {
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct OffsetSliceReader<'a> {
    base: u64,
    data: &'a [u8],
}

impl ReadAt for OffsetSliceReader<'_> {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if pos < self.base {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read before slice base",
            ));
        }
        let rel = (pos - self.base) as usize;
        if rel >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.data.len() - rel);
        buf[..n].copy_from_slice(&self.data[rel..rel + n]);
        Ok(n)
    }
}

/// Filesystem-native 3-file BAO blob store (`<root>.data`, `<root>.outboard`, `<root>.bitfield`)
/// standardized on `16 KiB` BAO chunk groups for `60-100 GB` datasets.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root_dir: PathBuf,
    import_index: Arc<RwLock<HashMap<String, ImportIndexEntry>>>,
    root_locks: RootLockMap,
}

impl BlobStore {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir)?;
        let index = load_import_index(&root_dir);
        Ok(Self {
            root_dir,
            import_index: Arc::new(RwLock::new(index)),
            root_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        })
    }

    fn root_lock(&self, root: &[u8; 32]) -> Arc<parking_lot::Mutex<()>> {
        let mut map = self.root_locks.lock();
        if map.len() > 2048 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        Arc::clone(
            map.entry(*root)
                .or_insert_with(|| Arc::new(parking_lot::Mutex::new(()))),
        )
    }

    fn save_import_index(&self) {
        let snapshot = self.import_index.read().clone();
        if let Ok(encoded) = serde_json::to_vec(&snapshot) {
            let _ = write_atomic(&self.root_dir.join(IMPORT_INDEX_FILE), &encoded);
        }
    }

    fn record_import_index(&self, filename: &str, size_bytes: u64, mtime_ns: u128, blake3_root: &str) {
        if filename.is_empty() {
            return;
        }
        {
            let mut idx = self.import_index.write();
            let next = ImportIndexEntry {
                size_bytes,
                mtime_ns,
                blake3_root: blake3_root.to_string(),
            };
            if idx.get(filename) == Some(&next) {
                return;
            }
            idx.insert(filename.to_string(), next);
        }
        self.save_import_index();
    }

    pub fn is_cached_in_import_index(&self, path: &Path) -> bool {
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let size_bytes = meta.len();
        let mtime_ns = file_mtime_ns(&meta);
        let idx = self.import_index.read();
        matches!(
            idx.get(fname),
            Some(entry) if entry.size_bytes == size_bytes && entry.mtime_ns == mtime_ns
        )
    }

    /// Returns cached `(blake3_root -> [filenames])` whose 3-file BAO blobs are complete on disk.
    pub fn cached_seeded_names(&self) -> HashMap<String, Vec<String>> {
        let snapshot = self.import_index.read().clone();
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        for (fname, entry) in snapshot {
            let Ok(raw) = hex::decode(&entry.blake3_root) else {
                continue;
            };
            if raw.len() != 32 {
                continue;
            }
            let mut root = [0u8; 32];
            root.copy_from_slice(&raw);
            let paths = self.blob_paths(&root);
            if paths.data_path.is_file()
                && paths.outboard_path.is_file()
                && paths.bitfield_path.is_file()
            {
                if let Ok(bf) = ChunkGroupBitfield::load(&paths.bitfield_path) {
                    if bf.size_bytes == entry.size_bytes && bf.is_complete() {
                        out.entry(entry.blake3_root).or_default().push(fname);
                    }
                }
            }
        }
        for names in out.values_mut() {
            names.sort();
        }
        out
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn blob_paths(&self, root: &[u8; 32]) -> BlobPaths {
        let hex_root = hex::encode(root);
        BlobPaths {
            data_path: self.root_dir.join(format!("{hex_root}.data")),
            outboard_path: self.root_dir.join(format!("{hex_root}.outboard")),
            bitfield_path: self.root_dir.join(format!("{hex_root}.bitfield")),
        }
    }

    /// Computes BLAKE3 root + `16 KiB` chunk-group outboard and stores `.data`, `.outboard`, `.bitfield`.
    pub fn import_bytes(&self, data: &[u8]) -> Result<([u8; 32], BlobMeta)> {
        let size_bytes = data.len() as u64;
        let tree = BaoTree::new(size_bytes, BAO_BLOCK_SIZE);
        let mut ob_buf = vec![0u8; tree.outboard_size() as usize];
        let mut ob = bao_tree::io::outboard::PreOrderMemOutboard {
            root: blake3::Hash::from([0u8; 32]),
            tree,
            data: ob_buf.as_mut_slice(),
        };
        let hash = build_outboard(data, tree, &mut ob)?;
        let root_bytes = *hash.as_bytes();
        let paths = self.blob_paths(&root_bytes);

        write_atomic(&paths.data_path, data)?;
        write_atomic(&paths.outboard_path, &ob_buf)?;
        let bf = ChunkGroupBitfield::complete(size_bytes);
        bf.save_atomic(&paths.bitfield_path)?;

        let meta = BlobMeta {
            blake3_root: hex::encode(root_bytes),
            size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
            num_groups: bf.num_groups as usize,
            verified_groups: bf.verified_count(),
            complete: bf.is_complete(),
        };
        Ok((root_bytes, meta))
    }

    /// Imports an on-disk archive into the 3-file BAO layout without loading the full archive into RAM.
    /// Uses a persistent `(size_bytes, mtime_ns)` index to skip re-hashing unchanged complete blobs.
    pub fn import_file(&self, src_path: &Path) -> Result<([u8; 32], BlobMeta)> {
        let src_meta = fs::metadata(src_path)
            .with_context(|| format!("opening source file {}", src_path.display()))?;
        let size_bytes = src_meta.len();
        let mtime_ns = file_mtime_ns(&src_meta);
        let filename = src_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();

        if !filename.is_empty() {
            let cached_opt = self.import_index.read().get(filename).cloned();
            if let Some(entry) = cached_opt {
                if entry.size_bytes == size_bytes && entry.mtime_ns == mtime_ns {
                    if let Ok(raw) = hex::decode(&entry.blake3_root) {
                        if raw.len() == 32 {
                            let mut cached_root = [0u8; 32];
                            cached_root.copy_from_slice(&raw);
                            let ep = self.blob_paths(&cached_root);
                            if ep.data_path.is_file()
                                && ep.outboard_path.is_file()
                                && ep.bitfield_path.is_file()
                            {
                                if let Ok(bf) = ChunkGroupBitfield::load(&ep.bitfield_path) {
                                    if bf.size_bytes == size_bytes && bf.is_complete() {
                                        return Ok((
                                            cached_root,
                                            BlobMeta {
                                                blake3_root: entry.blake3_root,
                                                size_bytes,
                                                chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
                                                num_groups: bf.num_groups as usize,
                                                verified_groups: bf.verified_count(),
                                                complete: true,
                                            },
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut src = File::open(src_path)
            .with_context(|| format!("opening source file {}", src_path.display()))?;

        let mut fast_hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            fast_hasher.update(&buf[..n]);
        }
        let fast_root = *fast_hasher.finalize().as_bytes();
        let existing_paths = self.blob_paths(&fast_root);
        if existing_paths.data_path.is_file()
            && existing_paths.outboard_path.is_file()
            && existing_paths.bitfield_path.is_file()
        {
            if let Ok(existing_bf) = ChunkGroupBitfield::load(&existing_paths.bitfield_path) {
                if existing_bf.size_bytes == size_bytes && existing_bf.is_complete() {
                    let root_hex = hex::encode(fast_root);
                    self.record_import_index(filename, size_bytes, mtime_ns, &root_hex);
                    return Ok((
                        fast_root,
                        BlobMeta {
                            blake3_root: root_hex,
                            size_bytes,
                            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
                            num_groups: existing_bf.num_groups as usize,
                            verified_groups: existing_bf.verified_count(),
                            complete: true,
                        },
                    ));
                }
            }
        }

        let mut src = File::open(src_path)?;
        let tree = BaoTree::new(size_bytes, BAO_BLOCK_SIZE);

        // Compute pre-order outboard streaming from file.
        let tmp_ob_path = self
            .root_dir
            .join(format!(".tmp_ob_{}.outboard", unique_tmp_suffix()));
        let root_hash = {
            let mut tmp_ob = PreOrderFileOutboard::open(
                &tmp_ob_path,
                blake3::Hash::from([0u8; 32]),
                size_bytes,
                true,
            )?;
            let h = build_outboard(&mut src, tree, &mut tmp_ob)?;
            tmp_ob.sync()?;
            h
        };
        let root_bytes = *root_hash.as_bytes();
        let paths = self.blob_paths(&root_bytes);

        if src_path != paths.data_path {
            atomic_link_or_copy(src_path, &paths.data_path)?;
        }
        fs::rename(&tmp_ob_path, &paths.outboard_path)?;
        let bf = ChunkGroupBitfield::complete(size_bytes);
        bf.save_atomic(&paths.bitfield_path)?;

        let root_hex = hex::encode(root_bytes);
        self.record_import_index(filename, size_bytes, mtime_ns, &root_hex);
        let meta = BlobMeta {
            blake3_root: root_hex,
            size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
            num_groups: bf.num_groups as usize,
            verified_groups: bf.verified_count(),
            complete: bf.is_complete(),
        };
        Ok((root_bytes, meta))
    }

    /// Materializes a verified completed blob atomically to `dest` (e.g. `--downloads-dir/<name>.zim`).
    /// Prefers same-filesystem hard links (zero copy, zero double disk usage) and falls back to buffered copy on `EXDEV`.
    pub fn materialize_to_path(&self, root: &[u8; 32], dest: &Path) -> Result<()> {
        let report = self.verify_blob(root)?;
        if !report.verified {
            bail!(
                "cannot materialize unverified blob {} ({}/{})",
                report.blake3_root,
                report.verified_groups,
                report.num_groups
            );
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let paths = self.blob_paths(root);
        atomic_link_or_copy(&paths.data_path, dest)?;
        if let (Ok(meta), Some(fname)) = (fs::metadata(dest), dest.file_name().and_then(|s| s.to_str())) {
            self.record_import_index(fname, meta.len(), file_mtime_ns(&meta), &hex::encode(root));
        }
        Ok(())
    }

    /// Removes incomplete partial blobs older than `max_age` that are not in `active_roots`.
    /// Never removes complete verified blobs.
    pub fn gc_stale_partials(
        &self,
        max_age: std::time::Duration,
        active_roots: &std::collections::HashSet<[u8; 32]>,
    ) -> Result<(usize, u64)> {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return Ok((0, 0));
        };
        let now = std::time::SystemTime::now();
        let mut removed_count = 0usize;
        let mut freed_bytes = 0u64;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("bitfield") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(raw) = hex::decode(stem) else {
                continue;
            };
            let Ok(root): Result<[u8; 32], _> = raw.try_into() else {
                continue;
            };
            if active_roots.contains(&root) {
                continue;
            }
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let age = now.duration_since(modified).unwrap_or_default();
            if age < max_age {
                continue;
            }
            if let Ok(bf) = ChunkGroupBitfield::load(&path) {
                if bf.is_complete() {
                    continue;
                }
            } else {
                continue;
            }
            let bp = self.blob_paths(&root);
            for p in [&bp.data_path, &bp.outboard_path, &bp.bitfield_path] {
                if let Ok(m) = fs::metadata(p) {
                    freed_bytes = freed_bytes.saturating_add(m.len());
                }
                let _ = fs::remove_file(p);
            }
            removed_count += 1;
        }
        Ok((removed_count, freed_bytes))
    }

    /// Returns total disk bytes occupied by `.data` files in this store.
    pub fn total_data_bytes(&self) -> u64 {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return 0;
        };
        let mut total = 0u64;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("data") {
                if let Ok(md) = entry.metadata() {
                    total = total.saturating_add(md.len());
                }
            }
        }
        total
    }

    /// Initializes or resumes partial 3-file storage for an incoming archive.
    /// Never opens an already-complete blob for writing (preserving hard-linked inode immutability).
    pub fn init_partial(&self, root: &[u8; 32], size_bytes: u64) -> Result<BlobMeta> {
        let lock = self.root_lock(root);
        let _guard = lock.lock();
        self.init_partial_locked(root, size_bytes)
    }

    fn init_partial_locked(&self, root: &[u8; 32], size_bytes: u64) -> Result<BlobMeta> {
        if size_bytes > MAX_BLOB_SIZE_BYTES {
            bail!(
                "blob size {size_bytes} exceeds hard maximum {MAX_BLOB_SIZE_BYTES} bytes"
            );
        }
        let paths = self.blob_paths(root);
        if paths.bitfield_path.is_file() && paths.data_path.is_file() && paths.outboard_path.is_file() {
            if let Ok(existing) = ChunkGroupBitfield::load(&paths.bitfield_path) {
                if existing.size_bytes == size_bytes && existing.is_complete() {
                    return Ok(BlobMeta {
                        blake3_root: hex::encode(root),
                        size_bytes,
                        chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
                        num_groups: existing.num_groups as usize,
                        verified_groups: existing.verified_count(),
                        complete: true,
                    });
                }
            }
        }
        let data_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&paths.data_path)?;
        if data_file.metadata()?.len() < size_bytes {
            data_file.set_len(size_bytes)?;
        }
        let tree = BaoTree::new(size_bytes, BAO_BLOCK_SIZE);
        let ob_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&paths.outboard_path)?;
        if ob_file.metadata()?.len() < tree.outboard_size() {
            ob_file.set_len(tree.outboard_size())?;
        }

        let bf = if paths.bitfield_path.is_file() {
            let existing = ChunkGroupBitfield::load(&paths.bitfield_path)?;
            if existing.size_bytes == size_bytes {
                existing
            } else {
                let fresh = ChunkGroupBitfield::empty(size_bytes);
                fresh.save_atomic(&paths.bitfield_path)?;
                fresh
            }
        } else {
            let fresh = ChunkGroupBitfield::empty(size_bytes);
            fresh.save_atomic(&paths.bitfield_path)?;
            fresh
        };

        Ok(BlobMeta {
            blake3_root: hex::encode(root),
            size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
            num_groups: bf.num_groups as usize,
            verified_groups: bf.verified_count(),
            complete: bf.is_complete(),
        })
    }

    pub fn load_bitfield(&self, root: &[u8; 32]) -> Result<ChunkGroupBitfield> {
        let paths = self.blob_paths(root);
        ChunkGroupBitfield::load(&paths.bitfield_path)
    }

    pub fn meta(&self, root: &[u8; 32]) -> Result<BlobMeta> {
        let bf = self.load_bitfield(root)?;
        Ok(BlobMeta {
            blake3_root: hex::encode(root),
            size_bytes: bf.size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
            num_groups: bf.num_groups as usize,
            verified_groups: bf.verified_count(),
            complete: bf.is_complete(),
        })
    }

    /// Encodes a BAO-verified stream for byte range `[offset, offset + len)` aligned to `16 KiB` chunk groups.
    pub fn encode_bao_range(&self, root: &[u8; 32], offset: u64, len: u64) -> Result<Vec<u8>> {
        let bf = self.load_bitfield(root)?;
        if bf.size_bytes == 0 {
            return Ok(Vec::new());
        }
        if offset >= bf.size_bytes {
            bail!("offset {offset} >= size {}", bf.size_bytes);
        }
        let clamped_len = len.min(bf.size_bytes - offset);
        if !bf.is_byte_range_verified(offset, clamped_len) {
            bail!("requested range [{offset}, {}) not yet verified locally", offset + clamped_len);
        }

        let paths = self.blob_paths(root);
        let data_file = File::open(&paths.data_path)?;
        let ob = PreOrderFileOutboard::open(
            &paths.outboard_path,
            blake3::Hash::from(*root),
            bf.size_bytes,
            false,
        )?;
        let chunk_ranges = byte_range_to_chunk_group_ranges(offset, clamped_len, bf.size_bytes);
        let mut encoded = Vec::new();
        encode_ranges_validated(&data_file, &ob, &chunk_ranges, &mut encoded)
            .context("encoding BAO range")?;
        Ok(encoded)
    }

    /// Verifies an incoming BAO-encoded byte range against `root`, writes `.data` + `.outboard`,
    /// and atomically updates `.bitfield` only after cryptographic verification succeeds.
    pub fn decode_and_verify_bao_range(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        offset: u64,
        len: u64,
        encoded: &[u8],
    ) -> Result<usize> {
        if size_bytes > MAX_BLOB_SIZE_BYTES {
            bail!(
                "blob size {size_bytes} exceeds hard maximum {MAX_BLOB_SIZE_BYTES} bytes"
            );
        }
        if encoded.len() > MAX_BAO_ENCODED_RANGE_BYTES {
            bail!(
                "BAO encoded payload length {} exceeds hard maximum {MAX_BAO_ENCODED_RANGE_BYTES} bytes",
                encoded.len()
            );
        }
        let lock = self.root_lock(root);
        let _guard = lock.lock();
        let existing_paths = self.blob_paths(root);
        if existing_paths.bitfield_path.is_file() {
            if let Ok(existing_bf) = ChunkGroupBitfield::load(&existing_paths.bitfield_path) {
                if existing_bf.size_bytes != size_bytes {
                    bail!(
                        "peer total_size mismatch for {}: existing {} bytes, received {} bytes",
                        hex::encode(root),
                        existing_bf.size_bytes,
                        size_bytes
                    );
                }
            }
        }
        let _ = self.init_partial_locked(root, size_bytes)?;
        if size_bytes == 0 || len == 0 {
            return Ok(0);
        }
        if offset >= size_bytes {
            bail!("offset {offset} >= size {size_bytes}");
        }
        let clamped_len = len.min(size_bytes - offset);
        let paths = self.blob_paths(root);
        let mut data_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&paths.data_path)?;
        let mut ob = PreOrderFileOutboard::open(
            &paths.outboard_path,
            blake3::Hash::from(*root),
            size_bytes,
            true,
        )?;
        let chunk_ranges = byte_range_to_chunk_group_ranges(offset, clamped_len, size_bytes);
        decode_ranges(io::Cursor::new(encoded), &chunk_ranges, &mut data_file, &mut ob)
            .context("BAO verification failed")?;
        data_file.sync_data()?;
        ob.sync()?;

        let mut bf = self.load_bitfield(root)?;
        let end = offset + clamped_len;
        let first_group = (offset / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        let last_group = ((end - 1) / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        let mut newly_verified = 0usize;
        for g in first_group..=last_group {
            if !bf.get(g) {
                bf.set(g, true);
                newly_verified += 1;
            }
        }
        bf.save_atomic(&paths.bitfield_path)?;
        Ok(newly_verified)
    }

    /// Installs a pre-order BAO `.outboard` file fetched from R2 / Archive.org (`~0.39%` size overhead)
    /// after checking its exact length against `BaoTree::outboard_size()`.
    pub fn install_outboard_bytes(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        outboard_bytes: &[u8],
    ) -> Result<()> {
        let lock = self.root_lock(root);
        let _guard = lock.lock();
        let _ = self.init_partial_locked(root, size_bytes)?;
        let tree = BaoTree::new(size_bytes, BAO_BLOCK_SIZE);
        let expected_len = tree.outboard_size() as usize;
        if outboard_bytes.len() != expected_len {
            bail!(
                "outboard size mismatch: got {} bytes, expected {} bytes for blob size {}",
                outboard_bytes.len(),
                expected_len,
                size_bytes
            );
        }
        let paths = self.blob_paths(root);
        let tmp = paths
            .outboard_path
            .with_extension(format!("outboard.tmp.{}", unique_tmp_suffix()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(outboard_bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &paths.outboard_path)?;
        Ok(())
    }

    /// Verifies raw HTTP `206` plaintext bytes for `[offset, offset + raw_bytes.len())` (aligned to
    /// `16 KiB` BAO chunk groups) against the locally installed `<root>.outboard` and `root`,
    /// committing verified bytes into `<root>.data` and updating `<root>.bitfield` atomically.
    pub fn write_raw_range_verified_against_outboard(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        offset: u64,
        raw_bytes: &[u8],
    ) -> Result<usize> {
        let _ = self.init_partial(root, size_bytes)?;
        if size_bytes == 0 || raw_bytes.is_empty() {
            return Ok(0);
        }
        if offset % (BAO_CHUNK_GROUP_BYTES as u64) != 0 {
            bail!("raw HTTP range offset {offset} must be 16 KiB-aligned");
        }
        let end = offset
            .checked_add(raw_bytes.len() as u64)
            .context("offset + len overflow")?;
        if end > size_bytes {
            bail!("raw HTTP range [{offset}, {end}) exceeds size {size_bytes}");
        }
        if end < size_bytes && raw_bytes.len() % BAO_CHUNK_GROUP_BYTES != 0 {
            bail!("non-final raw HTTP range length {} must be 16 KiB-aligned", raw_bytes.len());
        }

        let paths = self.blob_paths(root);
        let ob = PreOrderFileOutboard::open(
            &paths.outboard_path,
            blake3::Hash::from(*root),
            size_bytes,
            false,
        )?;

        // Build a lightweight ReadAt view over raw_bytes anchored at `offset`, encode the BAO proof
        // stream against the installed outboard, and decode+verify it cryptographically against `root`.
        struct OffsetSliceReader<'a> {
            base: u64,
            data: &'a [u8],
        }
        impl ReadAt for OffsetSliceReader<'_> {
            fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
                if pos < self.base {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read before slice base",
                    ));
                }
                let rel = (pos - self.base) as usize;
                if rel >= self.data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(self.data.len() - rel);
                buf[..n].copy_from_slice(&self.data[rel..rel + n]);
                Ok(n)
            }
        }

        let slice_reader = OffsetSliceReader {
            base: offset,
            data: raw_bytes,
        };
        let chunk_ranges =
            byte_range_to_chunk_group_ranges(offset, raw_bytes.len() as u64, size_bytes);
        let mut encoded = Vec::new();
        encode_ranges_validated(&slice_reader, &ob, &chunk_ranges, &mut encoded)
            .context("outboard verification failed for raw HTTP 206 range")?;

        // Now verify the encoded stream directly against `root` and write into `.data` + `.bitfield`.
        self.decode_and_verify_bao_range(root, size_bytes, offset, raw_bytes.len() as u64, &encoded)
    }

    /// Fallback writer when a remote HTTP tier (e.g., legacy Archive.org item) returns `404` for
    /// `.outboard`. Writes raw plaintext bytes to `<root>.data` WITHOUT flipping `.bitfield` bits;
    /// caller MUST invoke [`Self::finalize_and_verify_raw`] once all bytes are fetched.
    pub fn write_raw_range_unverified(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        offset: u64,
        raw_bytes: &[u8],
    ) -> Result<()> {
        self.write_raw_range_unverified_nosync(root, size_bytes, offset, raw_bytes)?;
        let paths = self.blob_paths(root);
        let f = OpenOptions::new().read(true).write(true).open(&paths.data_path)?;
        f.sync_data()?;
        Ok(())
    }

    /// Batched WebSeed helper: verifies raw HTTP `206` plaintext bytes against the installed
    /// `<root>.outboard` and `root`, writing verified plaintext into `<root>.data` **without**
    /// calling `sync_data()` or rewriting `.bitfield` on every batch. Caller MUST call
    /// [`Self::flush_raw_range_commit`] once per completed HTTP Range (or partial resume point).
    pub fn write_raw_range_verified_nosync(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        offset: u64,
        raw_bytes: &[u8],
    ) -> Result<usize> {
        let _ = self.init_partial(root, size_bytes)?;
        if size_bytes == 0 || raw_bytes.is_empty() {
            return Ok(0);
        }
        if offset % (BAO_CHUNK_GROUP_BYTES as u64) != 0 {
            bail!("raw HTTP range offset {offset} must be 16 KiB-aligned");
        }
        let end = offset
            .checked_add(raw_bytes.len() as u64)
            .context("offset + len overflow")?;
        if end > size_bytes {
            bail!("raw HTTP range [{offset}, {end}) exceeds size {size_bytes}");
        }
        if end < size_bytes && raw_bytes.len() % BAO_CHUNK_GROUP_BYTES != 0 {
            bail!(
                "non-final raw HTTP range length {} must be 16 KiB-aligned",
                raw_bytes.len()
            );
        }

        let paths = self.blob_paths(root);
        let ob = PreOrderFileOutboard::open(
            &paths.outboard_path,
            blake3::Hash::from(*root),
            size_bytes,
            false,
        )?;
        let slice_reader = OffsetSliceReader {
            base: offset,
            data: raw_bytes,
        };
        let chunk_ranges =
            byte_range_to_chunk_group_ranges(offset, raw_bytes.len() as u64, size_bytes);
        let mut encoded = Vec::new();
        encode_ranges_validated(&slice_reader, &ob, &chunk_ranges, &mut encoded)
            .context("outboard verification failed for raw HTTP 206 range")?;
        drop(ob);

        let mut data_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&paths.data_path)?;
        let mut noop_ob = NoopOutboardMut {
            root: blake3::Hash::from(*root),
            tree: BaoTree::new(size_bytes, BAO_BLOCK_SIZE),
        };
        decode_ranges(io::Cursor::new(&encoded), &chunk_ranges, &mut data_file, &mut noop_ob)
            .context("BAO verification failed")?;

        let first_group = (offset / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        let last_group = ((end - 1) / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        Ok(last_group - first_group + 1)
    }

    /// Batched WebSeed fallback writer (no `.outboard`): writes plaintext bytes into `<root>.data`
    /// at `offset` **without** calling `sync_data()`. Caller MUST invoke
    /// [`Self::flush_raw_range_commit`] after the Range and [`Self::finalize_and_verify_raw`]
    /// once all bytes are fetched.
    pub fn write_raw_range_unverified_nosync(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        offset: u64,
        raw_bytes: &[u8],
    ) -> Result<()> {
        let _ = self.init_partial(root, size_bytes)?;
        if raw_bytes.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(raw_bytes.len() as u64)
            .context("offset + len overflow")?;
        if end > size_bytes {
            bail!("raw range [{offset}, {end}) exceeds size {size_bytes}");
        }
        let paths = self.blob_paths(root);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&paths.data_path)?;
        f.write_all_at(offset, raw_bytes)?;
        Ok(())
    }

    /// Flushes `<root>.data` with a single `sync_data()` call and, when `verified_range` is
    /// `Some((start_off, len))`, flips all covered `16 KiB` groups in `.bitfield` and saves it
    /// atomically once. Returns the count of newly marked groups.
    pub fn flush_raw_range_commit(
        &self,
        root: &[u8; 32],
        size_bytes: u64,
        verified_range: Option<(u64, u64)>,
    ) -> Result<usize> {
        if size_bytes == 0 {
            return Ok(0);
        }
        let paths = self.blob_paths(root);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&paths.data_path)?;
        f.sync_data()?;
        drop(f);

        let Some((start_off, len)) = verified_range else {
            return Ok(0);
        };
        if len == 0 || start_off >= size_bytes {
            return Ok(0);
        }
        let end = start_off.saturating_add(len).min(size_bytes);
        let lock = self.root_lock(root);
        let _guard = lock.lock();
        let mut bf = self.load_bitfield(root)?;
        let first_group = (start_off / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        let last_group = ((end - 1) / BAO_CHUNK_GROUP_BYTES as u64) as usize;
        let mut newly_verified = 0usize;
        for g in first_group..=last_group {
            if !bf.get(g) {
                bf.set(g, true);
                newly_verified += 1;
            }
        }
        bf.save_atomic(&paths.bitfield_path)?;
        Ok(newly_verified)
    }

    /// Computes full BLAKE3 root + pre-order BAO `.outboard` over `<root>.data` after an
    /// unverified raw HTTP pull, rejecting tampered bytes before marking `.bitfield` complete.
    pub fn finalize_and_verify_raw(&self, root: &[u8; 32], size_bytes: u64) -> Result<BlobMeta> {
        let lock = self.root_lock(root);
        let _guard = lock.lock();
        let paths = self.blob_paths(root);
        let meta_fs = fs::metadata(&paths.data_path)
            .with_context(|| format!("missing raw data file {}", paths.data_path.display()))?;
        if meta_fs.len() != size_bytes {
            bail!(
                "raw data size mismatch: got {} bytes, expected {}",
                meta_fs.len(),
                size_bytes
            );
        }
        let mut reader = File::open(&paths.data_path)?;
        let tmp_ob_path = paths
            .outboard_path
            .with_extension(format!("outboard.tmp.{}", unique_tmp_suffix()));
        let mut tmp_ob = PreOrderFileOutboard::open(
            &tmp_ob_path,
            blake3::Hash::from(*root),
            size_bytes,
            true,
        )?;
        let computed_root = build_outboard(&mut reader, tmp_ob.tree, &mut tmp_ob)
            .context("building BAO outboard during raw finalize")?;
        tmp_ob.sync()?;
        drop(tmp_ob);
        if computed_root.as_bytes() != root {
            let _ = fs::remove_file(&tmp_ob_path);
            bail!(
                "raw HTTP finalize BLAKE3 root mismatch: expected {}, got {}",
                hex::encode(root),
                computed_root.to_hex()
            );
        }
        fs::rename(&tmp_ob_path, &paths.outboard_path)?;
        let bf = ChunkGroupBitfield::complete(size_bytes);
        bf.save_atomic(&paths.bitfield_path)?;
        Ok(BlobMeta {
            blake3_root: hex::encode(root),
            size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
            num_groups: bf.num_groups as usize,
            verified_groups: bf.verified_count(),
            complete: true,
        })
    }

    /// Reads verified plaintext bytes `[offset, offset + len)` from `<root>.data`.
    pub fn read_verified_range(&self, root: &[u8; 32], offset: u64, len: usize) -> Result<Vec<u8>> {
        let bf = self.load_bitfield(root)?;
        if bf.size_bytes == 0 && offset == 0 && len == 0 {
            return Ok(Vec::new());
        }
        if offset >= bf.size_bytes {
            bail!("offset {offset} >= size {}", bf.size_bytes);
        }
        let clamped = (len as u64).min(bf.size_bytes - offset) as usize;
        if !bf.is_byte_range_verified(offset, clamped as u64) {
            bail!("range [{offset}, {}) is incomplete/unverified", offset + clamped as u64);
        }
        let paths = self.blob_paths(root);
        let f = File::open(&paths.data_path)?;
        let mut buf = vec![0u8; clamped];
        f.read_exact_at(offset, &mut buf)?;
        Ok(buf)
    }

    /// Re-verifies the entire `.data` file against `.outboard` and `root` to detect disk corruption.
    pub fn verify_blob(&self, root: &[u8; 32]) -> Result<VerificationReport> {
        let bf = self.load_bitfield(root)?;
        let paths = self.blob_paths(root);
        if !paths.data_path.is_file() {
            return Ok(VerificationReport {
                blake3_root: hex::encode(root),
                verified: false,
                size_bytes: bf.size_bytes,
                chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
                num_groups: bf.num_groups as usize,
                verified_groups: bf.verified_count(),
            });
        }
        let mut f = File::open(&paths.data_path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = *hasher.finalize().as_bytes();
        let verified = actual == *root && bf.is_complete();
        Ok(VerificationReport {
            blake3_root: hex::encode(root),
            verified,
            size_bytes: bf.size_bytes,
            chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
            num_groups: bf.num_groups as usize,
            verified_groups: bf.verified_count(),
        })
    }

    pub fn list_blobs(&self) -> Result<Vec<BlobMeta>> {
        let mut metas = Vec::new();
        if !self.root_dir.is_dir() {
            return Ok(metas);
        }
        for entry in fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("bitfield") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(raw) = hex::decode(stem) {
                        if raw.len() == 32 {
                            let mut root = [0u8; 32];
                            root.copy_from_slice(&raw);
                            if let Ok(m) = self.meta(&root) {
                                metas.push(m);
                            }
                        }
                    }
                }
            }
        }
        metas.sort_by(|a, b| a.blake3_root.cmp(&b.blake3_root));
        Ok(metas)
    }
}

/// Converts a byte range `[offset, offset + len)` into chunk ranges aligned to `16 KiB` chunk groups.
pub fn byte_range_to_chunk_group_ranges(offset: u64, len: u64, size_bytes: u64) -> ChunkRanges {
    if len == 0 || size_bytes == 0 {
        return ChunkRanges::empty();
    }
    let end = offset.saturating_add(len).min(size_bytes);
    let group_start_byte = (offset / BAO_CHUNK_GROUP_BYTES as u64) * BAO_CHUNK_GROUP_BYTES as u64;
    let group_end_byte = end.div_ceil(BAO_CHUNK_GROUP_BYTES as u64) * BAO_CHUNK_GROUP_BYTES as u64;
    let aligned_end = group_end_byte.min(size_bytes.max(group_end_byte));
    let br = ByteRanges::from(group_start_byte..aligned_end);
    let mut cr = round_up_to_chunks(&br);
    // Ensure we request at least the group start/end chunks cleanly aligned to 16-chunk groups.
    let start_chunk = ChunkNum::chunks(group_start_byte);
    let end_chunk = ChunkNum::chunks(end.min(size_bytes));
    if start_chunk < end_chunk {
        cr |= ChunkRanges::from(start_chunk..end_chunk);
    }
    cr
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", unique_tmp_suffix()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn three_file_out_of_order_bao_resume_and_corruption_reject() {
        let dir = TempDir::new().unwrap();
        let src_store = BlobStore::open(dir.path().join("src")).unwrap();
        let dst_store = BlobStore::open(dir.path().join("dst")).unwrap();

        // 100 KiB payload (> 6 BAO 16 KiB chunk groups)
        let mut payload = vec![0u8; 100 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 7) % 251) as u8;
        }

        let (root, meta) = src_store.import_bytes(&payload).unwrap();
        assert_eq!(meta.chunk_group_bytes, BAO_CHUNK_GROUP_BYTES);
        assert!(meta.complete);
        let paths = src_store.blob_paths(&root);
        assert!(paths.data_path.is_file());
        assert!(paths.outboard_path.is_file());
        assert!(paths.bitfield_path.is_file());

        // Write out of order: second half first, then first half.
        let total = payload.len() as u64;
        let mid = 48 * 1024u64; // aligned to 16 KiB
        let enc_second = src_store.encode_bao_range(&root, mid, total - mid).unwrap();
        dst_store
            .decode_and_verify_bao_range(&root, total, mid, total - mid, &enc_second)
            .unwrap();

        let partial = dst_store.meta(&root).unwrap();
        assert!(!partial.complete);
        assert!(partial.verified_groups > 0);
        // Simulate crash/reopen by reading bitfield back from disk.
        let resumed_bf = dst_store.load_bitfield(&root).unwrap();
        assert!(!resumed_bf.get(0));
        assert!(resumed_bf.get(3));

        // Tampered BAO payload MUST fail verification and MUST NOT mark group 0 valid.
        let mut tampered = src_store.encode_bao_range(&root, 0, mid).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(dst_store
            .decode_and_verify_bao_range(&root, total, 0, mid, &tampered)
            .is_err());
        assert!(!dst_store.load_bitfield(&root).unwrap().get(0));

        // Valid first half completes the blob.
        let enc_first = src_store.encode_bao_range(&root, 0, mid).unwrap();
        dst_store
            .decode_and_verify_bao_range(&root, total, 0, mid, &enc_first)
            .unwrap();

        let done = dst_store.meta(&root).unwrap();
        assert!(done.complete);
        let report = dst_store.verify_blob(&root).unwrap();
        assert!(report.verified);
        let read_back = dst_store.read_verified_range(&root, 1234, 4096).unwrap();
        assert_eq!(&read_back, &payload[1234..1234 + 4096]);
    }

    #[test]
    fn import_index_cache_skips_rehash_and_invalidates_on_change() {
        let dir = TempDir::new().unwrap();
        let store_dir = dir.path().join("blobs");
        let downloads = dir.path().join("downloads");
        fs::create_dir_all(&downloads).unwrap();

        let src_file = downloads.join("sample_pack.zim");
        let payload_v1 = vec![0x42u8; 40 * 1024];
        fs::write(&src_file, &payload_v1).unwrap();

        // First import populates import_index.json and cached_seeded_names().
        let store1 = BlobStore::open(&store_dir).unwrap();
        assert!(!store1.is_cached_in_import_index(&src_file));
        let (root1, meta1) = store1.import_file(&src_file).unwrap();
        assert!(meta1.complete);
        assert!(store_dir.join(IMPORT_INDEX_FILE).is_file());
        assert!(store1.is_cached_in_import_index(&src_file));

        // Reopen store: cache entry survives and cached_seeded_names() exposes it immediately.
        let store2 = BlobStore::open(&store_dir).unwrap();
        assert!(store2.is_cached_in_import_index(&src_file));
        let names = store2.cached_seeded_names();
        assert_eq!(names.get(&hex::encode(root1)), Some(&vec!["sample_pack.zim".to_string()]));
        let (root1_again, meta1_again) = store2.import_file(&src_file).unwrap();
        assert_eq!(root1_again, root1);
        assert_eq!(meta1_again.size_bytes, payload_v1.len() as u64);

        // Overwrite with different size/content -> cache invalidates cleanly and produces new root.
        let payload_v2 = vec![0x99u8; 48 * 1024];
        fs::write(&src_file, &payload_v2).unwrap();
        assert!(!store2.is_cached_in_import_index(&src_file));
        let (root2, meta2) = store2.import_file(&src_file).unwrap();
        assert_ne!(root2, root1);
        assert_eq!(meta2.size_bytes, payload_v2.len() as u64);

        // materialize_to_path records the destination filename in import_index.json.
        let dest = downloads.join("materialized_copy.zim");
        store2.materialize_to_path(&root2, &dest).unwrap();
        assert!(store2.is_cached_in_import_index(&dest));
        let names_after = store2.cached_seeded_names();
        let entry = names_after.get(&hex::encode(root2)).unwrap();
        assert!(entry.contains(&"materialized_copy.zim".to_string()));
    }

    #[test]
    fn up09_raw_http_range_verified_against_outboard_and_404_finalize_fallback() {
        let dir = TempDir::new().unwrap();
        let src_store = BlobStore::open(dir.path().join("src")).unwrap();
        let payload: Vec<u8> = (0..(80 * 1024)).map(|i| ((i * 31) & 0xFF) as u8).collect();
        let (root, meta) = src_store.import_bytes(&payload).unwrap();
        assert_eq!(meta.num_groups, 5);
        let ob_bytes = fs::read(src_store.blob_paths(&root).outboard_path).unwrap();

        // Path A: Install .outboard and verify raw 16 KiB-aligned HTTP 206 spans immediately.
        let dst_ob = BlobStore::open(dir.path().join("dst_ob")).unwrap();
        dst_ob
            .install_outboard_bytes(&root, payload.len() as u64, &ob_bytes)
            .unwrap();
        // Verify first two groups [0..32768).
        let n1 = dst_ob
            .write_raw_range_verified_against_outboard(
                &root,
                payload.len() as u64,
                0,
                &payload[0..32_768],
            )
            .unwrap();
        assert_eq!(n1, 2);

        // Corrupt 1 byte in group 2 -> MUST fail without flipping bit 2.
        let mut bad_g2 = payload[32_768..49_152].to_vec();
        bad_g2[123] ^= 0xFF;
        assert!(dst_ob
            .write_raw_range_verified_against_outboard(&root, payload.len() as u64, 32_768, &bad_g2)
            .is_err());
        assert!(!dst_ob.load_bitfield(&root).unwrap().get(2));

        // Good remaining groups [32768..end) succeed and complete blob.
        let n2 = dst_ob
            .write_raw_range_verified_against_outboard(
                &root,
                payload.len() as u64,
                32_768,
                &payload[32_768..],
            )
            .unwrap();
        assert_eq!(n2, 3);
        assert!(dst_ob.verify_blob(&root).unwrap().verified);

        // Path B (404 .outboard fallback): write_raw_range_unverified + finalize_and_verify_raw.
        let dst_fb = BlobStore::open(dir.path().join("dst_fb")).unwrap();
        dst_fb
            .write_raw_range_unverified(&root, payload.len() as u64, 0, &payload[..49_152])
            .unwrap();
        dst_fb
            .write_raw_range_unverified(&root, payload.len() as u64, 49_152, &payload[49_152..])
            .unwrap();
        let fin_meta = dst_fb
            .finalize_and_verify_raw(&root, payload.len() as u64)
            .unwrap();
        assert!(fin_meta.complete);
        assert!(dst_fb.verify_blob(&root).unwrap().verified);

        // Tampered raw finalize MUST fail.
        let dst_bad = BlobStore::open(dir.path().join("dst_bad")).unwrap();
        let mut bad_all = payload.clone();
        bad_all[40_000] ^= 0x01;
        dst_bad
            .write_raw_range_unverified(&root, bad_all.len() as u64, 0, &bad_all)
            .unwrap();
        assert!(dst_bad
            .finalize_and_verify_raw(&root, bad_all.len() as u64)
            .is_err());
    }

    #[test]
    fn import_and_materialize_use_hard_links_and_gc_cleans_only_stale_partials() {
        let dir = TempDir::new().unwrap();
        let src_dir = dir.path().join("src");
        let dst_dir = dir.path().join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let src_file = src_dir.join("sample.zim");
        let data = vec![0x42u8; 40_000];
        fs::write(&src_file, &data).unwrap();

        let (root, meta) = store.import_file(&src_file).unwrap();
        assert!(meta.complete);

        let dest_file = dst_dir.join("sample.zim");
        store.materialize_to_path(&root, &dest_file).unwrap();
        assert_eq!(fs::read(&dest_file).unwrap(), data);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let blob_ino = fs::metadata(store.blob_paths(&root).data_path).unwrap().ino();
            let src_ino = fs::metadata(&src_file).unwrap().ino();
            let dst_ino = fs::metadata(&dest_file).unwrap().ino();
            assert_eq!(src_ino, blob_ino, "import_file should hard-link on same FS");
            assert_eq!(dst_ino, blob_ino, "materialize_to_path should hard-link on same FS");
        }

        // Complete blob is untouched by init_partial.
        let re_meta = store.init_partial(&root, data.len() as u64).unwrap();
        assert!(re_meta.complete);

        // Create a stale incomplete partial blob and verify gc removes only the incomplete one.
        let stale_root = [0x99u8; 32];
        store.init_partial(&stale_root, 32_768).unwrap();
        let active_set = std::collections::HashSet::new();
        let (removed, freed) = store
            .gc_stale_partials(std::time::Duration::ZERO, &active_set)
            .unwrap();
        assert_eq!(removed, 1);
        assert!(freed >= 32_768);
        assert!(store.blob_paths(&root).data_path.is_file());
        assert!(!store.blob_paths(&stale_root).data_path.exists());
    }

    #[test]
    fn p0_rejects_oversized_total_size_payload_and_size_mismatch() {
        let tmp = TempDir::new().unwrap();
        let store = BlobStore::open(tmp.path()).unwrap();
        let root = [0x42u8; 32];

        // Oversized total_size rejected before file allocation or bitfield OOM
        assert!(store.init_partial(&root, MAX_BLOB_SIZE_BYTES + 1).is_err());
        assert!(store
            .decode_and_verify_bao_range(&root, MAX_BLOB_SIZE_BYTES + 1, 0, 16, &[0u8; 16])
            .is_err());

        // Oversized BAO encoded payload rejected cleanly
        let huge = vec![0u8; MAX_BAO_ENCODED_RANGE_BYTES + 1];
        assert!(store
            .decode_and_verify_bao_range(&root, 65_536, 0, 16_384, &huge)
            .is_err());

        // Existing partial blob rejects mismatched total_size from untrusted peer
        store.init_partial(&root, 32_768).unwrap();
        assert!(store
            .decode_and_verify_bao_range(&root, 65_536, 0, 16_384, &[0u8; 64])
            .is_err());
    }

    #[test]
    fn p2_concurrent_bao_decode_preserves_bitfield_without_temp_race() {
        let dir = TempDir::new().unwrap();
        let src_store = BlobStore::open(dir.path().join("src")).unwrap();
        // 8 chunk groups * 16 KiB = 128 KiB
        let payload: Vec<u8> = (0..(8 * 16_384)).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let (root, meta) = src_store.import_bytes(&payload).unwrap();
        assert_eq!(meta.num_groups, 8);

        // Pre-encode all 8 single-group BAO ranges on the seeder
        let mut encoded_groups = Vec::with_capacity(8);
        for g in 0..8u64 {
            let offset = g * 16_384;
            let enc = src_store.encode_bao_range(&root, offset, 16_384).unwrap();
            encoded_groups.push((offset, enc));
        }

        let dst_store = std::sync::Arc::new(BlobStore::open(dir.path().join("dst")).unwrap());
        let total_size = payload.len() as u64;

        // Decode all 8 groups concurrently across 8 OS threads targeting the same root
        let handles: Vec<_> = encoded_groups
            .into_iter()
            .map(|(offset, enc)| {
                let st = std::sync::Arc::clone(&dst_store);
                std::thread::spawn(move || {
                    st.decode_and_verify_bao_range(&root, total_size, offset, 16_384, &enc)
                })
            })
            .collect();

        for h in handles {
            let decoded_groups = h.join().expect("worker thread panicked").expect("BAO decode failed");
            assert_eq!(decoded_groups, 1);
        }

        let bf = dst_store.load_bitfield(&root).unwrap();
        assert!(bf.is_complete(), "bitfield lost concurrent updates: {}/{}", bf.verified_count(), bf.num_groups);
        assert!(dst_store.verify_blob(&root).unwrap().verified);
        assert_eq!(
            fs::read(dst_store.blob_paths(&root).data_path).unwrap(),
            payload
        );
    }

    #[test]
    fn batched_webseed_nosync_and_single_flush_verify_and_reject_tamper() {
        let dir = TempDir::new().unwrap();
        let src_store = BlobStore::open(dir.path().join("src")).unwrap();
        let src_file = dir.path().join("batched.zim");
        let payload: Vec<u8> = (0..(128 * 1024 + 321))
            .map(|i| ((i * 37 + 13) % 256) as u8)
            .collect();
        fs::write(&src_file, &payload).unwrap();
        let (root, _) = src_store.import_file(&src_file).unwrap();
        let ob_bytes = fs::read(src_store.blob_paths(&root).outboard_path).unwrap();

        // Verified batched path with single flush commit.
        let dst = BlobStore::open(dir.path().join("dst_batch")).unwrap();
        dst.install_outboard_bytes(&root, payload.len() as u64, &ob_bytes)
            .unwrap();
        let g1 = dst
            .write_raw_range_verified_nosync(&root, payload.len() as u64, 0, &payload[..65_536])
            .unwrap();
        let g2 = dst
            .write_raw_range_verified_nosync(&root, payload.len() as u64, 65_536, &payload[65_536..])
            .unwrap();
        assert_eq!(g1, 4);
        assert_eq!(g2, 5);
        // Before flush commit, bitfield is still empty.
        assert_eq!(dst.load_bitfield(&root).unwrap().verified_count(), 0);
        let committed = dst
            .flush_raw_range_commit(&root, payload.len() as u64, Some((0, payload.len() as u64)))
            .unwrap();
        assert_eq!(committed, 9);
        assert!(dst.verify_blob(&root).unwrap().verified);

        // Tampered byte must be rejected before commit.
        let mut tampered = payload[..65_536].to_vec();
        tampered[12_345] ^= 0x80;
        let dst_bad = BlobStore::open(dir.path().join("dst_batch_bad")).unwrap();
        dst_bad
            .install_outboard_bytes(&root, payload.len() as u64, &ob_bytes)
            .unwrap();
        assert!(dst_bad
            .write_raw_range_verified_nosync(&root, payload.len() as u64, 0, &tampered)
            .is_err());
        assert_eq!(dst_bad.load_bitfield(&root).unwrap().verified_count(), 0);

        // Unverified batched fallback path + single flush + finalize_and_verify_raw.
        let dst_raw = BlobStore::open(dir.path().join("dst_raw_batch")).unwrap();
        dst_raw
            .write_raw_range_unverified_nosync(&root, payload.len() as u64, 0, &payload[..65_536])
            .unwrap();
        dst_raw
            .write_raw_range_unverified_nosync(&root, payload.len() as u64, 65_536, &payload[65_536..])
            .unwrap();
        dst_raw
            .flush_raw_range_commit(&root, payload.len() as u64, None)
            .unwrap();
        let meta = dst_raw
            .finalize_and_verify_raw(&root, payload.len() as u64)
            .unwrap();
        assert!(meta.complete);
        assert!(dst_raw.verify_blob(&root).unwrap().verified);
    }
}
