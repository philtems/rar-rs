//! Multi-volume RAR5/RAR7 archive sets (`name.part1.rar`, `part2.rar`, ...).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::archive::Rar5Archive;
use crate::error::{RarError, Result};
use crate::extract::{extract_core, ExtractOptions, ExtractReport, ReadSeek};

/// One opened volume belonging to a multi-volume set.
#[derive(Debug)]
pub struct Volume {
    pub path: Option<PathBuf>,
    pub data: Vec<u8>,
    pub archive: Rar5Archive,
}

/// A complete set of RAR5 volumes (one or more), in extraction order.
#[derive(Debug)]
pub struct Rar5VolumeSet {
    pub volumes: Vec<Volume>,
}

impl Rar5VolumeSet {
    /// Parse a set from in-memory volume bytes (first volume first).
    pub fn from_bytes(volumes: Vec<Vec<u8>>, password: Option<&[u8]>) -> Result<Self> {
        if volumes.is_empty() {
            return Err(RarError::InvalidHeader("empty volume set"));
        }
        let mut out = Vec::with_capacity(volumes.len());
        for data in volumes {
            let archive = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
            out.push(Volume {
                path: None,
                data,
                archive,
            });
        }
        Ok(Self { volumes: out })
    }

    /// Open `path` and discover the sibling volumes of a `name.partN.rar` set.
    /// `password` is used both for encrypted headers (`-hp`) and later by
    /// [`ExtractOptions::password`] for encrypted file data.
    pub fn open_path<P: AsRef<Path>>(path: P, password: Option<&[u8]>) -> Result<Self> {
        let path = path.as_ref();
        // If recovery volumes (.rev) exist for this set, use them to reconstruct
        // missing or corrupt data volumes in memory. If the .rev files are
        // unusable but the requested volume exists, fall back to normal loading.
        let rev_set = match crate::recovery::load_rev_set(path) {
            Ok(set) => set,
            Err(e) => {
                if path.exists() {
                    None
                } else {
                    return Err(e);
                }
            }
        };
        if let Some(rev_set) = rev_set {
            let n = rev_set.data_count as usize;
            let mut existing: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
            for p in &rev_set.data_paths {
                match fs::read(p) {
                    Ok(data) => existing.push(Some(data)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => existing.push(None),
                    Err(e) => return Err(RarError::Io(e)),
                }
            }
            let reconstructed = rev_set.reconstruct_missing(&existing)?;
            let mut replacements: BTreeMap<usize, Vec<u8>> = reconstructed.into_iter().collect();
            let mut volumes = Vec::with_capacity(n);
            for (j, p) in rev_set.data_paths.iter().enumerate() {
                let data = if let Some(bytes) = replacements.remove(&j) {
                    bytes
                } else {
                    existing[j].take().ok_or_else(|| {
                        RarError::RecoveryFailed(format!("missing volume {}", j + 1))
                    })?
                };
                let archive = Rar5Archive::open_with_password(Cursor::new(data.as_slice()), password)?;
                volumes.push(Volume {
                    path: Some(p.clone()),
                    data,
                    archive,
                });
            }
            return Ok(Self { volumes });
        }
        let paths = discover_volume_paths(path)?;
        let mut volumes = Vec::with_capacity(paths.len());
        for p in paths {
            // Lecteur fichier paresseux : les en-têtes sont lus par seek sans
            // charger tout le volume en mémoire. `data` reste vide sauf pour
            // les volumes reconstruits en mémoire via les .rev.
            let file = File::open(&p)?;
            let archive = Rar5Archive::open_with_password(file, password)?;
            volumes.push(Volume {
                path: Some(p),
                data: Vec::new(),
                archive,
            });
        }
        Ok(Self { volumes })
    }

    /// Convenience alias with an explicit name.
    pub fn open_path_with_password<P: AsRef<Path>>(
        path: P,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        Self::open_path(path, password)
    }

    pub fn extract(&self, destination: &Path, options: &ExtractOptions) -> Result<ExtractReport> {
        enum VolumeReader<'a> {
            Mem(Cursor<&'a [u8]>),
            File(File),
        }
        impl Read for VolumeReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self {
                    VolumeReader::Mem(c) => c.read(buf),
                    VolumeReader::File(f) => f.read(buf),
                }
            }
        }
        impl Seek for VolumeReader<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                match self {
                    VolumeReader::Mem(c) => c.seek(pos),
                    VolumeReader::File(f) => f.seek(pos),
                }
            }
        }
        let mut readers: Vec<VolumeReader<'_>> = Vec::with_capacity(self.volumes.len());
        for v in &self.volumes {
            if !v.data.is_empty() || v.path.is_none() {
                readers.push(VolumeReader::Mem(Cursor::new(v.data.as_slice())));
            } else {
                let p = v.path.as_ref().unwrap();
                readers.push(VolumeReader::File(File::open(p)?));
            }
        }
        let mut refs: Vec<&mut dyn ReadSeek> = readers
            .iter_mut()
            .map(|r| r as &mut dyn ReadSeek)
            .collect();
        let archives: Vec<&Rar5Archive> = self.volumes.iter().map(|v| &v.archive).collect();
        extract_core(&mut refs, &archives, destination, options)
    }
}

/// Expand a `...partN.rar` path into all sibling volumes present in the
/// directory (contiguous numbers starting at 1 when `part1.rar` exists, else at
/// the requested number). Non-matching paths return just that path.
pub fn discover_volume_paths(path: &Path) -> Result<Vec<PathBuf>> {
    let Some(name_os) = path.file_name() else {
        return Ok(vec![path.to_path_buf()]);
    };
    let name = name_os.to_string_lossy().into_owned();
    let lower = name.to_ascii_lowercase();
    let Some(dot_pos) = lower.strip_suffix(".rar").map(|s| s.len()) else {
        return Ok(vec![path.to_path_buf()]);
    };
    let Some(part_pos) = lower[..dot_pos].rfind("part") else {
        return Ok(vec![path.to_path_buf()]);
    };
    let digits = &lower[part_pos + 4..dot_pos];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(vec![path.to_path_buf()]);
    }
    let prefix = &name[..part_pos + 4];
    let ext = &name[dot_pos..];
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut found: BTreeMap<u64, PathBuf> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname.len() <= prefix.len() + ext.len() {
                continue;
            }
            if !fname.starts_with(prefix) || !fname.ends_with(ext) {
                continue;
            }
            let num_part = &fname[prefix.len()..fname.len() - ext.len()];
            if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(n) = num_part.parse::<u64>() {
                if n > 0 {
                    found.insert(n, ent.path());
                }
            }
        }
    }
    if found.is_empty() {
        return Ok(vec![path.to_path_buf()]);
    }
    let given = digits.parse::<u64>().unwrap_or(1).max(1);
    let start = if found.contains_key(&1) { 1 } else { given };
    let max_n = *found.keys().next_back().unwrap();
    let mut out = Vec::new();
    for n in start..=max_n {
        match found.get(&n) {
            Some(p) => out.push(p.clone()),
            None => {
                return Err(RarError::Truncated("missing volume in set"));
            }
        }
    }
    if out.is_empty() {
        Ok(vec![path.to_path_buf()])
    } else {
        Ok(out)
    }
}
