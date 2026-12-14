use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const MAX_PEM_BYTES: u64 = 64 * 1024;
pub const MAX_HEX_TEXT_BYTES: u64 = 256 * 1024;

pub fn home_from_environment() -> Result<PathBuf, String> {
    if let Some(value) = env::var_os("DADE_HOME") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let base = env::var_os("LOCALAPPDATA")
            .ok_or_else(|| "DADE_HOME is not set and LOCALAPPDATA is unavailable".to_string())?;
        return Ok(PathBuf::from(base).join("DADE"));
    }

    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME")
            .ok_or_else(|| "DADE_HOME is not set and HOME is unavailable".to_string())?;
        return Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("DADE"));
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(base) = env::var_os("XDG_DATA_HOME") {
            if !base.is_empty() {
                return Ok(PathBuf::from(base).join("dade"));
            }
        }
        let home = env::var_os("HOME")
            .ok_or_else(|| "DADE_HOME is not set and HOME is unavailable".to_string())?;
        Ok(PathBuf::from(home).join(".local").join("share").join("dade"))
    }
}

pub fn asset_root(home: &Path, asset_id: &str) -> PathBuf {
    home.join("assets").join(asset_id)
}

pub fn issuer_root(home: &Path, issuer_id: &[u8; 16]) -> PathBuf {
    home.join("trust").join("issuers").join(hex::encode(issuer_id))
}

pub fn owner_root(home: &Path, owner_id: &[u8; 16]) -> PathBuf {
    home.join("owners").join(hex::encode(owner_id))
}

pub fn device_key_path(home: &Path, device_id: &[u8; 16]) -> PathBuf {
    home.join("devices").join(format!("{}.pem", hex::encode(device_id)))
}

pub fn device_signer_path(home: &Path, device_id: &[u8; 16]) -> PathBuf {
    home.join("devices").join(format!("{}.signer", hex::encode(device_id)))
}

pub fn issuer_sequence_path(home: &Path, issuer_id: &[u8; 16]) -> PathBuf {
    home.join("state")
        .join("issuers")
        .join(format!("{}.seq", hex::encode(issuer_id)))
}

pub fn owner_sequence_path(home: &Path, owner_id: &[u8; 16]) -> PathBuf {
    home.join("state")
        .join("owners")
        .join(format!("{}.seq", hex::encode(owner_id)))
}

pub fn read_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path)
        .map_err(|error| format!("could not open {}: {error}", path.display()))?;
    let metadata = file.metadata()
        .map_err(|error| format!("could not inspect {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    if metadata.len() > max_bytes {
        return Err(format!("{} is too large", path.display()));
    }
    let mut output = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut output)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if output.len() as u64 > max_bytes {
        return Err(format!("{} is too large", path.display()));
    }
    Ok(output)
}

pub fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    read_bytes(path, MAX_PEM_BYTES)
}

pub fn read_hex(path: &Path) -> Result<Vec<u8>, String> {
    let raw = read_bytes(path, MAX_HEX_TEXT_BYTES)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| format!("{} is not UTF-8 hex text", path.display()))?;
    let compact: String = text.chars().filter(|value| !value.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    hex::decode(&compact).map_err(|_| format!("{} contains invalid hex", path.display()))
}

pub fn read_fixed_hex<const N: usize>(path: &Path) -> Result<[u8; N], String> {
    let value = read_hex(path)?;
    value
        .try_into()
        .map_err(|_| format!("{} must contain exactly {N} bytes", path.display()))
}

pub fn read_optional_hex(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() {
                return Err(format!("{} is not a file", path.display()));
            }
            read_hex(path).map(Some)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("could not inspect {}: {error}", path.display())),
    }
}

pub fn read_sequence(path: &Path) -> Result<Option<u64>, String> {
    let raw = match fs::File::open(path) {
        Ok(file) => {
            let mut value = String::new();
            file.take(65).read_to_string(&mut value).map_err(|e| format!("invalid trust sequence: {e}"))?;
            if value.len() > 64 { return Err("trust sequence exceeds size limit".into()); }
            value
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("could not read {}: {error}", path.display())),
    };
    let value = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{} contains an invalid trust sequence", path.display()))?;
    Ok(Some(value))
}

pub fn remember_sequence(path: &Path, sequence: u64) -> Result<(), String> {
    let parent=path.parent().ok_or_else(|| format!("{} has no parent directory",path.display()))?;
    fs::create_dir_all(parent).map_err(|e|format!("could not create {}: {e}",parent.display()))?;
    // A distinct lock for each sequence, shared across threads and processes.
    // Never unlink the lock while another verifier might hold it.
    let lock_path=path.with_extension("seq.lock");
    let lock=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&lock_path)
        .map_err(|e|format!("could not open sequence lock: {e}"))?;
    lock.lock().map_err(|e|format!("could not lock sequence: {e}"))?;
    if read_sequence(path)?.is_some_and(|current|current>=sequence){return Ok(());}
    atomic_write(path, format!("{sequence}\n").as_bytes())
}

#[cfg(test)]
mod sequence_tests {
    use super::*;
    #[test]
    fn concurrent_sequence_writers_never_rollback_or_share_temporary_files() {
        use rand_core::{OsRng,RngCore};
        let mut nonce=[0u8;16];OsRng.fill_bytes(&mut nonce);
        let root=std::env::temp_dir().join(format!("dade-seq-{}",hex::encode(nonce)));
        let path=root.join("issuer.seq");
        let threads:Vec<_>=(1..=24).map(|n|{let p=path.clone();std::thread::spawn(move||remember_sequence(&p,n).unwrap())}).collect();
        for thread in threads{thread.join().unwrap();}
        assert_eq!(read_sequence(&path).unwrap(),Some(24));
        remember_sequence(&path,1).unwrap();
        assert_eq!(read_sequence(&path).unwrap(),Some(24));
        fs::remove_dir_all(root).unwrap();
    }
}

fn snapshot_archive_path(sequence_path: &Path, digest: &[u8; 32]) -> PathBuf {
    sequence_path.with_extension("snapshots").join(hex::encode(digest))
}

pub fn read_snapshot_archive(sequence_path: &Path, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
    read_bytes(&snapshot_archive_path(sequence_path, digest), 65536)
}

/// Install an authenticated snapshot before the protected high-water mark is advanced.
/// The caller serializes updates and verifies the payload digest when reading it.
pub fn remember_snapshot(sequence_path: &Path, digest: &[u8; 32], raw: &[u8]) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 65536 {
        return Err("invalid snapshot archive size".into());
    }
    let path = snapshot_archive_path(sequence_path, digest);
    if read_bytes(&path, 65536).is_ok_and(|old| old == raw) { return Ok(()); }
    atomic_write(&path, raw)
}

#[cfg(test)]
mod snapshot_archive_tests {
    use super::*;
    use rand_core::{OsRng, RngCore};

    #[test]
    fn archive_is_digest_scoped_and_bounded() {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let home = std::env::temp_dir().join(format!("dade-archive-{}", hex::encode(nonce)));
        let path = home.join("owner.seq");
        let digest = [1u8; 32];
        assert!(read_snapshot_archive(&path, &digest).is_err());
        remember_snapshot(&path, &digest, b"first").unwrap();
        assert_eq!(read_snapshot_archive(&path, &digest).unwrap(), b"first");
        assert!(read_snapshot_archive(&path, &[2;32]).is_err());
        remember_snapshot(&path, &digest, b"replacement").unwrap();
        assert_eq!(read_snapshot_archive(&path, &digest).unwrap(), b"replacement");
        assert!(remember_snapshot(&path, &digest, &vec![0;65537]).is_err());
        fs::remove_dir_all(home).unwrap();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublicationStage {
    Created,
    Written,
    FileSynced,
    Renamed,
    DirectorySynced,
}

/// One publication primitive for sequence, archive and desktop credential files.
/// A normal return means the file has been flushed and atomically replaced.
/// Unix directory synchronization is performed where supported. Neither this nor
/// an OS credential-store write alone proves durability after hardware power loss.
pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    atomic_write_with_stage(path, data, |_| {})
}

fn atomic_write_with_stage(
    path: &Path, data: &[u8], mut stage: impl FnMut(PublicationStage),
) -> Result<(), String> {
    use rand_core::{OsRng, RngCore};
    let parent = path.parent().ok_or("missing publication parent")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let temporary = parent.join(format!(".dade-{}.tmp", hex::encode(nonce)));
    let result = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new().write(true).create_new(true)
            .open(&temporary).map_err(|e| e.to_string())?;
        stage(PublicationStage::Created);
        file.write_all(data).map_err(|e| e.to_string())?;
        stage(PublicationStage::Written);
        file.sync_all().map_err(|e| e.to_string())?;
        stage(PublicationStage::FileSynced);
        drop(file);
        fs::rename(&temporary, path).map_err(|e| e.to_string())?;
        stage(PublicationStage::Renamed);
        #[cfg(unix)]
        {
            fs::File::open(parent).and_then(|file| file.sync_all()).map_err(|e| e.to_string())?;
            stage(PublicationStage::DirectorySynced);
        }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use rand_core::{OsRng, RngCore};
    use std::process::{Command, Stdio};

    fn home() -> PathBuf {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        std::env::temp_dir().join(format!("dade-publication-{}", hex::encode(nonce)))
    }

    #[test]
    fn process_death_worker() {
        let Some(path) = std::env::var_os("DADE_SYNTHETIC_PUBLICATION_PATH") else { return; };
        let path = PathBuf::from(path);
        let target = std::env::var("DADE_SYNTHETIC_PUBLICATION_STAGE").unwrap();
        if let Some(sequence) = target.strip_prefix("sequence:") {
            remember_sequence(&path, sequence.parse().unwrap()).unwrap();
            return;
        }
        atomic_write_with_stage(&path, b"42\n", |stage| {
            if format!("{stage:?}") == target {
                // Bypass Rust cleanup to model abrupt process termination.
                std::process::exit(77);
            }
        }).unwrap();
        panic!("requested crash stage was not reached");
    }

    fn worker(path: &Path, stage: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "store::publication_tests::process_death_worker", "--nocapture"])
            .env("DADE_SYNTHETIC_PUBLICATION_PATH", path)
            .env("DADE_SYNTHETIC_PUBLICATION_STAGE", stage)
            .stdout(Stdio::null()).stderr(Stdio::null());
        command
    }

    #[test]
    fn interrupted_publication_preserves_complete_old_or_new_value() {
        let root = home();
        let path = root.join("issuer.seq");
        for (stage, expected) in [("Created", 7), ("Written", 7), ("FileSynced", 7), ("Renamed", 42)] {
            atomic_write(&path, b"7\n").unwrap();
            let result = worker(&path, stage).status().unwrap();
            assert_eq!(result.code(), Some(77), "worker did not reach {stage}");
            assert_eq!(read_sequence(&path).unwrap(), Some(expected), "stage {stage}");
            remember_sequence(&path, 50).unwrap();
            assert_eq!(read_sequence(&path).unwrap(), Some(50));
        }
        #[cfg(unix)]
        {
            atomic_write(&path, b"7\n").unwrap();
            assert_eq!(worker(&path, "DirectorySynced").status().unwrap().code(), Some(77));
            assert_eq!(read_sequence(&path).unwrap(), Some(42));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn independent_processes_preserve_sequence_high_water() {
        let root = home();
        let path = root.join("owner.seq");
        let mut children = Vec::new();
        for n in (1..=12).rev() {
            children.push(worker(&path, &format!("sequence:{n}")).spawn().unwrap());
        }
        for mut child in children { assert!(child.wait().unwrap().success()); }
        assert_eq!(read_sequence(&path).unwrap(), Some(12));
        fs::remove_dir_all(root).unwrap();
    }
}
