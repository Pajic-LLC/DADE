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
    let raw = match fs::read_to_string(path) {
        Ok(value) => value,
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
    use rand_core::{OsRng, RngCore};
    let parent=path.parent().ok_or_else(|| format!("{} has no parent directory",path.display()))?;
    fs::create_dir_all(parent).map_err(|e|format!("could not create {}: {e}",parent.display()))?;
    // A distinct lock for each sequence, shared across threads and processes.
    // Never unlink the lock while another verifier might hold it.
    let lock_path=path.with_extension("seq.lock");
    let lock=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&lock_path)
        .map_err(|e|format!("could not open sequence lock: {e}"))?;
    lock.lock().map_err(|e|format!("could not lock sequence: {e}"))?;
    if read_sequence(path)?.is_some_and(|current|current>=sequence){return Ok(());}
    let mut nonce=[0u8;16];OsRng.fill_bytes(&mut nonce);
    let temporary=parent.join(format!(".seq-{}.tmp",hex::encode(nonce)));
    let result=(||{
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&temporary)
            .map_err(|e|format!("could not create {}: {e}",temporary.display()))?;
        writeln!(file,"{sequence}").and_then(|_|file.sync_all()).map_err(|e|format!("could not sync sequence: {e}"))?;
        drop(file);
        fs::rename(&temporary,path).map_err(|e|format!("could not install {}: {e}",path.display()))?;
        #[cfg(unix)]
        fs::File::open(parent).and_then(|d|d.sync_all()).map_err(|e|format!("could not sync sequence directory: {e}"))?;
        Ok(())
    })();
    if result.is_err(){let _=fs::remove_file(&temporary);}
    result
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
