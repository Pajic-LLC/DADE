//! OS credential-store high-water marks. This survives ordinary DADE-store
//! replacement; it is NOT a hardware monotonic counter and cannot resist an
//! administrator restoring or deleting all OS and application state.
use std::fs::{File, OpenOptions};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub sequence: u64,
    pub time: u64,
}

impl Mark {
    fn encode(self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[8..].copy_from_slice(&self.time.to_be_bytes());
        bytes
    }
    fn decode(bytes: &[u8]) -> Result<Self,String> {
        if bytes.len() != 16 { return Err("invalid protected state length".into()); }
        Ok(Self { sequence: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
                  time: u64::from_be_bytes(bytes[8..].try_into().unwrap()) })
    }
    pub fn combine(self, other: Self) -> Self {
        Self { sequence: self.sequence.max(other.sequence), time: self.time.max(other.time) }
    }
}

pub fn lock(home: &Path) -> Result<File,String> {
    // Serialize cooperating verifiers sharing the canonical per-user store.
    // The host must not allow alternate home paths for the same installation.
    std::fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(home.join(".retail-state.lock")).map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(file)
}

pub fn read(key: &str) -> Result<Option<Mark>,String> {
    platform_read(key)?.map(|raw| Mark::decode(&raw)).transpose()
}

pub fn advance(key: &str, mark: Mark) -> Result<(),String> {
    let next = match read(key)? {
        Some(old) => old.combine(mark),
        None => mark,
    };
    platform_write(key, &next.encode())
}

/// A snapshot high-water mark binds a sequence to the authenticated payload,
/// not its ECDSA signature (a valid payload may be signed more than once).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotMark {
    pub sequence: u64,
    pub digest: Option<[u8; 32]>,
}

impl SnapshotMark {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 16 && bytes.len() != 48 {
            return Err("invalid protected snapshot state length".into());
        }
        let mark = Mark::decode(&bytes[..16])?;
        if mark.time != 0 {
            return Err("invalid protected snapshot state domain".into());
        }
        let digest = if bytes.len() == 48 {
            Some(bytes[16..48].try_into().unwrap())
        } else {
            None // Legacy sequence-only state, upgraded on next valid snapshot.
        };
        Ok(Self { sequence: mark.sequence, digest })
    }

    fn encode(sequence: u64, digest: [u8; 32]) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        bytes[..16].copy_from_slice(&Mark { sequence, time: 0 }.encode());
        bytes[16..].copy_from_slice(&digest);
        bytes
    }

    fn permits(self, sequence: u64, digest: [u8; 32]) -> bool {
        sequence > self.sequence ||
            (sequence == self.sequence && self.digest.is_none_or(|old| old == digest))
    }
}

pub fn read_snapshot(key: &str) -> Result<Option<SnapshotMark>, String> {
    platform_read(key)?.map(|raw| SnapshotMark::decode(&raw)).transpose()
}

/// Caller must hold the canonical retail-state lock. A false result is a
/// rollback or equivocation; neither may overwrite the accepted state.
pub fn advance_snapshot(key: &str, sequence: u64, digest: [u8; 32]) -> Result<bool, String> {
    if let Some(old) = read_snapshot(key)? {
        if !old.permits(sequence, digest) { return Ok(false); }
        if old.sequence == sequence && old.digest == Some(digest) { return Ok(true); }
    }
    platform_write(key, &SnapshotMark::encode(sequence, digest))?;
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseMark {
    pub sequence: u64,
    pub time: u64,
    pub digest: Option<[u8; 32]>,
}

impl LeaseMark {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 16 && bytes.len() != 48 {
            return Err("invalid protected lease state length".into());
        }
        let mark = Mark::decode(&bytes[..16])?;
        Ok(Self { sequence: mark.sequence, time: mark.time,
            digest: if bytes.len() == 48 { Some(bytes[16..].try_into().unwrap()) } else { None } })
    }

    pub fn permits(self, sequence: u64, time: u64, digest: [u8; 32]) -> bool {
        time >= self.time && (sequence > self.sequence ||
            (sequence == self.sequence && self.digest.is_none_or(|old| old == digest)))
    }

    fn encode(sequence: u64, time: u64, digest: [u8; 32]) -> [u8; 48] {
        let mut raw = [0u8; 48];
        raw[..16].copy_from_slice(&Mark { sequence, time }.encode());
        raw[16..].copy_from_slice(&digest);
        raw
    }
}

pub fn read_lease(key: &str) -> Result<Option<LeaseMark>, String> {
    platform_read(key)?.map(|raw| LeaseMark::decode(&raw)).transpose()
}

/// Caller holds the canonical retail-state lock.
pub fn advance_lease(key: &str, sequence: u64, time: u64, digest: [u8; 32]) -> Result<bool, String> {
    if let Some(old) = read_lease(key)? {
        if !old.permits(sequence, time, digest) { return Ok(false); }
    }
    platform_write(key, &LeaseMark::encode(sequence, time, digest))?;
    Ok(true)
}

#[cfg(target_os = "macos")]
fn platform_read(key: &str) -> Result<Option<Vec<u8>>,String> {
    use security_framework::passwords::get_generic_password;
    match get_generic_password("com.pajic.dade.retail-state.v1",key) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.code() == -25300 => Ok(None),
        Err(error) => Err(format!("DADE Keychain read failed: {}",error.code())),
    }
}

#[cfg(target_os = "macos")]
fn platform_write(key: &str, bytes: &[u8]) -> Result<(),String> {
    security_framework::passwords::set_generic_password("com.pajic.dade.retail-state.v1",key,bytes)
        .map_err(|e| format!("DADE Keychain write failed: {}",e.code()))
}

#[cfg(target_os = "windows")]
fn target(key: &str) -> Vec<u16> {
    format!("com.pajic.dade.retail-state.v1/{}",key).encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn platform_read(key: &str) -> Result<Option<Vec<u8>>,String> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{CredReadW,CredFree,CREDENTIALW,CRED_TYPE_GENERIC};
    let name = target(key);
    let mut raw: *mut CREDENTIALW = std::ptr::null_mut();
    unsafe {
        if CredReadW(name.as_ptr(),CRED_TYPE_GENERIC,0,&mut raw) == 0 {
            let code = GetLastError();
            return if code == ERROR_NOT_FOUND { Ok(None) } else { Err(format!("DADE Credential Manager read failed: {code}")) };
        }
        if raw.is_null() { return Err("empty credential result".into()); }
        let credential = &*raw;
        let result = if !matches!(credential.CredentialBlobSize, 16 | 48) || credential.CredentialBlob.is_null() {
            Err("invalid protected state blob".into())
        } else {
            Ok(Some(std::slice::from_raw_parts(credential.CredentialBlob, credential.CredentialBlobSize as usize).to_vec()))
        };
        CredFree(raw.cast());
        result
    }
}

#[cfg(target_os = "windows")]
fn platform_write(key: &str, bytes: &[u8]) -> Result<(),String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Credentials::{CredWriteW,CREDENTIALW,CRED_TYPE_GENERIC,CRED_PERSIST_LOCAL_MACHINE};
    let mut name = target(key);
    let mut blob = bytes.to_vec();
    let mut credential: CREDENTIALW = unsafe { std::mem::zeroed() };
    credential.Type = CRED_TYPE_GENERIC;
    credential.TargetName = name.as_mut_ptr();
    credential.CredentialBlobSize = blob.len() as u32;
    credential.CredentialBlob = blob.as_mut_ptr();
    credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
    if unsafe { CredWriteW(&credential,0) } == 0 {
        return Err(format!("DADE Credential Manager write failed: {}",unsafe { GetLastError() }));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_read(_key: &str) -> Result<Option<Vec<u8>>,String> {
    Err("protected retail state unavailable on this platform".into())
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_write(_key: &str, _bytes: &[u8]) -> Result<(),String> {
    Err("protected retail state unavailable on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn state_format_and_monotonic_merge() {
        let mark = Mark {sequence:8,time:20};
        assert_eq!(Mark::decode(&mark.encode()).unwrap(),mark);
        assert!(Mark::decode(&[0;15]).is_err());
        assert_eq!(mark.combine(Mark {sequence:7,time:30}),Mark {sequence:8,time:30});
    }
    #[test]
    fn snapshot_continuity_and_legacy_migration() {
        let digest = [1u8; 32];
        let old = SnapshotMark::decode(&SnapshotMark::encode(8, digest)).unwrap();
        assert_eq!(old, SnapshotMark { sequence: 8, digest: Some(digest) });
        assert!(old.permits(8, digest));
        assert!(!old.permits(8, [2; 32]));
        assert!(!old.permits(7, digest));
        assert!(old.permits(9, [2; 32]));
        let legacy = SnapshotMark::decode(&Mark { sequence: 8, time: 0 }.encode()).unwrap();
        assert!(legacy.permits(8, digest));
        assert!(!legacy.permits(7, digest));
        assert!(SnapshotMark::decode(&[0; 47]).is_err());
        assert!(SnapshotMark::decode(&Mark { sequence: 8, time: 1 }.encode()).is_err());
    }
    #[test]
    fn lease_mark_rejects_equivocation_and_clock_rollback() {
        let digest = [1u8; 32];
        let old = LeaseMark::decode(&LeaseMark::encode(8, 20, digest)).unwrap();
        assert!(old.permits(8, 21, digest));
        assert!(!old.permits(8, 21, [2;32]));
        assert!(!old.permits(7, 21, digest));
        assert!(!old.permits(9, 19, [2;32]));
        assert!(old.permits(9, 21, [2;32]));
        let legacy = LeaseMark::decode(&Mark {sequence:8,time:20}.encode()).unwrap();
        assert!(legacy.permits(8, 20, digest));
        assert!(!legacy.permits(7, 20, digest));
        assert!(!legacy.permits(8, 19, digest));
        assert!(LeaseMark::decode(&[0;47]).is_err());
    }
}
