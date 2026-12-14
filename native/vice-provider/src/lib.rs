mod device_signer;
mod protocol;
mod store;
mod protected_state;
#[cfg(target_os = "windows")]
mod windows_tpm_enrollment;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub mod desktop_beta;

use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};

use protocol::{
    controller_id, device_id, issuer_id, load_public_key, owner_id, peek_deed_issuer,
    verify_controller_credential, verify_deed, verify_device_authorization, verify_device_proof,
    verify_issuer_trust_snapshot, verify_owner_trust_snapshot, verify_signing_credential,
    CONTROLLER_SCOPE_AUTHORIZE_DEVICES, DEVICE_SCOPE_USE_OWNED_ASSETS,
};

const ABI_VERSION: u32 = 1;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionCode {
    Owned = 0,
    NotOwned = 1,
    WrongAsset = 2,
    InvalidDeed = 3,
    UntrustedIssuer = 4,
    OwnerProofFailed = 5,
    DeviceNotAuthorized = 6,
    DeviceProofFailed = 7,
    ControllerRevoked = 8,
    IssuerKeyRevoked = 9,
    TrustStateRollback = 10,
    RightNotGranted = 11,
    ProviderError = 12,
}

impl DecisionCode {
    fn name(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::NotOwned => "not_owned",
            Self::WrongAsset => "wrong_asset",
            Self::InvalidDeed => "invalid_deed",
            Self::UntrustedIssuer => "untrusted_issuer",
            Self::OwnerProofFailed => "owner_proof_failed",
            Self::DeviceNotAuthorized => "device_not_authorized",
            Self::DeviceProofFailed => "device_proof_failed",
            Self::ControllerRevoked => "controller_revoked",
            Self::IssuerKeyRevoked => "issuer_key_revoked",
            Self::TrustStateRollback => "trust_state_rollback",
            Self::RightNotGranted => "right_not_granted",
            Self::ProviderError => "provider_error",
        }
    }
}

#[derive(Debug, Clone)]
struct Decision {
    code: DecisionCode,
    detail: String,
}

impl Decision {
    fn allow(detail: impl Into<String>) -> Self {
        Self {
            code: DecisionCode::Owned,
            detail: detail.into(),
        }
    }

    fn deny(code: DecisionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[repr(C)]
pub struct VerifyRequest {
    abi_version: u32,
    size: usize,
    asset_id: *const c_char,
    platform: *const c_char,
    project_root: *const c_char,
}

#[repr(C)]
pub struct VerifyResult {
    abi_version: u32,
    size: usize,
    code: DecisionCode,
    detail: *const c_char,
}

thread_local! {
    static DETAIL_BUFFER: RefCell<CString> = RefCell::new(
        CString::new("provider error").expect("static detail has no NUL")
    );
}

fn detail_pointer(detail: &str) -> *const c_char {
    DETAIL_BUFFER.with(|buffer| {
        let clean = detail.replace('\0', " ");
        *buffer.borrow_mut() = CString::new(clean)
            .unwrap_or_else(|_| CString::new("provider error").expect("static detail has no NUL"));
        buffer.borrow().as_ptr()
    })
}

fn valid_asset_id(asset_id: &str) -> bool {
    let bytes = asset_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'-' | b'_')
    })
}

fn valid_platform(platform: &str) -> bool {
    !platform.is_empty()
        && platform.len() <= 32
        && platform
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'-' | b'_'))
}

fn protocol_detail(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn now_unix() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".to_string())
}

fn read_required_hex(path: &Path, code: DecisionCode, label: &str) -> Result<Vec<u8>, Decision> {
    store::read_hex(path).map_err(|error| {
        Decision::deny(code, format!("could not load {label}: {error}"))
    })
}

fn read_required_pem(path: &Path, code: DecisionCode, label: &str) -> Result<Vec<u8>, Decision> {
    store::read_pem(path).map_err(|error| {
        Decision::deny(code, format!("could not load {label}: {error}"))
    })
}

// Legacy VICE ABI is a development boundary; retail hosts must supply their
// authenticated issuer ID and use the strict entry point below.
fn verify_at_home(home: &Path, asset_id: &str, platform: &str) -> Decision {
    verify_with_policy(home, asset_id, platform, None, false, None)
}

fn verify_with_policy(home: &Path, asset_id: &str, platform: &str,
    expected_issuer: Option<[u8; 16]>, require_hardware: bool,
    mut temporary: Option<&mut TemporaryPolicy>) -> Decision {
    if !valid_asset_id(asset_id) {
        return Decision::deny(DecisionCode::ProviderError, "DADE asset ID is invalid");
    }
    if !valid_platform(platform) {
        return Decision::deny(DecisionCode::ProviderError, "platform identifier is invalid");
    }

    let asset_root = store::asset_root(home, asset_id);
    let deed_path = asset_root.join("deed.hex");
    match fs::metadata(&deed_path) {
        Ok(metadata) if !metadata.is_file() => {
            return Decision::deny(DecisionCode::InvalidDeed, "local deed path is not a file");
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Decision::deny(DecisionCode::NotOwned, "no local deed is available");
        }
        Err(error) => {
            return Decision::deny(
                DecisionCode::ProviderError,
                format!("could not inspect local deed: {error}"),
            );
        }
    }

    let declared_issuer = match store::read_fixed_hex::<16>(&asset_root.join("issuer-id.hex")) {
        Ok(value) => value,
        Err(error) => {
            return Decision::deny(
                DecisionCode::ProviderError,
                format!("could not load asset issuer metadata: {error}"),
            );
        }
    };

    if expected_issuer.is_some_and(|expected| expected != declared_issuer) {
        return Decision::deny(DecisionCode::UntrustedIssuer, "asset issuer does not match the host trust pin");
    }

    let deed_raw = match store::read_hex(&deed_path) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::InvalidDeed, error),
    };

    if let Ok(peeked_issuer) = peek_deed_issuer(&deed_raw) {
        if peeked_issuer != declared_issuer {
            return Decision::deny(
                DecisionCode::UntrustedIssuer,
                "deed issuer does not match local asset issuer metadata",
            );
        }
    }

    let issuer_root = store::issuer_root(home, &declared_issuer);
    let root_pem = match read_required_pem(
        &issuer_root.join("root.pem"),
        DecisionCode::UntrustedIssuer,
        "trusted issuer root",
    ) {
        Ok(value) => value,
        Err(decision) => return decision,
    };
    let root_public_key = match load_public_key(&root_pem, "issuer root public key") {
        Ok(value) => value,
        Err(error) => {
            return Decision::deny(DecisionCode::UntrustedIssuer, protocol_detail(error));
        }
    };
    let derived_issuer = match issuer_id(&root_public_key) {
        Ok(value) => value,
        Err(error) => {
            return Decision::deny(DecisionCode::UntrustedIssuer, protocol_detail(error));
        }
    };
    if derived_issuer != declared_issuer {
        return Decision::deny(
            DecisionCode::UntrustedIssuer,
            "trusted issuer root does not match the asset issuer ID",
        );
    }

    let signing_credential_raw = match read_required_hex(
        &asset_root.join("signing-credential.hex"),
        DecisionCode::ProviderError,
        "issuer signing credential",
    ) {
        Ok(value) => value,
        Err(decision) => return decision,
    };
    let signing_credential = match verify_signing_credential(
        &signing_credential_raw,
        &root_public_key,
        declared_issuer,
    ) {
        Ok(value) => value,
        Err(error) => {
            return Decision::deny(DecisionCode::UntrustedIssuer, protocol_detail(error));
        }
    };

    let deed = match verify_deed(&deed_raw, &signing_credential.signing_public_key) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::InvalidDeed, protocol_detail(error)),
    };
    if deed.asset_id != asset_id {
        return Decision::deny(DecisionCode::WrongAsset, "deed belongs to another asset");
    }
    if deed.issuer_id != declared_issuer {
        return Decision::deny(
            DecisionCode::UntrustedIssuer,
            "deed issuer does not match trusted issuer",
        );
    }
    if deed.issued_at < signing_credential.valid_from || deed.issued_at > signing_credential.valid_until {
        return Decision::deny(
            DecisionCode::UntrustedIssuer,
            "deed was issued outside the signing credential validity window",
        );
    }

    let _retail_lock = if require_hardware {
        match protected_state::lock(home) {
            Ok(lock) => Some(lock),
            Err(error) => return Decision::deny(DecisionCode::ProviderError,error),
        }
    } else { None };
    let issuer_state_key = format!("issuer/{}", hex::encode(declared_issuer));
    let issuer_snapshot_path = issuer_root.join("snapshot.hex");
    let issuer_snapshot = match store::read_optional_hex(&issuer_snapshot_path) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
    };
    let sequence_path = store::issuer_sequence_path(home, &declared_issuer);
    let remembered = match store::read_sequence(&sequence_path) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
    };
    let protected_mark = if require_hardware {
        match protected_state::read_snapshot(&issuer_state_key) {
            Ok(mark) => mark,
            Err(error) => return Decision::deny(DecisionCode::ProviderError,error),
        }
    } else { None };
    let remembered = protected_mark.map(|mark| remembered.unwrap_or(0).max(mark.sequence)).or(remembered);
    if remembered.is_some() && issuer_snapshot.is_none() {
        return Decision::deny(DecisionCode::TrustStateRollback, "remembered issuer trust snapshot is missing");
    }
    let mut issuer_trust = None;
    if let Some(snapshot_raw) = issuer_snapshot {
        let state = match verify_issuer_trust_snapshot(&snapshot_raw, &root_public_key, remembered) {
            Ok(value) => value,
            Err(error) if error.0.contains("older than remembered state") => {
                return Decision::deny(DecisionCode::TrustStateRollback, error.0);
            }
            Err(error) => {
                return Decision::deny(DecisionCode::UntrustedIssuer, error.0);
            }
        };
        if require_hardware {
            if let Some(mark) = protected_mark {
                if let Some(digest) = mark.digest {
                    if state.sequence == mark.sequence && state.payload_digest != digest {
                        return Decision::deny(DecisionCode::TrustStateRollback, "conflicting authenticated trust snapshot");
                    }
                    if state.sequence > mark.sequence {
                        let prior_raw = match store::read_snapshot_archive(&sequence_path, &digest) {
                            Ok(raw) => raw,
                            Err(_) => return Decision::deny(DecisionCode::TrustStateRollback, "previous authenticated trust snapshot is unavailable"),
                        };
                        let prior = match verify_issuer_trust_snapshot(&prior_raw, &root_public_key, Some(mark.sequence)) {
                            Ok(prior) if prior.sequence == mark.sequence && prior.payload_digest == digest => prior,
                            _ => return Decision::deny(DecisionCode::TrustStateRollback, "previous trust snapshot does not match protected state"),
                        };
                        if let Err(error) = protocol::require_issuer_trust_transition(&prior, &state) {
                            return Decision::deny(DecisionCode::TrustStateRollback, error.0);
                        }
                    }
                }
            }
            if let Err(error) = store::remember_snapshot(&sequence_path, &state.payload_digest, &snapshot_raw) {
                return Decision::deny(DecisionCode::ProviderError, error);
            }
            match protected_state::advance_snapshot(&issuer_state_key, state.sequence, state.payload_digest) {
                Ok(true) => {},
                Ok(false) => return Decision::deny(DecisionCode::TrustStateRollback, "conflicting or older authenticated trust snapshot"),
                Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
            }
        }
        if let Err(error) = store::remember_sequence(&sequence_path, state.sequence) {
            return Decision::deny(DecisionCode::ProviderError, error);
        }
        if state.issuer_id != declared_issuer {
            return Decision::deny(
                DecisionCode::UntrustedIssuer,
                "issuer trust state belongs to another issuer",
            );
        }
        if let Some(reject_from) = state
            .rejected_signing_keys
            .get(&signing_credential.signing_key_id)
        {
            if deed.issued_at >= *reject_from {
                return Decision::deny(
                    DecisionCode::IssuerKeyRevoked,
                    "deed was issued after signing key compromise cutoff",
                );
            }
        }
        issuer_trust = Some(state);
    }

    if deed.rights.offline_mode == 0 {
        return Decision::deny(DecisionCode::RightNotGranted, "deed does not grant offline core use");
    }
    if !deed.rights.personal_devices {
        return Decision::deny(
            DecisionCode::RightNotGranted,
            "deed does not allow use on personal devices",
        );
    }
    if let Some(platforms) = &deed.rights.platforms {
        if !platforms.iter().any(|candidate| candidate == platform) {
            return Decision::deny(
                DecisionCode::RightNotGranted,
                format!("deed does not include platform {platform}"),
            );
        }
    }
    match deed.rights.use_mode {
        0 => {}
        1 => {
            if require_hardware && temporary.is_none() {
                return Decision::deny(DecisionCode::RightNotGranted, "fixed-time retail use requires the temporary lease API");
            }
            let now = match now_unix() {
                Ok(value) => value,
                Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
            };
            let Some(use_until) = deed.rights.use_until else {
                return Decision::deny(DecisionCode::RightNotGranted, "fixed-time use has no end time");
            };
            if now > use_until {
                return Decision::deny(
                    DecisionCode::RightNotGranted,
                    "fixed-time use right has expired",
                );
            }
        }
        2 => {
            return Decision::deny(
                DecisionCode::RightNotGranted,
                "subscription state is not defined by the local DADE 1 provider",
            );
        }
        _ => {
            return Decision::deny(DecisionCode::RightNotGranted, "unsupported use right");
        }
    }

    let owner_root = store::owner_root(home, &deed.owner_id);
    let anchor_pem = match read_required_pem(
        &owner_root.join("anchor.pem"),
        DecisionCode::OwnerProofFailed,
        "owner anchor",
    ) {
        Ok(value) => value,
        Err(decision) => return decision,
    };
    let anchor_public_key = match load_public_key(&anchor_pem, "owner anchor public key") {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::OwnerProofFailed, error.0),
    };
    let derived_owner = match owner_id(&anchor_public_key) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::OwnerProofFailed, error.0),
    };
    if derived_owner != deed.owner_id {
        return Decision::deny(
            DecisionCode::OwnerProofFailed,
            "deed owner does not match identity anchor",
        );
    }

    let owner_state_key = format!("owner/{}", hex::encode(deed.owner_id));
    let owner_snapshot_path = owner_root.join("snapshot.hex");
    let owner_snapshot = match store::read_optional_hex(&owner_snapshot_path) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
    };
    let mut owner_trust = None;
    let sequence_path = store::owner_sequence_path(home, &deed.owner_id);
    let remembered = match store::read_sequence(&sequence_path) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
    };
    let protected_mark = if require_hardware {
        match protected_state::read_snapshot(&owner_state_key) {
            Ok(mark) => mark,
            Err(error) => return Decision::deny(DecisionCode::ProviderError,error),
        }
    } else { None };
    let remembered = protected_mark.map(|mark| remembered.unwrap_or(0).max(mark.sequence)).or(remembered);
    if remembered.is_some() && owner_snapshot.is_none() {
        return Decision::deny(DecisionCode::TrustStateRollback, "remembered owner trust snapshot is missing");
    }
    if let Some(snapshot_raw) = owner_snapshot {
        let state = match verify_owner_trust_snapshot(&snapshot_raw, &anchor_public_key, remembered) {
            Ok(value) => value,
            Err(error) if error.0.contains("older than remembered state") => {
                return Decision::deny(DecisionCode::TrustStateRollback, error.0);
            }
            Err(error) => return Decision::deny(DecisionCode::OwnerProofFailed, error.0),
        };
        if require_hardware {
            if let Some(mark) = protected_mark {
                if let Some(digest) = mark.digest {
                    if state.sequence == mark.sequence && state.payload_digest != digest {
                        return Decision::deny(DecisionCode::TrustStateRollback, "conflicting authenticated trust snapshot");
                    }
                    if state.sequence > mark.sequence {
                        let prior_raw = match store::read_snapshot_archive(&sequence_path, &digest) {
                            Ok(raw) => raw,
                            Err(_) => return Decision::deny(DecisionCode::TrustStateRollback, "previous authenticated trust snapshot is unavailable"),
                        };
                        let prior = match verify_owner_trust_snapshot(&prior_raw, &anchor_public_key, Some(mark.sequence)) {
                            Ok(prior) if prior.sequence == mark.sequence && prior.payload_digest == digest => prior,
                            _ => return Decision::deny(DecisionCode::TrustStateRollback, "previous trust snapshot does not match protected state"),
                        };
                        if let Err(error) = protocol::require_owner_trust_transition(&prior, &state) {
                            return Decision::deny(DecisionCode::TrustStateRollback, error.0);
                        }
                    }
                }
            }
            if let Err(error) = store::remember_snapshot(&sequence_path, &state.payload_digest, &snapshot_raw) {
                return Decision::deny(DecisionCode::ProviderError, error);
            }
            match protected_state::advance_snapshot(&owner_state_key, state.sequence, state.payload_digest) {
                Ok(true) => {},
                Ok(false) => return Decision::deny(DecisionCode::TrustStateRollback, "conflicting or older authenticated trust snapshot"),
                Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
            }
        }
        if let Err(error) = store::remember_sequence(&sequence_path, state.sequence) {
            return Decision::deny(DecisionCode::ProviderError, error);
        }
        if state.owner_id != deed.owner_id {
            return Decision::deny(
                DecisionCode::OwnerProofFailed,
                "owner trust state belongs to another owner",
            );
        }
        owner_trust = Some(state);
    }

    let controller_raw = match read_required_hex(
        &owner_root.join("controller.hex"),
        DecisionCode::OwnerProofFailed,
        "controller credential",
    ) {
        Ok(value) => value,
        Err(decision) => return decision,
    };
    let controller = match verify_controller_credential(
        &controller_raw,
        &anchor_public_key,
        deed.owner_id,
    ) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::OwnerProofFailed, error.0),
    };
    let now = match now_unix() {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::ProviderError, error),
    };
    if now < controller.issued_at || controller.expires_at.is_some_and(|expiry| now > expiry) {
        return Decision::deny(DecisionCode::OwnerProofFailed, "controller credential is outside its validity window");
    }
    if !controller
        .scopes
        .contains(&CONTROLLER_SCOPE_AUTHORIZE_DEVICES)
    {
        return Decision::deny(
            DecisionCode::DeviceNotAuthorized,
            "controller cannot authorize personal devices",
        );
    }
    if owner_trust
        .as_ref()
        .is_some_and(|state| state.revoked_controllers.contains_key(&controller.controller_id))
    {
        return Decision::deny(DecisionCode::ControllerRevoked, "controller has been revoked");
    }

    let device_authorization_raw = match read_required_hex(
        &owner_root.join("device-authorization.hex"),
        DecisionCode::DeviceNotAuthorized,
        "device authorization",
    ) {
        Ok(value) => value,
        Err(decision) => return decision,
    };
    let device = match verify_device_authorization(
        &device_authorization_raw,
        &controller.public_key,
        deed.owner_id,
        controller.controller_id,
    ) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::DeviceNotAuthorized, error.0),
    };
    if now < device.issued_at || device.expires_at.is_some_and(|expiry| now > expiry)
        || device.issued_at < controller.issued_at
        || controller.expires_at.is_some_and(|expiry| device.issued_at > expiry) {
        return Decision::deny(DecisionCode::DeviceNotAuthorized, "device authorization is outside its validity window");
    }
    if !device.scopes.contains(&DEVICE_SCOPE_USE_OWNED_ASSETS) {
        return Decision::deny(
            DecisionCode::DeviceNotAuthorized,
            "device cannot use owned assets",
        );
    }

    let mut lease_state_update = None;
    if let Some(policy) = temporary.as_deref_mut() {
        if deed.rights.use_mode != 1 {
            return Decision::deny(DecisionCode::RightNotGranted, "temporary API requires a fixed-time deed");
        }
        if policy.now != now && policy.now.abs_diff(now) > 5 {
            return Decision::deny(DecisionCode::ProviderError, "host time and local time disagree");
        }
        let raw = match read_required_hex(&asset_root.join("lease.hex"), DecisionCode::RightNotGranted, "temporary lease") {
            Ok(value) => value, Err(decision) => return decision,
        };
        let credential_raw = match read_required_hex(&asset_root.join("lease-signing-credential.hex"),
            DecisionCode::UntrustedIssuer, "lease signing credential") {
            Ok(value) => value, Err(decision) => return decision,
        };
        let credential = match verify_signing_credential(&credential_raw, &root_public_key, declared_issuer) {
            Ok(value) => value, Err(error) => return Decision::deny(DecisionCode::UntrustedIssuer, error.0),
        };
        let lease_state_key = format!("lease/{}/{}/{}",hex::encode(declared_issuer),
            hex::encode(deed.deed_id),hex::encode(device.device_id));
        let remembered = match protected_state::read_lease(&lease_state_key) {
            Ok(value) => value.unwrap_or(protected_state::LeaseMark {sequence:0,time:0,digest:None}),
            Err(error) => return Decision::deny(DecisionCode::ProviderError,error),
        };
        let lease = match protocol::verify_temporary_lease(&raw, &credential, &deed, device.device_id,
            policy.now, policy.minimum_sequence.max(remembered.sequence), policy.last_seen_time.max(remembered.time)) {
            Ok(value) => value, Err(error) => return Decision::deny(DecisionCode::RightNotGranted, error.0),
        };
        if issuer_trust.as_ref().and_then(|state| state.rejected_signing_keys.get(&credential.signing_key_id))
            .is_some_and(|cutoff| lease.issued_at >= *cutoff) {
            return Decision::deny(DecisionCode::IssuerKeyRevoked, "lease signing key revoked");
        }
        if !remembered.permits(lease.sequence, policy.now, lease.payload_digest) {
            return Decision::deny(DecisionCode::TrustStateRollback, "conflicting or older authenticated lease");
        }
        lease_state_update = Some((lease_state_key,lease.sequence,policy.now,lease.payload_digest));
        policy.accepted_sequence = lease.sequence;
        policy.accepted_expiry = lease.expires_at;
    }

    let signer = match device_signer::load_device_signer_with_policy(home, &device.device_id, require_hardware) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::DeviceProofFailed, error),
    };
    let signer_public_key = signer.public_key();
    let private_device_id = match device_id(&signer_public_key) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::DeviceProofFailed, error.0),
    };
    if private_device_id != device.device_id {
        return Decision::deny(
            DecisionCode::DeviceProofFailed,
            "device signer does not match the authorized device",
        );
    }

    let mut challenge = [0_u8; 32];
    OsRng.fill_bytes(&mut challenge);
    let proof = match device_signer::sign_device_proof(
        signer.as_ref(),
        challenge,
        asset_id,
        deed.owner_id,
        device.device_id,
    ) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::DeviceProofFailed, error),
    };
    if let Err(error) = verify_device_proof(
        &proof,
        &device.public_key,
        &challenge,
        asset_id,
        deed.owner_id,
        device.device_id,
    ) {
        return Decision::deny(DecisionCode::DeviceProofFailed, error.0);
    }

    let controller_from_key = match controller_id(&controller.public_key) {
        Ok(value) => value,
        Err(error) => return Decision::deny(DecisionCode::OwnerProofFailed, error.0),
    };
    if controller_from_key != controller.controller_id {
        return Decision::deny(
            DecisionCode::OwnerProofFailed,
            "controller ID changed during verification",
        );
    }

    if let Some((key,sequence,time,digest)) = lease_state_update {
        match protected_state::advance_lease(&key,sequence,time,digest) {
            Ok(true) => {},
            Ok(false) => return Decision::deny(DecisionCode::TrustStateRollback,"conflicting or older authenticated lease"),
            Err(error) => return Decision::deny(DecisionCode::ProviderError,error),
        }
    }
    Decision::allow("local ownership proof is valid")
}

unsafe fn request_text(pointer: *const c_char, label: &str) -> Result<String, String> {
    if pointer.is_null() {
        return Err(format!("{label} is null"));
    }
    CStr::from_ptr(pointer)
        .to_str()
        .map(|value| value.to_string())
        .map_err(|_| format!("{label} is not UTF-8"))
}

unsafe fn write_result(output: *mut VerifyResult, decision: Decision) {
    let detail = detail_pointer(&decision.detail);
    *output = VerifyResult {
        abi_version: ABI_VERSION,
        size: std::mem::size_of::<VerifyResult>(),
        code: decision.code,
        detail,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vice_dade_verify(
    host_abi_version: u32,
    request: *const VerifyRequest,
    result: *mut VerifyResult,
) -> bool {
    if host_abi_version != ABI_VERSION || request.is_null() || result.is_null() {
        return false;
    }
    if (*request).abi_version != ABI_VERSION || (*request).size < std::mem::size_of::<VerifyRequest>() {
        return false;
    }

    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let asset_id = unsafe { request_text((*request).asset_id, "asset_id") }?;
        let platform = unsafe { request_text((*request).platform, "platform") }?;
        let _project_root = unsafe { request_text((*request).project_root, "project_root") }?;
        let home = store::home_from_environment()?;
        Ok::<Decision, String>(verify_at_home(&home, &asset_id, &platform))
    }));

    let decision = match outcome {
        Ok(Ok(decision)) => decision,
        Ok(Err(error)) => Decision::deny(DecisionCode::ProviderError, error),
        Err(_) => Decision::deny(DecisionCode::ProviderError, "native DADE provider panicked"),
    };
    write_result(result, decision);
    true
}

/// Retail host API. The host must supply the asset ID and issuer ID from
/// authenticated shipping metadata, not from the mutable DADE store.
/// Returns a stable decision code. The explicit store path is host-selected.
/// This does not itself protect the host from binary patching or state deletion.
pub fn verify_retail(home: &Path, asset_id: &str, platform: &str,
    expected_issuer: [u8; 16]) -> DecisionCode {
    verify_with_policy(home, asset_id, platform, Some(expected_issuer), true, None).code
}

/// C ABI for retail application integration. All string pointers must be valid
/// NUL-terminated UTF-8 for the duration of this call. The issuer pin is 32 hex
/// characters and must originate in authenticated application metadata.
/// No environment-variable store override is consulted.
#[no_mangle]
pub unsafe extern "C" fn dade_verify_retail_v1(
    home: *const c_char, asset_id: *const c_char, platform: *const c_char,
    issuer_pin_hex: *const c_char,
) -> u32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let home = unsafe { request_text(home, "home") }?;
        if !Path::new(&home).is_absolute() {
            return Err("retail store path must be absolute".to_string());
        }
        let asset = unsafe { request_text(asset_id, "asset_id") }?;
        let platform = unsafe { request_text(platform, "platform") }?;
        let pin = unsafe { request_text(issuer_pin_hex, "issuer_pin_hex") }?;
        let expected: [u8; 16] = hex::decode(pin)
            .map_err(|_| "invalid issuer pin".to_string())?
            .try_into().map_err(|_| "invalid issuer pin length".to_string())?;
        Ok::<DecisionCode, String>(verify_retail(Path::new(&home), &asset, &platform, expected))
    }));
    match outcome {
        Ok(Ok(code)) => code as u32,
        _ => DecisionCode::ProviderError as u32,
    }
}

/// Host-owned temporary access state. The caller must protect this state against
/// rollback and persist the new sequence/time BEFORE granting use. No software
/// can guarantee rollback resistance when an attacker controls all host state.
/// Never initialize these fields from the mutable lease itself.
#[repr(C)]
pub struct TemporaryPolicy {
    pub now: u64,
    pub minimum_sequence: u64,
    pub last_seen_time: u64,
    pub accepted_sequence: u64,
    pub accepted_expiry: u64,
}

pub fn verify_temporary_retail(home: &Path, asset_id: &str, platform: &str,
    expected_issuer: [u8; 16], policy: &mut TemporaryPolicy) -> DecisionCode {
    policy.accepted_sequence = 0;
    policy.accepted_expiry = 0;
    let result = verify_with_policy(home, asset_id, platform, Some(expected_issuer), true, Some(policy)).code;
    if result != DecisionCode::Owned {
        policy.accepted_sequence = 0;
        policy.accepted_expiry = 0;
    }
    result
}

/// Same trusted host inputs as dade_verify_retail_v1. The host must provide
/// initialized, uniquely borrowed TemporaryPolicy memory for the call.
#[no_mangle]
pub unsafe extern "C" fn dade_verify_temporary_v1(
    home: *const c_char, asset_id: *const c_char, platform: *const c_char,
    issuer_pin_hex: *const c_char, policy: *mut TemporaryPolicy,
) -> u32 {
    if policy.is_null() { return DecisionCode::ProviderError as u32; }
    (*policy).accepted_sequence = 0;
    (*policy).accepted_expiry = 0;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let home = unsafe { request_text(home, "home") }?;
        if !Path::new(&home).is_absolute() { return Err("retail store path must be absolute".to_string()); }
        let asset = unsafe { request_text(asset_id, "asset_id") }?;
        let platform = unsafe { request_text(platform, "platform") }?;
        let pin = unsafe { request_text(issuer_pin_hex, "issuer_pin_hex") }?;
        let expected: [u8; 16] = hex::decode(pin).map_err(|_| "invalid issuer pin".to_string())?
            .try_into().map_err(|_| "invalid issuer pin length".to_string())?;
        Ok::<DecisionCode,String>(verify_temporary_retail(Path::new(&home), &asset, &platform, expected, unsafe { &mut *policy }))
    }));
    match outcome {
        Ok(Ok(code)) => code as u32,
        _ => {
            (*policy).accepted_sequence = 0;
            (*policy).accepted_expiry = 0;
            DecisionCode::ProviderError as u32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::path::PathBuf;

    fn fixture_root() -> PathBuf {
        std::env::var_os("DADE_FIXTURE_ROOT")
            .map(PathBuf::from)
            .expect("DADE_FIXTURE_ROOT must point to generated cross-language fixtures")
    }

    #[test]
    fn native_decisions_match_python_expectations() {
        let root = fixture_root();
        let expectations = std::fs::read_to_string(root.join("expectations.tsv"))
            .expect("read fixture expectations");
        for line in expectations.lines().skip(1) {
            let columns: Vec<_> = line.split('\t').collect();
            assert_eq!(columns.len(), 4, "invalid expectation row: {line}");
            let scenario = columns[0];
            let asset = columns[1];
            let platform = columns[2];
            let expected = columns[3];
            let decision = verify_at_home(&root.join(scenario), asset, platform);
            assert_eq!(
                decision.code.name(),
                expected,
                "scenario {scenario} returned {}: {}",
                decision.code.name(),
                decision.detail
            );
        }
    }

    #[test]
    fn native_temporary_lease_matches_reference_fixture() {
        let home = fixture_root().join("lease-fixture");
        let asset = store::asset_root(&home, "com.pajic.vice");
        let issuer = store::read_fixed_hex::<16>(&asset.join("issuer-id.hex")).unwrap();
        let root = store::issuer_root(&home, &issuer);
        let public = load_public_key(&store::read_pem(&root.join("root.pem")).unwrap(), "root").unwrap();
        let credential = verify_signing_credential(&store::read_hex(&asset.join("signing-credential.hex")).unwrap(),
            &public, issuer).unwrap();
        let deed = verify_deed(&store::read_hex(&asset.join("deed.hex")).unwrap(), &credential.signing_public_key).unwrap();
        let owner = store::owner_root(&home,&deed.owner_id);
        let anchor = load_public_key(&store::read_pem(&owner.join("anchor.pem")).unwrap(),"anchor").unwrap();
        let controller = verify_controller_credential(&store::read_hex(&owner.join("controller.hex")).unwrap(),&anchor,deed.owner_id).unwrap();
        let device = verify_device_authorization(&store::read_hex(&owner.join("device-authorization.hex")).unwrap(),
            &controller.public_key,deed.owner_id,controller.controller_id).unwrap();
        let raw = store::read_hex(&home.join("lease.hex")).unwrap();
        let lease = protocol::verify_temporary_lease(&raw,&credential,&deed,device.device_id,1800,2,1700).unwrap();
        assert_eq!(lease.sequence,3);
        assert_eq!(lease.expires_at,2400);
        assert_eq!(lease.payload_digest, store::read_fixed_hex::<32>(&home.join("lease-payload-digest.hex")).unwrap());
        let conflicting = store::read_hex(&home.join("conflicting-lease.hex")).unwrap();
        let other = protocol::verify_temporary_lease(&conflicting,&credential,&deed,device.device_id,1800,2,1700).unwrap();
        assert_eq!(other.sequence, lease.sequence);
        assert_ne!(other.payload_digest,lease.payload_digest);
        for (now, sequence, last) in [(2400,2,1700),(1800,4,1700),(1800,2,1801),(1699,2,0)] {
            assert!(protocol::verify_temporary_lease(&raw,&credential,&deed,device.device_id,now,sequence,last).is_err());
        }
        let wrong = store::read_hex(&home.join("wrong-device-lease.hex")).unwrap();
        assert!(protocol::verify_temporary_lease(&wrong,&credential,&deed,device.device_id,1800,2,1700).is_err());
    }

    #[test]
    fn retail_rejects_unpinned_issuer_and_file_signer() {
        let home = fixture_root().join("retail-strict");
        let asset = "com.pajic.vice";
        let issuer = store::read_fixed_hex::<16>(
            &store::asset_root(&home, asset).join("issuer-id.hex")).unwrap();
        let mut wrong = issuer;
        wrong[0] ^= 1;
        assert_eq!(verify_retail(&home, asset, "windows", wrong), DecisionCode::UntrustedIssuer);
        assert_ne!(verify_retail(&home, asset, "windows", issuer), DecisionCode::Owned);
    }

    #[test]
    fn vice_abi_returns_owned_for_reference_fixture() {
        let root = fixture_root().join("owned-abi");
        std::env::set_var("DADE_HOME", &root);

        let asset = CString::new("com.pajic.vice").unwrap();
        let platform = CString::new("windows").unwrap();
        let project = CString::new("fixture-project").unwrap();
        let request = VerifyRequest {
            abi_version: ABI_VERSION,
            size: std::mem::size_of::<VerifyRequest>(),
            asset_id: asset.as_ptr(),
            platform: platform.as_ptr(),
            project_root: project.as_ptr(),
        };
        let mut result = VerifyResult {
            abi_version: 0,
            size: 0,
            code: DecisionCode::ProviderError,
            detail: std::ptr::null(),
        };

        let completed = unsafe { vice_dade_verify(ABI_VERSION, &request, &mut result) };
        assert!(completed);
        assert_eq!(result.abi_version, ABI_VERSION);
        assert_eq!(result.size, std::mem::size_of::<VerifyResult>());
        assert_eq!(result.code, DecisionCode::Owned);
        assert!(!result.detail.is_null());
        let detail = unsafe { CStr::from_ptr(result.detail) }
            .to_str()
            .expect("ABI detail is UTF-8");
        assert_eq!(detail, "local ownership proof is valid");
    }
}

/// Test-only entry point; never enabled in release provider builds.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_wire_and_deed(data: &[u8]) {
    protocol::fuzz_wire_and_deed(data);
}
