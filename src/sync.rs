use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{validate_profile_name, BastionConfig};
use crate::{create_dir_safely, validate_within_root, write_file_safely, PortableLayout};

pub const SYNC_FORMAT_VERSION: u32 = 1;
const MANIFEST_FILE: &str = "manifest.v1";
const BASELINE_FILE: &str = "sync_baseline.v1";
const STATE_FILE: &str = "sync_records.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPlatform {
    Linux,
    Android,
}

impl SyncPlatform {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "linux" => Ok(Self::Linux),
            "android" => Ok(Self::Android),
            _ => Err(format!(
                "unsupported sync platform '{s}'; expected 'linux' or 'android'"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Android => "android",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncCategory {
    Bookmarks,
    Preferences,
    ProfileSettings,
    UserData,
}

impl SyncCategory {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "bookmarks" => Ok(Self::Bookmarks),
            "preferences" => Ok(Self::Preferences),
            "profile_settings" => Ok(Self::ProfileSettings),
            "user_data" => Ok(Self::UserData),
            _ => Err(format!("unsupported sync category '{s}'")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bookmarks => "bookmarks",
            Self::Preferences => "preferences",
            Self::ProfileSettings => "profile_settings",
            Self::UserData => "user_data",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    AbortOnConflict,
    KeepLocal,
    AcceptIncoming,
}

impl ConflictPolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "abort-on-conflict" => Ok(Self::AbortOnConflict),
            "keep-local" => Ok(Self::KeepLocal),
            "accept-incoming" => Ok(Self::AcceptIncoming),
            _ => Err(format!(
                "unknown conflict policy '{s}'; expected abort-on-conflict, keep-local, or accept-incoming"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRecord {
    pub id: String,
    pub category: SyncCategory,
    pub key: String,
    pub value: String,
    pub revision: u64,
    pub deleted: bool,
    pub sha256: String,
}

impl SyncRecord {
    pub fn new(
        id: String,
        category: SyncCategory,
        key: String,
        value: String,
        revision: u64,
        deleted: bool,
    ) -> Result<Self, String> {
        validate_record_id(&id)?;
        reject_secret_fields(&key, &value)?;
        let digest = compute_record_digest(&id, category, &key, &value, revision, deleted);
        Ok(Self {
            id,
            category,
            key,
            value,
            revision,
            deleted,
            sha256: digest,
        })
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        validate_record_id(&self.id)?;
        reject_secret_fields(&self.key, &self.value)?;
        let expected = compute_record_digest(
            &self.id,
            self.category,
            &self.key,
            &self.value,
            self.revision,
            self.deleted,
        );
        if self.sha256 != expected {
            return Err(format!(
                "integrity check failed for sync record '{}': SHA-256 mismatch",
                self.id
            ));
        }
        Ok(())
    }
}

/// Unsigned local synchronization bundle metadata.
/// `bundle_sha256` verifies data integrity only and does NOT authenticate bundle origin/sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncBundle {
    pub format_version: u32,
    pub source_platform: SyncPlatform,
    pub profile_name: String,
    pub records: Vec<SyncRecord>,
    pub bundle_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub applied_count: usize,
    pub conflict_count: usize,
    pub resolved_conflicts: usize,
    /// Integrity verification only; does not imply cryptographic sender authentication.
    pub integrity_verified: bool,
}

pub fn validate_record_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 {
        return Err(String::from("sync record id must be 1..=128 characters"));
    }
    if id.contains('\n') || id.contains('\r') || id.contains('|') {
        return Err(format!("invalid characters in sync record id '{id}'"));
    }
    Ok(())
}

fn reject_secret_fields(key: &str, value: &str) -> Result<(), String> {
    let k_lower = key.to_ascii_lowercase();
    let forbidden_tokens = [
        "password",
        "passwd",
        "secret",
        "token",
        "cookie",
        "session_id",
        "sessionid",
        "auth",
        "credential",
        "private_key",
        "api_key",
    ];
    for forbidden in forbidden_tokens {
        if k_lower.contains(forbidden) {
            return Err(format!(
                "refusing to synchronize sensitive/secret key '{key}'"
            ));
        }
    }
    let v_lower = value.to_ascii_lowercase();
    if v_lower.contains("bearer ") || v_lower.contains("password=") {
        return Err(format!(
            "refusing to synchronize value containing secret/auth material for key '{key}'"
        ));
    }
    Ok(())
}

fn compute_record_digest(
    id: &str,
    category: SyncCategory,
    key: &str,
    value: &str,
    revision: u64,
    deleted: bool,
) -> String {
    let canonical = format!(
        "id={id}|cat={}|key={key}|val={value}|rev={revision}|del={deleted}",
        category.as_str()
    );
    sha256_bytes(canonical.as_bytes())
}

fn compute_bundle_digest(
    format_version: u32,
    source_platform: SyncPlatform,
    profile_name: &str,
    records: &[SyncRecord],
) -> String {
    let mut payload = format!(
        "ver={format_version}|plat={}|prof={profile_name}|count={}\n",
        source_platform.as_str(),
        records.len()
    );
    for rec in records {
        payload.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}\n",
            rec.id,
            rec.category.as_str(),
            rec.key,
            rec.value,
            rec.revision,
            rec.deleted,
            rec.sha256
        ));
    }
    sha256_bytes(payload.as_bytes())
}

pub fn build_bundle(
    source_platform: SyncPlatform,
    profile_name: &str,
    mut records: Vec<SyncRecord>,
) -> Result<SyncBundle, String> {
    validate_profile_name(profile_name)?;
    for rec in &records {
        rec.verify_integrity()?;
    }
    records.sort_by(|a, b| a.id.cmp(&b.id));
    let bundle_sha256 =
        compute_bundle_digest(SYNC_FORMAT_VERSION, source_platform, profile_name, &records);
    Ok(SyncBundle {
        format_version: SYNC_FORMAT_VERSION,
        source_platform,
        profile_name: profile_name.to_string(),
        records,
        bundle_sha256,
    })
}

pub fn verify_bundle_integrity(bundle: &SyncBundle) -> Result<(), String> {
    if bundle.format_version != SYNC_FORMAT_VERSION {
        return Err(format!(
            "unsupported sync format version {}; expected {}",
            bundle.format_version, SYNC_FORMAT_VERSION
        ));
    }
    validate_profile_name(&bundle.profile_name)?;
    for rec in &bundle.records {
        rec.verify_integrity()?;
    }
    let expected = compute_bundle_digest(
        bundle.format_version,
        bundle.source_platform,
        &bundle.profile_name,
        &bundle.records,
    );
    if bundle.bundle_sha256 != expected {
        return Err(String::from("bundle SHA-256 integrity verification failed"));
    }
    Ok(())
}

fn serialize_records(records: &[SyncRecord]) -> String {
    let mut out = String::new();
    for r in records {
        out.push_str(&format!(
            "id={}|cat={}|key={}|val={}|rev={}|del={}|sha256={}\n",
            r.id,
            r.category.as_str(),
            escape_field(&r.key),
            escape_field(&r.value),
            r.revision,
            r.deleted,
            r.sha256
        ));
    }
    out
}

fn escape_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unescape_field(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n) => out.push(n),
                None => return Err(String::from("trailing escape in serialized sync field")),
            }
        } else if c == '%' {
            let rest: String = chars.by_ref().take(2).collect();
            match rest.as_str() {
                "7C" => out.push('|'),
                "0A" => out.push('\n'),
                "0D" => out.push('\r'),
                other => return Err(format!("invalid percent escape '%{other}' in sync field")),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_records_lines(raw: &str) -> Result<Vec<SyncRecord>, String> {
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let lno = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 7 {
            return Err(format!("line {lno}: invalid record field count"));
        }
        let id = parts[0]
            .strip_prefix("id=")
            .ok_or_else(|| format!("line {lno}: missing id="))?
            .to_string();
        let cat_str = parts[1]
            .strip_prefix("cat=")
            .ok_or_else(|| format!("line {lno}: missing cat="))?;
        let key_enc = parts[2]
            .strip_prefix("key=")
            .ok_or_else(|| format!("line {lno}: missing key="))?;
        let val_enc = parts[3]
            .strip_prefix("val=")
            .ok_or_else(|| format!("line {lno}: missing val="))?;
        let rev_str = parts[4]
            .strip_prefix("rev=")
            .ok_or_else(|| format!("line {lno}: missing rev="))?;
        let del_str = parts[5]
            .strip_prefix("del=")
            .ok_or_else(|| format!("line {lno}: missing del="))?;
        let sha256 = parts[6]
            .strip_prefix("sha256=")
            .ok_or_else(|| format!("line {lno}: missing sha256="))?
            .to_string();

        let category = SyncCategory::parse(cat_str)?;
        let key = unescape_field(key_enc)?;
        let value = unescape_field(val_enc)?;
        let revision = rev_str
            .parse::<u64>()
            .map_err(|e| format!("line {lno}: invalid revision '{rev_str}': {e}"))?;
        let deleted = match del_str {
            "true" => true,
            "false" => false,
            _ => return Err(format!("line {lno}: invalid deleted flag '{del_str}'")),
        };

        let rec = SyncRecord {
            id,
            category,
            key,
            value,
            revision,
            deleted,
            sha256,
        };
        rec.verify_integrity()?;
        records.push(rec);
    }
    Ok(records)
}

pub fn write_bundle_dir(
    layout: &PortableLayout,
    bundle_dir: &Path,
    bundle: &SyncBundle,
) -> Result<(), String> {
    verify_bundle_integrity(bundle)?;
    let validated_dir = validate_within_root(&layout.root, bundle_dir)?;
    create_dir_safely(&layout.root, &validated_dir)?;

    let manifest_body = format!(
        "format_version={}\nsource_platform={}\nprofile_name={}\nrecord_count={}\nbundle_sha256={}\n",
        bundle.format_version,
        bundle.source_platform.as_str(),
        bundle.profile_name,
        bundle.records.len(),
        bundle.bundle_sha256
    );
    write_file_safely(
        &layout.root,
        &validated_dir.join(MANIFEST_FILE),
        manifest_body.as_bytes(),
        false,
    )?;
    write_file_safely(
        &layout.root,
        &validated_dir.join("records.v1"),
        serialize_records(&bundle.records).as_bytes(),
        false,
    )?;
    Ok(())
}

pub fn read_bundle_dir(layout: &PortableLayout, bundle_dir: &Path) -> Result<SyncBundle, String> {
    let validated_dir = validate_within_root(&layout.root, bundle_dir)?;
    let manifest_path = validated_dir.join(MANIFEST_FILE);
    let records_path = validated_dir.join("records.v1");

    let manifest_raw = fs::read_to_string(&manifest_path).map_err(|e| {
        format!(
            "failed reading sync manifest '{}': {e}",
            manifest_path.display()
        )
    })?;
    let records_raw = fs::read_to_string(&records_path).map_err(|e| {
        format!(
            "failed reading sync records '{}': {e}",
            records_path.display()
        )
    })?;

    let mut format_version: Option<u32> = None;
    let mut source_platform: Option<SyncPlatform> = None;
    let mut profile_name: Option<String> = None;
    let mut expected_count: Option<usize> = None;
    let mut bundle_sha256: Option<String> = None;

    for line in manifest_raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("malformed manifest entry '{line}'"))?;
        match k {
            "format_version" => {
                format_version = Some(
                    v.parse::<u32>()
                        .map_err(|e| format!("invalid format_version '{v}': {e}"))?,
                );
            }
            "source_platform" => source_platform = Some(SyncPlatform::parse(v)?),
            "profile_name" => profile_name = Some(v.to_string()),
            "record_count" => {
                expected_count = Some(
                    v.parse::<usize>()
                        .map_err(|e| format!("invalid record_count '{v}': {e}"))?,
                );
            }
            "bundle_sha256" => bundle_sha256 = Some(v.to_string()),
            _ => return Err(format!("unknown manifest key '{k}'")),
        }
    }

    let records = parse_records_lines(&records_raw)?;
    if let Some(cnt) = expected_count {
        if cnt != records.len() {
            return Err(format!(
                "manifest record_count {} does not match parsed records {}",
                cnt,
                records.len()
            ));
        }
    }

    let bundle = SyncBundle {
        format_version: format_version.ok_or_else(|| String::from("missing format_version"))?,
        source_platform: source_platform
            .ok_or_else(|| String::from("missing source_platform"))?,
        profile_name: profile_name.ok_or_else(|| String::from("missing profile_name"))?,
        records,
        bundle_sha256: bundle_sha256.ok_or_else(|| String::from("missing bundle_sha256"))?,
    };
    verify_bundle_integrity(&bundle)?;
    Ok(bundle)
}

pub fn collect_profile_records(
    layout: &PortableLayout,
    profile_name: &str,
    cfg: &BastionConfig,
) -> Result<Vec<SyncRecord>, String> {
    let profile_dir = crate::config::ensure_profile_dir(layout, profile_name)?;
    let state_path = profile_dir.join(STATE_FILE);
    let mut records = if fs::symlink_metadata(&state_path).is_ok() {
        let raw = fs::read_to_string(&state_path)
            .map_err(|e| format!("failed reading profile sync state: {e}"))?;
        parse_records_lines(&raw)?
    } else {
        Vec::new()
    };

    let pref_rec = SyncRecord::new(
        String::from("pref-homepage"),
        SyncCategory::Preferences,
        String::from("preferences.homepage"),
        cfg.preferences.homepage.clone(),
        1,
        false,
    )?;
    upsert_record_by_id(&mut records, pref_rec);

    let prof_rec = SyncRecord::new(
        String::from("prof-theme"),
        SyncCategory::ProfileSettings,
        String::from("appearance.theme"),
        cfg.appearance.theme.as_str().to_string(),
        1,
        false,
    )?;
    upsert_record_by_id(&mut records, prof_rec);

    records.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(records)
}

fn upsert_record_by_id(records: &mut Vec<SyncRecord>, rec: SyncRecord) {
    if let Some(existing) = records.iter_mut().find(|r| r.id == rec.id) {
        *existing = rec;
    } else {
        records.push(rec);
    }
}

/// Applies an integrity-checked bundle to a target profile using baseline-aware conflict
/// detection, staging in `temp/`, and atomic rollback if any step fails.
pub fn apply_bundle_to_profile(
    layout: &PortableLayout,
    target_profile: &str,
    incoming: &SyncBundle,
    policy: ConflictPolicy,
    allow_existing_profile_overwrite: bool,
) -> Result<SyncReport, String> {
    verify_bundle_integrity(incoming)?;
    validate_profile_name(target_profile)?;

    let profiles_dir = layout.managed_dir("profiles")?;
    create_dir_safely(&layout.root, profiles_dir)?;
    let target_dir = validate_within_root(&layout.root, &profiles_dir.join(target_profile))?;

    let target_exists = fs::symlink_metadata(&target_dir).is_ok();
    if target_exists && !allow_existing_profile_overwrite {
        return Err(format!(
            "target profile '{}' already exists; pass explicit overwrite authorization to apply sync bundle",
            target_profile
        ));
    }

    create_dir_safely(&layout.root, &target_dir)?;

    let state_path = target_dir.join(STATE_FILE);
    let baseline_path = target_dir.join(BASELINE_FILE);

    let local_records: Vec<SyncRecord> = if fs::symlink_metadata(&state_path).is_ok() {
        let raw = fs::read_to_string(&state_path)
            .map_err(|e| format!("failed reading current profile records: {e}"))?;
        parse_records_lines(&raw)?
    } else {
        Vec::new()
    };

    let baseline_records: Vec<SyncRecord> = if fs::symlink_metadata(&baseline_path).is_ok() {
        let raw = fs::read_to_string(&baseline_path)
            .map_err(|e| format!("failed reading sync baseline: {e}"))?;
        parse_records_lines(&raw)?
    } else {
        Vec::new()
    };

    let mut local_map: BTreeMap<String, SyncRecord> = BTreeMap::new();
    for r in local_records {
        local_map.insert(r.id.clone(), r);
    }

    let mut baseline_map: BTreeMap<String, SyncRecord> = BTreeMap::new();
    for r in baseline_records {
        baseline_map.insert(r.id.clone(), r);
    }

    let mut incoming_map: BTreeMap<String, SyncRecord> = BTreeMap::new();
    for r in &incoming.records {
        incoming_map.insert(r.id.clone(), r.clone());
    }

    let mut all_ids = BTreeMap::new();
    for k in local_map.keys() {
        all_ids.insert(k.clone(), ());
    }
    for k in incoming_map.keys() {
        all_ids.insert(k.clone(), ());
    }

    let mut merged: BTreeMap<String, SyncRecord> = BTreeMap::new();
    let mut conflict_count = 0usize;
    let mut resolved_conflicts = 0usize;
    let mut applied_count = 0usize;

    for id in all_ids.keys() {
        let base = baseline_map.get(id);
        let loc = local_map.get(id);
        let inc = incoming_map.get(id);

        match (loc, inc) {
            (Some(l), Some(i)) => {
                if l == i {
                    merged.insert(id.clone(), l.clone());
                } else {
                    let loc_changed = base.map_or(true, |b| b != l);
                    let inc_changed = base.map_or(true, |b| b != i);
                    if loc_changed && inc_changed {
                        conflict_count += 1;
                        match policy {
                            ConflictPolicy::AbortOnConflict => {
                                return Err(format!(
                                    "conflict detected on record '{}': modified both locally and in incoming bundle",
                                    id
                                ));
                            }
                            ConflictPolicy::KeepLocal => {
                                merged.insert(id.clone(), l.clone());
                                resolved_conflicts += 1;
                            }
                            ConflictPolicy::AcceptIncoming => {
                                merged.insert(id.clone(), i.clone());
                                resolved_conflicts += 1;
                                applied_count += 1;
                            }
                        }
                    } else if inc_changed {
                        merged.insert(id.clone(), i.clone());
                        applied_count += 1;
                    } else {
                        merged.insert(id.clone(), l.clone());
                    }
                }
            }
            (None, Some(i)) => {
                merged.insert(id.clone(), i.clone());
                applied_count += 1;
            }
            (Some(l), None) => {
                let loc_changed = base.map_or(true, |b| b != l);
                if base.is_some() && !loc_changed {
                    // Absent from incoming after baseline implies deleted/removed in incoming.
                    applied_count += 1;
                } else if loc_changed {
                    conflict_count += 1;
                    match policy {
                        ConflictPolicy::AbortOnConflict => {
                            return Err(format!(
                                "conflict detected on record '{}': modified locally while absent from incoming bundle",
                                id
                            ));
                        }
                        ConflictPolicy::KeepLocal => {
                            merged.insert(id.clone(), l.clone());
                            resolved_conflicts += 1;
                        }
                        ConflictPolicy::AcceptIncoming => {
                            resolved_conflicts += 1;
                            applied_count += 1;
                        }
                    }
                } else {
                    merged.insert(id.clone(), l.clone());
                }
            }
            (None, None) => {}
        }
    }

    let final_records: Vec<SyncRecord> = merged.into_values().collect();
    let new_baseline_records: Vec<SyncRecord> = final_records.clone();

    // Stage in temp/ before updating profile state, with rollback snapshot.
    let temp_root = layout.managed_dir("temp")?;
    create_dir_safely(&layout.root, temp_root)?;
    let stage_dir = validate_within_root(
        &layout.root,
        &temp_root.join(format!("sync_stage_{target_profile}")),
    )?;
    if fs::symlink_metadata(&stage_dir).is_ok() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|e| format!("failed cleaning previous stage dir: {e}"))?;
    }
    create_dir_safely(&layout.root, &stage_dir)?;

    let staged_state = stage_dir.join(STATE_FILE);
    let staged_baseline = stage_dir.join(BASELINE_FILE);
    write_file_safely(
        &layout.root,
        &staged_state,
        serialize_records(&final_records).as_bytes(),
        false,
    )?;
    write_file_safely(
        &layout.root,
        &staged_baseline,
        serialize_records(&new_baseline_records).as_bytes(),
        false,
    )?;

    let prev_state = fs::read(&state_path).ok();
    let prev_baseline = fs::read(&baseline_path).ok();

    let commit_result = (|| -> Result<(), String> {
        let staged_state_bytes =
            fs::read(&staged_state).map_err(|e| format!("failed reading staged state: {e}"))?;
        let staged_base_bytes = fs::read(&staged_baseline)
            .map_err(|e| format!("failed reading staged baseline: {e}"))?;
        write_file_safely(&layout.root, &state_path, &staged_state_bytes, false)?;
        write_file_safely(&layout.root, &baseline_path, &staged_base_bytes, false)?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&stage_dir);

    if let Err(err) = commit_result {
        // Best-effort rollback to prior snapshot.
        match prev_state {
            Some(bytes) => {
                let _ = write_file_safely(&layout.root, &state_path, &bytes, false);
            }
            None => {
                let _ = fs::remove_file(&state_path);
            }
        }
        match prev_baseline {
            Some(bytes) => {
                let _ = write_file_safely(&layout.root, &baseline_path, &bytes, false);
            }
            None => {
                let _ = fs::remove_file(&baseline_path);
            }
        }
        return Err(format!(
            "sync commit failed, rolled back profile state: {err}"
        ));
    }

    Ok(SyncReport {
        applied_count,
        conflict_count,
        resolved_conflicts,
        integrity_verified: true,
    })
}

pub fn sha256_bytes(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h0] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h0
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h0 = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(h0);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn bundle_path_arg(p: &str) -> PathBuf {
    PathBuf::from(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = env::temp_dir().join(format!("bastion_sync_{label}_{}_{}", process::id(), nanos));
        fs::create_dir_all(&p).unwrap();
        fs::canonicalize(&p).unwrap()
    }

    #[test]
    fn rejects_secret_records() {
        let err = SyncRecord::new(
            String::from("r1"),
            SyncCategory::UserData,
            String::from("user_password"),
            String::from("hunter2"),
            1,
            false,
        )
        .unwrap_err();
        assert!(err.contains("secret"));
    }

    #[test]
    fn detects_conflict_and_respects_policies() {
        let root = temp_root("conflict");
        let exe = root.join("bastion");
        fs::write(&exe, b"").unwrap();
        let layout = PortableLayout::discover_from_exe(&exe).unwrap();
        layout.ensure_initialized().unwrap();

        let r_base = SyncRecord::new(
            String::from("bm-1"),
            SyncCategory::Bookmarks,
            String::from("https://example.org"),
            String::from("Example"),
            1,
            false,
        )
        .unwrap();
        let initial_bundle =
            build_bundle(SyncPlatform::Linux, "default", vec![r_base.clone()]).unwrap();
        apply_bundle_to_profile(
            &layout,
            "default",
            &initial_bundle,
            ConflictPolicy::AbortOnConflict,
            false,
        )
        .unwrap();

        // Mutate local record and incoming record differently since baseline.
        let profile_dir = root.join("profiles").join("default");
        let local_mod = SyncRecord::new(
            String::from("bm-1"),
            SyncCategory::Bookmarks,
            String::from("https://example.org"),
            String::from("Local Title"),
            2,
            false,
        )
        .unwrap();
        fs::write(
            profile_dir.join(STATE_FILE),
            serialize_records(&[local_mod]).as_bytes(),
        )
        .unwrap();

        let remote_mod = SyncRecord::new(
            String::from("bm-1"),
            SyncCategory::Bookmarks,
            String::from("https://example.org"),
            String::from("Remote Title"),
            2,
            false,
        )
        .unwrap();
        let incoming = build_bundle(SyncPlatform::Android, "mobile", vec![remote_mod]).unwrap();

        assert!(apply_bundle_to_profile(
            &layout,
            "default",
            &incoming,
            ConflictPolicy::AbortOnConflict,
            true,
        )
        .is_err());

        let rep = apply_bundle_to_profile(
            &layout,
            "default",
            &incoming,
            ConflictPolicy::KeepLocal,
            true,
        )
        .unwrap();
        assert_eq!(rep.conflict_count, 1);
        assert_eq!(rep.resolved_conflicts, 1);

        let after_raw = fs::read_to_string(profile_dir.join(STATE_FILE)).unwrap();
        assert!(after_raw.contains("Local Title"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_tampered_record_sha256() {
        let mut rec = SyncRecord::new(
            String::from("bm-2"),
            SyncCategory::Bookmarks,
            String::from("https://rust-lang.org"),
            String::from("Rust"),
            1,
            false,
        )
        .unwrap();
        rec.value = String::from("Tampered");
        assert!(rec.verify_integrity().is_err());
    }
}
