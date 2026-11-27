use crate::{respond, runtime, session_arg, string_arg, Session};
use apple_codesign::cryptography::{InMemoryPrivateKey, PrivateKey};
use base64::{engine::general_purpose, Engine};
use futures::future::try_join_all;
use p12_keystore::KeyStore;
use plist::{Dictionary, Value};
use plume_core::{
    developer::DeveloperSession, CertificateIdentity, MachO, MobileProvision, SettingsScope,
    SigningSettings, UnifiedSigner,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::ffi::c_char;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use x509_certificate::CapturedX509Certificate;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    App,
    AppExtension,
    Framework,
    Dylib,
}

impl TargetKind {
    fn from_path(path: &Path) -> Option<Self> {
        if path.is_file() && matches!(path.extension()?.to_str()?, "dylib" | "so") {
            return Some(Self::Dylib);
        }
        match path.extension()?.to_str()? {
            "app" => Some(Self::App),
            "appex" => Some(Self::AppExtension),
            "framework" => Some(Self::Framework),
            _ => None,
        }
    }

    fn needs_profile(self) -> bool {
        matches!(self, Self::App | Self::AppExtension)
    }
}

struct Target {
    path: PathBuf,
    kind: TargetKind,
    identifier: Option<String>,
    name: Option<String>,
    executable: Option<PathBuf>,
    /// The entitlements signed into an app's or extension's binary; `None` when the binary
    /// is unsigned (an ipa built with CODE_SIGNING_ALLOWED=NO), and for other kinds.
    entitlements: Option<Dictionary>,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
enum RegistrationResponse {
    /// The team has as many development certificates as Apple allows: one has to be revoked
    /// first, which the user has to agree to. The rest was registered, and is again when the
    /// call is repeated.
    LimitReached,
    #[serde(rename_all = "camelCase")]
    Ready {
        /// The team's development certificate for Feather, with its key: the cached one when
        /// Apple still lists it, otherwise a new one (`created`).
        p12: String,
        created: bool,
        /// How many bundles and libraries `plume_session_sign` signs.
        targets: usize,
        /// The App ID of each bundle that needs a profile, for `plume_session_download_profiles`.
        app_ids: Vec<RegisteredAppId>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisteredAppId {
    identifier: String,
    app_id_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfilesResponse {
    /// How many profiles were downloaded and embedded.
    profiles: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SigningResponse {
    signed_targets: Vec<String>,
}

struct TemporaryDirectory(PathBuf);

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn executable_for(path: &Path, info: Option<&Dictionary>, kind: TargetKind) -> Option<PathBuf> {
    if let Some(executable) = info
        .and_then(|dictionary| dictionary.get("CFBundleExecutable"))
        .and_then(Value::as_string)
    {
        return Some(path.join(executable));
    }
    if kind == TargetKind::Framework {
        return path
            .file_stem()
            .and_then(|name| name.to_str())
            .map(|name| path.join(name));
    }
    None
}

fn target_from_path(path: &Path, kind: TargetKind) -> Result<Target, String> {
    let info_path = path.join("Info.plist");
    let info = if info_path.exists() {
        Some(
            plist::Value::from_file(&info_path)
                .map_err(|error| format!("Unable to read {}: {error}", info_path.display()))?
                .into_dictionary()
                .ok_or_else(|| format!("Invalid bundle dictionary: {}", info_path.display()))?,
        )
    } else {
        None
    };
    let identifier = info
        .as_ref()
        .and_then(|dictionary| dictionary.get("CFBundleIdentifier"))
        .and_then(Value::as_string)
        .map(str::to_string);
    if kind.needs_profile() && identifier.is_none() {
        return Err(format!(
            "Missing CFBundleIdentifier in {}.",
            info_path.display()
        ));
    }
    let name = info.as_ref().and_then(|dictionary| {
        dictionary
            .get("CFBundleName")
            .or_else(|| dictionary.get("CFBundleDisplayName"))
            .and_then(Value::as_string)
            .map(str::to_string)
    });
    let executable = executable_for(path, info.as_ref(), kind);
    if executable.is_none() && kind != TargetKind::Dylib {
        return Err(format!("Missing executable in {}.", path.display()));
    }
    let entitlements = if kind.needs_profile() {
        let executable = executable.as_ref().expect("validated executable");
        MachO::new(executable)
            .map_err(|error| {
                format!(
                    "Unable to read entitlements for {}: {error}",
                    path.display()
                )
            })?
            .entitlements()
            .clone()
    } else {
        None
    };
    Ok(Target {
        path: path.to_path_buf(),
        kind,
        identifier,
        name,
        executable,
        entitlements,
    })
}

fn collect_targets(app_path: &Path) -> Result<Vec<Target>, String> {
    if TargetKind::from_path(app_path) != Some(TargetKind::App) {
        return Err("Select an extracted .app bundle.".to_string());
    }
    let mut targets = vec![target_from_path(app_path, TargetKind::App)?];
    visit_directory(app_path, &mut targets)?;
    targets.sort_by(|left, right| {
        right
            .path
            .components()
            .count()
            .cmp(&left.path.components().count())
            .then_with(|| left.path.cmp(&right.path))
    });
    Ok(targets)
}

fn is_macho(path: &Path) -> bool {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbf, 0xba, 0xfe, 0xca]
    )
}

fn visit_directory(directory: &Path, targets: &mut Vec<Target>) -> Result<(), String> {
    for entry in fs::read_dir(directory).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let file_type = entry.file_type().map_err(|error| error.to_string())?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if let Some(kind) = TargetKind::from_path(&path) {
            if file_type.is_dir() || (kind == TargetKind::Dylib && is_macho(&path)) {
                targets.push(target_from_path(&path, kind)?);
            }
        }
        if file_type.is_dir() {
            visit_directory(&path, targets)?;
        }
    }
    Ok(())
}

/// The directories `create_certificate` writes the development key into; each is removed when
/// the call ends, and `remove_leftover_certificate_directories` removes what a crash left.
const CERTIFICATE_DIRECTORY_PREFIX: &str = "plume-certificate-";

pub(crate) fn remove_leftover_certificate_directories(temporary_path: &Path) -> Result<(), String> {
    for entry in fs::read_dir(temporary_path)
        .map_err(|error| format!("Unable to read {}: {error}", temporary_path.display()))?
    {
        let path = entry.map_err(|error| error.to_string())?.path();
        let leftover = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(CERTIFICATE_DIRECTORY_PREFIX));
        if leftover {
            fs::remove_dir_all(&path)
                .map_err(|error| format!("Unable to remove {}: {error}", path.display()))?;
        }
    }
    Ok(())
}

fn pkcs8_pem(der: &[u8]) -> String {
    let encoded = general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

async fn create_certificate(
    session: &Session,
    developer: &DeveloperSession,
    team_id: &String,
    cached_p12: Option<Vec<u8>>,
    allow_certificate_reset: bool,
) -> Result<Option<(String, bool)>, String> {
    let temporary = TemporaryDirectory(
        session
            .temporary_path
            .join(format!("{CERTIFICATE_DIRECTORY_PREFIX}{}", Uuid::new_v4())),
    );
    fs::create_dir_all(&temporary.0).map_err(|error| error.to_string())?;
    if let Some(cached_p12) = cached_p12 {
        // plume_core keeps using the team's certificate whose public key matches
        // <configuration>/keys/<team>/key.pem as long as Apple lists it, and asks for a new one
        // once it is revoked or expired. The key lives in the Keychain, so it is on disk only
        // for this call.
        let (_, key) = p12_contents(&cached_p12)?;
        let key_directory = temporary.0.join("keys").join(team_id);
        fs::create_dir_all(&key_directory).map_err(|error| error.to_string())?;
        fs::write(key_directory.join("key.pem"), pkcs8_pem(&key))
            .map_err(|error| error.to_string())?;
    }
    let mut reset_requested = false;
    let mut on_certificate_reset = || {
        reset_requested = true;
        allow_certificate_reset
    };
    let identity = CertificateIdentity::new_with_session(
        developer,
        temporary.0.clone(),
        Some("Feather".to_string()),
        team_id,
        true,
        Some(&mut on_certificate_reset),
    )
    .await;
    let identity = match identity {
        Ok(identity) => identity,
        Err(_) if reset_requested && !allow_certificate_reset => return Ok(None),
        Err(error) => {
            return Err(format!(
                "Unable to prepare a development certificate: {error}"
            ))
        }
    };
    let p12 = identity
        .p12_data
        .as_ref()
        .ok_or_else(|| "The development certificate could not be exported.".to_string())?;
    Ok(Some((general_purpose::STANDARD.encode(p12), identity.new)))
}

fn cached_p12_arg(cached_p12_base64: *const c_char) -> Result<Option<Vec<u8>>, String> {
    if cached_p12_base64.is_null() {
        return Ok(None);
    }
    let encoded = unsafe { string_arg(cached_p12_base64, "certificate")? };
    general_purpose::STANDARD
        .decode(encoded)
        .map(Some)
        .map_err(|_| "The saved development certificate is invalid.".to_string())
}

/// Registers a target's App ID, and the capabilities its entitlements ask for
async fn register_app_id(
    developer: &DeveloperSession,
    team_id: &String,
    target: &Target,
) -> Result<RegisteredAppId, String> {
    let identifier = target.identifier.as_ref().expect("validated identifier");
    let name = target.name.as_ref().unwrap_or(identifier);
    let app_id = developer
        .qh_ensure_app_id(team_id, name, identifier)
        .await
        .map_err(|error| format!("Unable to register App ID {identifier}: {error}"))?;
    // As Impactor does: only a binary that carries entitlements asks for capabilities and
    // App Groups. An unsigned one gets what its App ID has on the developer portal, through
    // its profile.
    if let Some(entitlements) = &target.entitlements {
        developer
            .v1_request_capabilities_for_entitlements(team_id, identifier, entitlements)
            .await
            .map_err(|error| format!("Unable to enable capabilities for {identifier}: {error}"))?;
    }
    Ok(RegisteredAppId {
        identifier: identifier.clone(),
        app_id_id: app_id.app_id_id,
    })
}

/// Registers the App Groups the targets' entitlements list, `<group>.<team>`, and each such
/// target's own `group.<identifier>.<team>`, and assigns them to the targets' App IDs. A group
/// several targets share is registered once: two requests adding it would race.
async fn register_app_groups(
    developer: &DeveloperSession,
    team_id: &String,
    targets: &[&Target],
    app_ids: &[RegisteredAppId],
) -> Result<(), String> {
    let mut assignments = Vec::new();
    for (target, app_id) in targets.iter().zip(app_ids) {
        let Some(entitlements) = &target.entitlements else {
            continue;
        };
        let groups = entitlements
            .get("com.apple.security.application-groups")
            .and_then(Value::as_array)
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(Value::as_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if groups.is_empty() {
            continue;
        }
        let mut names = Vec::with_capacity(groups.len() + 1);
        for group in groups {
            if !group.starts_with("group.") {
                return Err(format!("Invalid App Group identifier: {group}."));
            }
            names.push(format!("{group}.{team_id}"));
        }
        names.push(format!("group.{}.{team_id}", app_id.identifier));
        assignments.push((app_id, names));
    }
    let unique: BTreeSet<&String> = assignments.iter().flat_map(|(_, names)| names).collect();
    let registered: HashMap<&String, String> =
        try_join_all(unique.into_iter().map(|name| async move {
            let group = developer
                .qh_ensure_app_group(team_id, name, name)
                .await
                .map_err(|error| format!("Unable to register App Group {name}: {error}"))?;
            Ok::<_, String>((name, group.application_group))
        }))
        .await?
        .into_iter()
        .collect();
    try_join_all(assignments.iter().map(|(app_id, names)| {
        let group_ids: Vec<String> = names.iter().map(|name| registered[name].clone()).collect();
        async move {
            developer
                .qh_assign_app_group(team_id, &app_id.app_id_id, &group_ids)
                .await
                .map_err(|error| {
                    format!(
                        "Unable to assign App Groups to {}: {error}",
                        app_id.identifier
                    )
                })
        }
    }))
    .await?;
    Ok(())
}

/// Checks the team's development certificate and registers this device and every target's
/// App ID, capabilities and App Groups with Apple. The certificate, the device and the App IDs
/// do not depend on each other and are done at the same time; the profiles, which list the
/// certificate and the device, come after, from `plume_session_download_profiles`.
#[no_mangle]
pub extern "C" fn plume_session_register(
    handle: u64,
    app_path: *const c_char,
    team_id: *const c_char,
    device_udid: *const c_char,
    device_name: *const c_char,
    cached_p12_base64: *const c_char,
    allow_certificate_reset: bool,
) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let app_path = PathBuf::from(unsafe { string_arg(app_path, "app path")? });
        let team_id = unsafe { string_arg(team_id, "team ID")? }.to_string();
        let device_udid = unsafe { string_arg(device_udid, "device UDID")? }.to_string();
        let device_name = unsafe { string_arg(device_name, "device name")? }.to_string();
        let cached_p12 = cached_p12_arg(cached_p12_base64)?;
        let targets = collect_targets(&app_path)?;
        let profiled: Vec<&Target> = targets
            .iter()
            .filter(|target| target.kind.needs_profile())
            .collect();
        let state = session.state();
        let developer = state
            .developer
            .as_ref()
            .ok_or_else(|| "Sign in to an Apple Account first.".to_string())?;
        runtime().block_on(async {
            let certificate = create_certificate(
                session,
                developer,
                &team_id,
                cached_p12,
                allow_certificate_reset,
            );
            let device = async {
                developer
                    .qh_ensure_device(&team_id, &device_name, &device_udid)
                    .await
                    .map_err(|error| format!("Unable to register this device: {error}"))
            };
            let app_ids = try_join_all(
                profiled
                    .iter()
                    .map(|target| register_app_id(developer, &team_id, target)),
            );
            let (certificate, device, app_ids) = futures::join!(certificate, device, app_ids);
            device?;
            let app_ids = app_ids?;
            let Some((p12, created)) = certificate? else {
                return Ok(RegistrationResponse::LimitReached);
            };
            register_app_groups(developer, &team_id, &profiled, &app_ids).await?;
            Ok(RegistrationResponse::Ready {
                p12,
                created,
                targets: targets.len(),
                app_ids,
            })
        })
    }))
}

/// Downloads every target's profile, all at once, checks it is the target's and holds the
/// entitlements the target's binary carries, and embeds it. A profile is downloaded on every
/// signing: it has what the App ID has on the developer portal now.
#[no_mangle]
pub extern "C" fn plume_session_download_profiles(
    handle: u64,
    app_path: *const c_char,
    team_id: *const c_char,
    app_ids_json: *const c_char,
) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let session = unsafe { session_arg(handle)? };
        let app_path = PathBuf::from(unsafe { string_arg(app_path, "app path")? });
        let team_id = unsafe { string_arg(team_id, "team ID")? }.to_string();
        let app_ids: Vec<RegisteredAppId> =
            serde_json::from_str(unsafe { string_arg(app_ids_json, "App IDs")? })
                .map_err(|error| format!("Invalid App IDs: {error}"))?;
        let targets = collect_targets(&app_path)?;
        let state = session.state();
        let developer = state
            .developer
            .as_ref()
            .ok_or_else(|| "Sign in to an Apple Account first.".to_string())?;
        let profiles = runtime().block_on(try_join_all(
            targets
                .iter()
                .filter(|target| target.kind.needs_profile())
                .map(|target| download_profile(developer, &team_id, target, &app_ids)),
        ))?;
        Ok(ProfilesResponse {
            profiles: profiles.len(),
        })
    }))
}

async fn download_profile(
    developer: &DeveloperSession,
    team_id: &String,
    target: &Target,
    app_ids: &[RegisteredAppId],
) -> Result<(), String> {
    let identifier = target.identifier.as_ref().expect("validated identifier");
    let app_id = app_ids
        .iter()
        .find(|app_id| &app_id.identifier == identifier)
        .ok_or_else(|| format!("No App ID was registered for {identifier}."))?;
    let profile = developer
        .qh_get_profile(team_id, &app_id.app_id_id)
        .await
        .map_err(|error| format!("Unable to download a profile for {identifier}: {error}"))?
        .provisioning_profile;
    let provision = MobileProvision::load_with_bytes(profile.encoded_profile.as_ref().to_vec())
        .map_err(|error| format!("Invalid provisioning profile for {identifier}: {error}"))?;
    if provision.bundle_id().as_deref() != Some(identifier.as_str()) {
        return Err(format!(
            "Apple returned a profile that does not match {identifier}."
        ));
    }
    for key in target.entitlements.iter().flat_map(Dictionary::keys) {
        if matches!(
            key.as_str(),
            "application-identifier"
                | "com.apple.developer.team-identifier"
                | "keychain-access-groups"
        ) {
            continue;
        }
        if !provision.entitlements().contains_key(key) {
            return Err(format!(
                "The profile for {identifier} is missing the required entitlement {key}."
            ));
        }
    }
    fs::write(
        target.path.join("embedded.mobileprovision"),
        profile.encoded_profile.as_ref(),
    )
    .map_err(|error| error.to_string())
}

/// The certificate (DER) and its PKCS#8 key (DER) in the P12 that `create_certificate`
/// exported. plume_core writes it with p12-keystore (PBES2 with AES-256, HMAC-SHA256), which
/// apple-codesign's `parse_pfx_data` cannot read: it only knows the legacy SHA-1/3DES/RC2 scheme.
fn p12_contents(p12: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let keystore = KeyStore::from_pkcs12(p12, "")
        .map_err(|error| format!("Unable to open the saved development certificate: {error}"))?;
    let (_, chain) = keystore
        .private_key_chain()
        .expect("plume_core exports the development certificate with its private key");
    Ok((chain.chain()[0].as_der().to_vec(), chain.key().to_vec()))
}

fn signing_identity(p12: &[u8]) -> Result<(CapturedX509Certificate, InMemoryPrivateKey), String> {
    let (certificate, key) = p12_contents(p12)?;
    let certificate = CapturedX509Certificate::from_der(certificate)
        .map_err(|error| format!("Unable to read the saved development certificate: {error}"))?;
    let key = InMemoryPrivateKey::from_pkcs8_der(&key)
        .map_err(|error| format!("Unable to read the saved development key: {error}"))?;
    Ok((certificate, key))
}

#[no_mangle]
pub extern "C" fn plume_session_sign(
    app_path: *const c_char,
    p12_base64: *const c_char,
) -> *mut c_char {
    respond(std::panic::AssertUnwindSafe(|| {
        let app_path = PathBuf::from(unsafe { string_arg(app_path, "app path")? });
        let p12_base64 = unsafe { string_arg(p12_base64, "certificate")? };
        let p12 = Zeroizing::new(
            general_purpose::STANDARD
                .decode(p12_base64)
                .map_err(|_| "The saved development certificate is invalid.".to_string())?,
        );
        let (certificate, key) = signing_identity(&p12)?;
        let targets = collect_targets(&app_path)?;
        let mut settings = SigningSettings::default();
        settings.set_signing_key(key.as_key_info_signer(), certificate);
        settings.chain_apple_certificates();
        settings.set_team_id_from_signing_certificate();
        settings.set_for_notarization(false);
        settings.set_shallow(true);
        let empty_entitlements = plist_xml(&Value::Dictionary(Dictionary::new()))?;
        let mut signed_targets = Vec::new();

        for target in &targets {
            let mut entitlements = empty_entitlements.clone();
            if target.kind.needs_profile() {
                let identifier = target.identifier.as_ref().expect("validated identifier");
                let profile_path = target.path.join("embedded.mobileprovision");
                let mut profile = MobileProvision::load_with_path(&profile_path)
                    .map_err(|error| format!("Missing profile for {identifier}: {error}"))?;
                if profile.bundle_id().as_deref() != Some(identifier.as_str()) {
                    return Err(format!("The embedded profile does not match {identifier}."));
                }
                // As Impactor does: the profile's entitlements, merged with the binary's when it
                // has any; an unsigned binary is signed with the profile's as they are.
                if target.entitlements.is_some() {
                    let executable = target.executable.clone().expect("validated executable");
                    profile
                        .merge_entitlements(executable, identifier)
                        .map_err(|error| {
                            format!("Unable to merge the entitlements of {identifier}: {error}")
                        })?;
                }
                entitlements = plist_xml(&Value::Dictionary(profile.entitlements().clone()))?;
            }
            settings
                .set_entitlements_xml(SettingsScope::Main, entitlements)
                .map_err(|error| error.to_string())?;
            UnifiedSigner::new(settings.clone())
                .sign_path_in_place(&target.path)
                .map_err(|error| format!("Unable to sign {}: {error}", target.path.display()))?;
            signed_targets.push(target.path.display().to_string());
        }
        key.finish().map_err(|error| error.to_string())?;
        Ok(SigningResponse { signed_targets })
    }))
}

fn plist_xml(value: &Value) -> Result<String, String> {
    let mut bytes = Vec::new();
    value
        .to_writer_xml(&mut bytes)
        .map_err(|error| error.to_string())?;
    String::from_utf8(bytes).map_err(|error| error.to_string())
}
