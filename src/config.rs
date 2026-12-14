//! Strict local service configuration and private-file boundary checks.
use crate::domain::Fault;
use serde::Deserialize;
use std::{
    fs,
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// Maximum accepted configuration or credential file size in bytes.
const MAX_CONFIG: u64 = 65_536;

/// Explicit operator-provisioned endpoints; none of these values identifies a caller.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Resident's absolute private Unix socket path.
    pub socket_path: PathBuf,
    /// Resident's absolute SQLite path, under an owner-only directory.
    pub database_path: PathBuf,
    /// Required local UID for the resident, Bridge endpoints and private credentials.
    pub expected_uid: u32,
    /// Bridge adapter endpoint used by the actual MCP process to register calls.
    pub bridge_registration_socket: PathBuf,
    /// Bridge core endpoint used to consume fresh assertions and deliver effects.
    pub bridge_core_socket: PathBuf,
    /// Owner-only producer credential file; never a tool argument or environment token.
    pub bridge_credential_file: PathBuf,
    /// Provisioned Bridge producer ID; also frozen into every publication.
    pub bridge_producer_id: String,
    /// Exact configured audience required on every consumed assertion.
    pub bridge_audience: String,
    /// Absolute canonical Bridge managed server executable, explicitly pinned by the operator.
    pub bridge_server_executable: PathBuf,
    /// Lowercase SHA-256 of that exact Bridge managed server build.
    pub bridge_server_sha256: String,
    /// Optional separately authorized Bridge host-observation endpoint.
    pub bridge_observer_socket: Option<PathBuf>,
    /// Optional owner-only credential carrying the separate observation grant.
    pub bridge_observer_credential_file: Option<PathBuf>,
    /// Optional separate owner read-only Pool grant; absence disables owner observation.
    pub owner_observer_credential_file: Option<PathBuf>,
    /// Optional resident Run public API; absence leaves external-agent pools usable.
    pub run_socket: Option<PathBuf>,
    /// Optional trusted Linux Run server UID; absent keeps the same-user private socket policy.
    pub run_peer_uid: Option<u32>,
    /// Optional Agent Quota snapshot socket.
    pub quota_socket: Option<PathBuf>,
    /// Optional Quota service UID. Omission requires the Pool service UID.
    pub quota_peer_uid: Option<u32>,
    /// Globally permit quota-triggered chat seat recovery. Defaults to true.
    #[serde(default = "crate::chat_recovery::enabled_by_default")]
    pub auto_resume: bool,
    /// Minimum idle time for an automatic chat owner notice, in seconds.
    #[serde(default = "default_stall_threshold_secs")]
    pub stall_threshold_secs: u32,
    /// Lifetime of a newly frozen ordinary Bridge publication, in seconds.
    #[serde(default = "default_notice_ttl_secs")]
    pub notice_ttl_secs: u32,
    /// Optional separately provisioned Run reader for managed outcome and namespace operations.
    pub managed_run_reader: Option<ManagedRunReader>,
    /// Optional separately provisioned private Run attempt transport; absence disables it.
    pub managed_run_transport: Option<ManagedRunTransport>,
    /// Optional group-accessible read-only observer endpoint; absence binds nothing.
    pub observer_socket: Option<ObserverSocket>,
    /// Optional group owner ingress for ordinary Run chats.
    pub owner_ingress: Option<OwnerIngress>,
}
/// Linux-only group socket whose peers are admitted by kernel UID alone.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserverSocket {
    /// Absolute socket path in an existing directory owned by `expected_uid` or root that
    /// group and other cannot write and other cannot access.
    pub path: PathBuf,
    /// Numeric group given to the socket; the resident must be a member of it.
    pub gid: u32,
    /// Socket mode, 0o660 (default) or 0o600.
    #[serde(default = "observer_socket_mode")]
    pub mode: u32,
    /// Allowlisted peer UIDs. Other connections are refused before their request is read.
    pub allowed_uids: Vec<u32>,
}
/// Owner socket and the Bridge destinations provisioned for its allowed peers.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerIngress {
    /// Reuses the observer socket path, permissions and peer admission settings.
    #[serde(flatten)]
    pub socket: ObserverSocket,
    /// Host ID from the local Bridge adapter configuration.
    pub host_id: Option<String>,
    /// Bridge native stores keyed by decimal owner UID.
    #[serde(default)]
    pub stores: std::collections::BTreeMap<String, OwnerStores>,
}

/// The independent Bridge store namespaces for an owner's two harnesses.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerStores {
    /// Claude Code native store namespace.
    #[serde(rename = "claude-code")]
    pub claude_code: Option<String>,
    /// Codex native store namespace.
    pub codex: Option<String>,
}

impl OwnerIngress {
    /// Checks socket settings and every provisioned route before serving.
    fn validate(&self, socket_path: &Path) -> Result<(), Fault> {
        self.socket.validate(socket_path)?;
        for (key, stores) in &self.stores {
            let uid: u32 = key.parse().map_err(|_| Fault::Invalid)?;
            if *key != uid.to_string()
                || !self.socket.allowed_uids.contains(&uid)
                || (stores.claude_code.is_none() && stores.codex.is_none())
            {
                return Err(Fault::Invalid);
            }
            for harness in [
                crate::chat::OwnerHarness::ClaudeCode,
                crate::chat::OwnerHarness::Codex,
            ] {
                if stores.get(harness).is_some() {
                    self.address(uid, harness, "validation")?;
                }
            }
        }
        Ok(())
    }

    /// Reports whether this UID has a configured route for at least one harness.
    pub(crate) fn has_route(&self, uid: u32) -> bool {
        self.stores.contains_key(&uid.to_string())
    }

    /// Builds a validated address from the authenticated owner UID and native session.
    pub(crate) fn address(
        &self,
        uid: u32,
        harness: crate::chat::OwnerHarness,
        session: &str,
    ) -> Result<String, Fault> {
        use bridge_sdk::bridge_protocol::{HarnessName, NativeAddress};
        let store = self
            .stores
            .get(&uid.to_string())
            .and_then(|stores| stores.get(harness))
            .ok_or(Fault::Invalid)?;
        let address = NativeAddress {
            host: self.host_id.clone().ok_or(Fault::Invalid)?,
            harness: HarnessName::parse(harness.as_str()).map_err(|_| Fault::Invalid)?,
            store: store.into(),
            session: session.into(),
        }
        .canonical();
        NativeAddress::parse(&address).map_err(|_| Fault::Invalid)?;
        Ok(address)
    }
}

impl OwnerStores {
    /// Returns the namespace provisioned for the selected harness.
    fn get(&self, harness: crate::chat::OwnerHarness) -> Option<&str> {
        match harness {
            crate::chat::OwnerHarness::ClaudeCode => self.claude_code.as_deref(),
            crate::chat::OwnerHarness::Codex => self.codex.as_deref(),
        }
    }
}
/// Group read/write without other access.
fn observer_socket_mode() -> u32 {
    0o660
}
/// Upper bound on configured observer peers.
const MAX_OBSERVER_UIDS: usize = 32;
impl ObserverSocket {
    /// Rejects unsafe paths, modes, sentinel IDs and empty or oversized allowlists.
    fn validate(&self, socket_path: &Path) -> Result<(), Fault> {
        if !cfg!(target_os = "linux")
            || !self.path.is_absolute()
            || self
                .path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
            || self.path.file_name().is_none()
            || self.path == socket_path
            || self.path.as_os_str().len() > 100
            || !matches!(self.mode, 0o600 | 0o660)
            || self.gid == u32::MAX
            || self.allowed_uids.is_empty()
            || self.allowed_uids.len() > MAX_OBSERVER_UIDS
            || self.allowed_uids.contains(&u32::MAX)
        {
            return Err(Fault::Invalid);
        }
        Ok(())
    }
}
/// Run and Bridge identities shared by the managed reader and attempt transport.
#[derive(Clone, Deserialize, Eq, PartialEq)]
pub struct ManagedRunRoute {
    /// Durable Run store identity.
    pub run_store_id: String,
    /// Exact configured Run route identity.
    pub run_route_id: String,
    /// Durable Bridge store UUID.
    pub bridge_store_id: String,
    /// Exact configured Bridge route identity.
    pub bridge_route_id: String,
    /// Bridge producer identity pinned on both sides.
    pub producer: String,
}

/// Validates an opaque route identifier or producer without rewriting it.
fn valid_route_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

impl ManagedRunRoute {
    /// Checks the identifiers once after the configured grants agree on the route.
    fn validate(&self) -> Result<(), Fault> {
        if crate::domain::store_id(&self.run_store_id).is_err()
            || !uuid::Uuid::parse_str(&self.bridge_store_id)
                .is_ok_and(|id| id.to_string() == self.bridge_store_id)
            || !valid_route_text(&self.run_route_id)
            || !valid_route_text(&self.bridge_route_id)
            || !valid_route_text(&self.producer)
        {
            return Err(Fault::Invalid);
        }
        Ok(())
    }
}

/// Exact same-UID Run reader build and Bridge namespace grant for private P1 reads.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRunReader {
    /// Absolute executable path; its loaded inode and hash are checked for every request.
    pub executable: PathBuf,
    /// Lowercase SHA-256 of the provisioned reader executable.
    pub sha256: String,
    /// Route authorized for the private reader grant.
    #[serde(flatten)]
    pub route: ManagedRunRoute,
}
/// Pinned same-UID Run attempt endpoint and cross-service route identities.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRunTransport {
    /// Explicitly select the managed stdio frontend; absent keeps legacy routing.
    #[serde(default)]
    pub frontend_enabled: bool,
    /// Exact MCP server name registered in Bridge's managed tool mapping.
    pub mcp_server: Option<String>,
    /// Explicitly enable managed owner egress; omission keeps it disabled.
    #[serde(default)]
    pub egress_enabled: bool,
    /// Exact `pool/<pool-store-uuid>/` prefix provisioned in Bridge and Run.
    pub producer_scope_prefix: Option<String>,
    /// Absolute Run `attempt.sock`, distinct from the legacy Run socket.
    pub socket: PathBuf,
    /// Absolute canonical Run broker executable.
    pub executable: PathBuf,
    /// Lowercase SHA-256 of that broker build.
    pub sha256: String,
    /// Route authorized for the attempt transport.
    #[serde(flatten)]
    pub route: ManagedRunRoute,
    /// Pool route ID provisioned in Run.
    pub pool_route_id: String,
    /// Explicitly route owner start, batch and replacement through P3 managed
    /// enrollment; omission keeps the switch off and new enrollment closed.
    #[serde(default)]
    pub enrollment_enabled: bool,
    /// Exact Run managed role selected for every P3 enrollment job.
    pub managed_role: Option<String>,
}
/// Returns the default 24-hour lifetime of an ordinary Bridge notice.
pub(crate) const fn default_notice_ttl_secs() -> u32 {
    86_400
}
/// Returns the default 20-minute chat stall threshold.
pub(crate) const fn default_stall_threshold_secs() -> u32 {
    20 * 60
}
impl Config {
    /// Reads a bounded TOML file and rejects relative paths, unknown keys and incomplete grants.
    /// Does not connect, create files, infer identities or modify endpoint permissions.
    pub fn load(path: &Path) -> Result<Self, Fault> {
        let raw = read_bounded(path, MAX_CONFIG)?;
        let config: Self = toml::from_str(std::str::from_utf8(&raw).map_err(|_| Fault::Invalid)?)
            .map_err(|_| Fault::Invalid)?;
        for path in [
            &config.socket_path,
            &config.database_path,
            &config.bridge_registration_socket,
            &config.bridge_core_socket,
            &config.bridge_credential_file,
            &config.bridge_server_executable,
        ]
        .into_iter()
        .chain(config.bridge_observer_socket.iter())
        .chain(config.bridge_observer_credential_file.iter())
        .chain(config.owner_observer_credential_file.iter())
        .chain(config.run_socket.iter())
        .chain(config.quota_socket.iter())
        {
            if !path.is_absolute()
                || path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
            {
                return Err(Fault::Invalid);
            }
        }
        if config.notice_ttl_secs == 0
            || config.stall_threshold_secs == 0
            || config.bridge_producer_id.is_empty()
            || config.bridge_producer_id.len() > 128
            || config.bridge_audience.is_empty()
            || config.bridge_audience.len() > 256
            || config.bridge_producer_id.chars().any(char::is_control)
            || config.bridge_audience.chars().any(char::is_control)
            || config.bridge_server_sha256.len() != 64
            || !config
                .bridge_server_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || config.bridge_observer_socket.is_some()
                != config.bridge_observer_credential_file.is_some()
            || config.run_peer_uid.is_some() && config.run_socket.is_none()
            || config.run_peer_uid.is_some() && !cfg!(target_os = "linux")
            || config.run_peer_uid == Some(u32::MAX)
            || config.quota_peer_uid.is_some() && config.quota_socket.is_none()
            || config.quota_peer_uid == Some(u32::MAX)
            || config
                .quota_peer_uid
                .is_some_and(|uid| uid != config.expected_uid)
                && !cfg!(target_os = "linux")
        {
            return Err(Fault::Invalid);
        }
        let valid_path = |path: &Path| {
            path.is_absolute()
                && !path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
        };
        let valid_sha256 = |sha256: &str| {
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        if let Some(reader) = &config.managed_run_reader
            && (!cfg!(target_os = "linux")
                || !valid_path(&reader.executable)
                || !valid_sha256(&reader.sha256))
        {
            return Err(Fault::Invalid);
        }
        if let Some(transport) = &config.managed_run_transport {
            if transport.egress_enabled {
                let prefix = transport
                    .producer_scope_prefix
                    .as_deref()
                    .ok_or(Fault::Invalid)?;
                let store = prefix
                    .strip_prefix("pool/")
                    .and_then(|value| value.strip_suffix('/'))
                    .ok_or(Fault::Invalid)?;
                if !uuid::Uuid::parse_str(store).is_ok_and(|id| id.to_string() == store) {
                    return Err(Fault::Invalid);
                }
            } else if transport.producer_scope_prefix.is_some() {
                return Err(Fault::Invalid);
            }
            if transport.frontend_enabled
                && (config.managed_run_reader.is_none()
                    || transport
                        .mcp_server
                        .as_deref()
                        .is_none_or(|server| !crate::managed_bridge::valid_managed_server(server)))
            {
                return Err(Fault::Invalid);
            }
            if transport.enrollment_enabled
                && (!transport.frontend_enabled
                    || transport
                        .managed_role
                        .as_deref()
                        .is_none_or(|role| crate::domain::identifier(role).is_err()))
            {
                return Err(Fault::Invalid);
            }
            if !transport.enrollment_enabled && transport.managed_role.is_some() {
                return Err(Fault::Invalid);
            }
            if !cfg!(target_os = "linux")
                || !valid_path(&transport.socket)
                || transport
                    .socket
                    .file_name()
                    .is_none_or(|name| name != "attempt.sock")
                || !valid_path(&transport.executable)
                || !valid_sha256(&transport.sha256)
                || !valid_route_text(&transport.pool_route_id)
                || transport.route.producer != config.bridge_producer_id
            {
                return Err(Fault::Invalid);
            }
        }
        let reader_route = config
            .managed_run_reader
            .as_ref()
            .map(|reader| &reader.route);
        let transport_route = config
            .managed_run_transport
            .as_ref()
            .map(|transport| &transport.route);
        if let (Some(reader), Some(transport)) = (reader_route, transport_route)
            && reader != transport
        {
            return Err(Fault::Invalid);
        }
        if let Some(route) = reader_route.or(transport_route) {
            route.validate()?;
        }
        if let Some(observer) = &config.observer_socket {
            observer.validate(&config.socket_path)?;
        }
        if let Some(owner) = &config.owner_ingress {
            owner.validate(&config.socket_path)?;
            if owner.socket.allowed_uids.contains(&config.expected_uid)
                || config
                    .observer_socket
                    .as_ref()
                    .is_some_and(|observer| observer.path == owner.socket.path)
            {
                return Err(Fault::Invalid);
            }
        }
        Ok(config)
    }

    /// Reads a nonempty owner-only credential without printing or retaining its path in errors.
    pub fn credential(&self, path: &Path) -> Result<String, Fault> {
        private_file(path, self.expected_uid)?;
        let bytes = read_bounded(path, MAX_CONFIG)?;
        let token = std::str::from_utf8(&bytes)
            .map_err(|_| Fault::Unavailable)?
            .trim();
        if token.is_empty() || token.chars().any(char::is_control) {
            return Err(Fault::Unavailable);
        }
        Ok(token.to_owned())
    }
}

/// Reads at most `maximum` bytes plus a sentinel; oversized files fail before unbounded allocation.
fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, Fault> {
    let file = fs::File::open(path).map_err(|_| Fault::Unavailable)?;
    // The shared read reports only its generic oversize kind; keep `Invalid` for an
    // oversize file distinct from `Unavailable` for an I/O failure.
    agent_mcp_fs::read_bounded(file, maximum).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            Fault::Invalid
        } else {
            Fault::Unavailable
        }
    })
}

/// Requires an existing nonsymlink owner-only parent directory; never silently chmods user files.
/// Kept local rather than the shared `agent-mcp-fs` directory policy: that policy compares
/// the effective UID (Pool checks the configured `uid`), refuses the special mode bits this
/// check ignores and rejects a symlink in any ancestor of a trusted path.
pub fn private_parent(path: &Path, uid: u32) -> Result<(), Fault> {
    let parent = path.parent().ok_or(Fault::Invalid)?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| Fault::Unavailable)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err(Fault::Unavailable);
    }
    Ok(())
}

/// Requires an owner-only parent and nonsymlink regular file owned by `uid` with exact mode 0600.
pub fn private_file(path: &Path, uid: u32) -> Result<(), Fault> {
    private_parent(path, uid)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| Fault::Unavailable)?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(Fault::Unavailable);
    }
    Ok(())
}

/// Requires an owner-only Unix socket and directory before connecting; peer UID is checked separately.
pub fn private_socket(path: &Path, uid: u32) -> Result<(), Fault> {
    private_parent(path, uid)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| Fault::Unavailable)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(Fault::Unavailable);
    }
    Ok(())
}

/// Largest executable whose digest an operator re-pin computes.
const MAX_EXECUTABLE: u64 = 512 * 1024 * 1024;

/// Current ownership and mode of a pinned executable: a regular file of at most
/// `MAX_EXECUTABLE` bytes, owned by `uid` or root, that group and other cannot
/// write. Shared by the operator re-pin and the live peer proof. Returns a fixed
/// nonsecret reason.
pub(crate) fn trusted_executable_metadata(
    metadata: &fs::Metadata,
    uid: u32,
) -> Result<(), &'static str> {
    if !metadata.is_file() || metadata.len() > MAX_EXECUTABLE {
        return Err("not_regular_file");
    }
    if metadata.uid() != uid && metadata.uid() != 0 {
        return Err("untrusted_owner");
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err("writable_by_others");
    }
    Ok(())
}

/// Proves a candidate pinned executable before an operator re-pin adopts it: the
/// absolute path is already canonical, does not name a generic interpreter, names
/// a regular file owned by `uid` or root that group and other cannot write, and
/// the opened file's digest equals `sha256`. The live peer proof stays with each
/// authenticated exchange. Returns a fixed nonsecret reason for the operator.
pub(crate) fn trusted_executable(path: &Path, sha256: &str, uid: u32) -> Result<(), &'static str> {
    use sha2::{Digest, Sha256};
    if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
        return Err("not_canonical");
    }
    if crate::peer_proof::forbidden_interpreter(path) {
        return Err("interpreter");
    }
    let named = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    trusted_executable_metadata(&named, uid)?;
    let mut file = fs::File::open(path).map_err(|_| "unreadable")?;
    let opened = file.metadata().map_err(|_| "unreadable")?;
    let identity = |meta: &fs::Metadata| {
        (
            meta.dev(),
            meta.ino(),
            meta.uid(),
            meta.mode(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    };
    if identity(&opened) != identity(&named) {
        return Err("changed_during_check");
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 65_536];
    loop {
        let read = file.read(&mut buffer).map_err(|_| "unreadable")?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    let after = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if identity(&file.metadata().map_err(|_| "unreadable")?) != identity(&opened)
        || identity(&after) != identity(&opened)
    {
        return Err("changed_during_check");
    }
    if format!("{:x}", digest.finalize()) != sha256 {
        return Err("digest_mismatch");
    }
    Ok(())
}

/// Verifies the full identity UID map before trusting cross-user Linux peer credentials.
#[cfg(target_os = "linux")]
pub(crate) fn identity_uid_map() -> Result<(), Fault> {
    let map =
        read_bounded(Path::new("/proc/self/uid_map"), 4096).map_err(|_| Fault::Unavailable)?;
    if !is_identity_uid_map(&map) {
        return Err(Fault::Unavailable);
    }
    Ok(())
}

/// Accepts only the single full-range identity mapping, including optional whitespace.
#[cfg(target_os = "linux")]
fn is_identity_uid_map(map: &[u8]) -> bool {
    std::str::from_utf8(map).is_ok_and(|map| map.split_whitespace().eq(["0", "0", "4294967295"]))
}

/// Stable filesystem identity and access bits for one checked Run path component.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunPathFingerprint {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}

/// Captures identity and mode after the caller has checked the component's type and policy.
#[cfg(target_os = "linux")]
fn run_fingerprint(metadata: &fs::Metadata) -> RunPathFingerprint {
    RunPathFingerprint {
        device: metadata.dev(),
        inode: metadata.ino(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode(),
    }
}

/// Rejects replaceable ancestors and other-user access to the immediate Run directory.
#[cfg(target_os = "linux")]
fn run_directory(metadata: &fs::Metadata, peer_uid: u32, immediate: bool) -> Result<(), Fault> {
    if !metadata.is_dir()
        || !run_directory_attributes(metadata.uid(), metadata.mode(), peer_uid, immediate)
    {
        return Err(Fault::Unavailable);
    }
    Ok(())
}

/// Allows root or the peer to own directories that other principals cannot replace.
#[cfg(target_os = "linux")]
fn run_directory_attributes(owner: u32, mode: u32, peer_uid: u32, immediate: bool) -> bool {
    (owner == 0 || owner == peer_uid) && mode & 0o022 == 0 && (!immediate || mode & 0o007 == 0)
}

/// Identity of the observer socket's immediate directory after the Run-directory policy:
/// a nonsymlink directory owned by `uid` or root, without group/other write or other access.
#[cfg(target_os = "linux")]
pub(crate) fn observer_directory(socket: &Path, uid: u32) -> Result<(u64, u64), Fault> {
    let parent = socket.parent().ok_or(Fault::Invalid)?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| Fault::Unavailable)?;
    run_directory(&metadata, uid, true)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Rejects links, foreign owners, special bits and world-accessible Run sockets.
#[cfg(target_os = "linux")]
fn run_endpoint(metadata: &fs::Metadata, peer_uid: u32) -> Result<(), Fault> {
    if !metadata.file_type().is_socket()
        || metadata.uid() != peer_uid
        || metadata.mode() & 0o7007 != 0
    {
        return Err(Fault::Unavailable);
    }
    Ok(())
}

/// Checks every absolute Run path component and returns identities to recheck after connecting.
#[cfg(target_os = "linux")]
pub(crate) fn shared_run_socket(
    path: &Path,
    peer_uid: u32,
) -> Result<Vec<RunPathFingerprint>, Fault> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(Fault::Invalid);
    }
    let parent = path.parent().ok_or(Fault::Invalid)?;
    let mut ancestors: Vec<_> = parent.ancestors().collect();
    ancestors.reverse();
    let mut fingerprints = Vec::with_capacity(ancestors.len() + 1);
    for ancestor in ancestors {
        let metadata = fs::symlink_metadata(ancestor).map_err(|_| Fault::Unavailable)?;
        run_directory(&metadata, peer_uid, ancestor == parent)?;
        fingerprints.push(run_fingerprint(&metadata));
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Fault::Unavailable)?;
    run_endpoint(&metadata, peer_uid)?;
    fingerprints.push(run_fingerprint(&metadata));
    Ok(fingerprints)
}

/// Local permission fixtures; they never touch configured live credentials or service sockets.
#[cfg(test)]
mod tests {
    use super::*;

    /// The shared bounded read keeps the fault mapping: oversize is `Invalid`, a missing
    /// or unreadable file is `Unavailable`, and a file exactly at the limit is read.
    #[test]
    fn bounded_read_keeps_invalid_and_unavailable_distinct() -> std::io::Result<()> {
        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or(std::io::ErrorKind::NotFound)?)?;
        let path = directory.path().join("fact");
        assert_eq!(read_bounded(&path, 16), Err(Fault::Unavailable), "missing");
        fs::write(&path, [0_u8; 16])?;
        assert_eq!(read_bounded(&path, 16), Ok(vec![0_u8; 16]));
        fs::write(&path, [0_u8; 17])?;
        assert_eq!(read_bounded(&path, 16), Err(Fault::Invalid), "oversize");
        assert_eq!(read_bounded(directory.path(), 16), Err(Fault::Unavailable));
        Ok(())
    }

    /// Route keys must use the same canonical decimal spelling as the authenticated UID.
    #[cfg(target_os = "linux")]
    #[test]
    fn owner_ingress_requires_canonical_uid_keys() -> Result<(), Box<dyn std::error::Error>> {
        for (key, valid) in [("1002", true), ("01002", false), ("+1002", false)] {
            let settings: OwnerIngress = toml::from_str(&format!(
                r#"
                path = "/run/agent-pool/owner.sock"
                gid = 1000
                allowed_uids = [1002]
                host_id = "test"
                [stores]
                "{key}" = {{ codex = "owner" }}
            "#
            ))?;
            assert_eq!(
                settings
                    .validate(Path::new("/run/agent-pool/pool.sock"))
                    .is_ok(),
                valid
            );
        }
        Ok(())
    }

    /// Credential files and parents must be private; wrong ownership, modes and symlinks are refused.
    #[test]
    fn private_credentials_reject_permissions_owner_and_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or("task TMPDIR required")?)?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let path = directory.path().join("credential");
        fs::write(&path, "fixture-secret")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let uid = fs::metadata(&path)?.uid();
        private_file(&path, uid)?;
        assert!(matches!(
            private_file(&path, uid.wrapping_add(1)),
            Err(Fault::Unavailable)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(matches!(private_file(&path, uid), Err(Fault::Unavailable)));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(&path, &alias)?;
        assert!(matches!(private_file(&alias, uid), Err(Fault::Unavailable)));
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755))?;
        assert!(matches!(private_file(&path, uid), Err(Fault::Unavailable)));
        assert!(matches!(
            private_parent(&path, uid),
            Err(Fault::Unavailable)
        ));
        Ok(())
    }

    /// A re-pinned executable must be canonical, not an interpreter, trusted-owned, not writable by others and exact.
    #[test]
    fn trusted_executable_rejects_alias_owner_mode_and_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        use sha2::{Digest, Sha256};
        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or("task TMPDIR required")?)?;
        let root = fs::canonicalize(directory.path())?;
        let path = root.join("bridge-native-daemon");
        fs::write(&path, "fixture-build-0.7.1")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        let uid = fs::metadata(&path)?.uid();
        let sha = format!("{:x}", Sha256::digest(fs::read(&path)?));
        trusted_executable(&path, &sha, uid)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500))?;
        trusted_executable(&path, &sha, uid)?;
        if uid != 0 {
            assert_eq!(
                trusted_executable(&path, &sha, uid.wrapping_add(1)),
                Err("untrusted_owner")
            );
        }
        for mode in [0o775, 0o757, 0o722] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            assert_eq!(
                trusted_executable(&path, &sha, uid),
                Err("writable_by_others")
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        assert_eq!(
            trusted_executable(&path, &"0".repeat(64), uid),
            Err("digest_mismatch")
        );
        let alias = root.join("current");
        std::os::unix::fs::symlink(&path, &alias)?;
        assert_eq!(trusted_executable(&alias, &sha, uid), Err("not_canonical"));
        let nested = root.join("releases");
        fs::create_dir(&nested)?;
        assert_eq!(
            trusted_executable(&nested.join("..").join("bridge-native-daemon"), &sha, uid),
            Err("not_canonical")
        );
        assert_eq!(
            trusted_executable(Path::new("bridge-native-daemon"), &sha, uid),
            Err("not_canonical")
        );
        assert_eq!(
            trusted_executable(&root.join("absent"), &sha, uid),
            Err("not_canonical")
        );
        assert_eq!(
            trusted_executable(&root, &sha, uid),
            Err("not_regular_file")
        );
        let interpreter = root.join("python3");
        fs::copy(&path, &interpreter)?;
        fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o755))?;
        assert_eq!(
            trusted_executable(&interpreter, &sha, uid),
            Err("interpreter")
        );
        Ok(())
    }

    /// The observer socket section is optional, Linux-only and strictly bounded.
    #[test]
    fn observer_socket_configuration_is_validated() -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or("task TMPDIR required")?)?;
        let path = directory.path().join("config.toml");
        let base = r#"
socket_path = "/pool.sock"
database_path = "/pool.sqlite"
expected_uid = 1003
bridge_registration_socket = "/adapter.sock"
bridge_core_socket = "/core.sock"
bridge_credential_file = "/token"
bridge_producer_id = "fixture"
bridge_audience = "fixture"
bridge_server_executable = "/fixture/bridge"
bridge_server_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#;
        fs::write(&path, base)?;
        assert!(Config::load(&path)?.observer_socket.is_none());
        let section = "[observer_socket]\npath = \"/run/agent-pool/observer.sock\"\ngid = 986\nallowed_uids = [1000]\n";
        fs::write(&path, format!("{base}{section}"))?;
        if cfg!(target_os = "linux") {
            let observer = Config::load(&path)?
                .observer_socket
                .ok_or("observer section")?;
            assert_eq!(observer.mode, 0o660);
            assert_eq!(observer.gid, 986);
            assert_eq!(observer.allowed_uids, [1000]);
            fs::write(&path, format!("{base}{section}mode = 0o600\n"))?;
            assert_eq!(
                Config::load(&path)?.observer_socket.ok_or("mode")?.mode,
                0o600
            );
        } else {
            assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        }
        for invalid in [
            section.replace("/run/agent-pool/observer.sock", "relative.sock"),
            section.replace("/run/agent-pool/observer.sock", "/run/../observer.sock"),
            section.replace("/run/agent-pool/observer.sock", "/pool.sock"),
            section.replace(
                "/run/agent-pool/observer.sock",
                &format!("/{}", "a".repeat(100)),
            ),
            section.replace("[1000]", "[]"),
            section.replace("[1000]", "[4294967295]"),
            section.replace(
                "[1000]",
                &format!("{:?}", vec![1000; MAX_OBSERVER_UIDS + 1]),
            ),
            section.replace("986", "4294967295"),
            section.replace("gid = 986\n", ""),
            section.replace("allowed_uids = [1000]\n", ""),
            format!("{section}mode = 0o666\n"),
            format!("{section}mode = 0o640\n"),
            format!("{section}mode = 0o4660\n"),
            format!("{section}credential_file = \"/token\"\n"),
        ] {
            fs::write(&path, format!("{base}{invalid}"))?;
            assert!(
                matches!(Config::load(&path), Err(Fault::Invalid)),
                "accepted {invalid}"
            );
        }
        Ok(())
    }

    /// Run peer configuration is opt-in, paired with a socket and restricted to Linux.
    #[test]
    fn run_peer_configuration_is_explicit_and_validated() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or("task TMPDIR required")?)?;
        let path = directory.path().join("config.toml");
        let base = r#"
socket_path = "/pool.sock"
database_path = "/pool.sqlite"
expected_uid = 1001
bridge_registration_socket = "/adapter.sock"
bridge_core_socket = "/core.sock"
bridge_credential_file = "/token"
bridge_producer_id = "fixture"
bridge_audience = "fixture"
bridge_server_executable = "/fixture/bridge"
bridge_server_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#;
        fs::write(&path, base)?;
        assert!(Config::load(&path)?.run_peer_uid.is_none());
        fs::write(
            &path,
            base.replace("bridge_server_executable = \"/fixture/bridge\"\n", ""),
        )?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        fs::write(&path, base.replace("/fixture/bridge", "relative-bridge"))?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        fs::write(&path, base.replace(&"0".repeat(64), &"A".repeat(64)))?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        fs::write(&path, format!("{base}\nrun_peer_uid = 1000\n"))?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        fs::write(
            &path,
            format!("{base}\nrun_socket = \"/run.sock\"\nrun_peer_uid = 4294967295\n"),
        )?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        fs::write(
            &path,
            format!("{base}\nrun_socket = \"/run.sock\"\nrun_peer_uid = 1000\n"),
        )?;
        if cfg!(target_os = "linux") {
            assert_eq!(Config::load(&path)?.run_peer_uid, Some(1000));
        } else {
            assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        }
        let managed = r#"
[managed_run_transport]
socket = "/run/attempt.sock"
executable = "/fixture/run"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
run_store_id = "store_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
run_route_id = "run-route"
pool_route_id = "pool-route"
bridge_store_id = "00000000-0000-4000-8000-000000000001"
bridge_route_id = "bridge-route"
producer = "fixture"
"#;
        fs::write(&path, format!("{base}\n{managed}"))?;
        if cfg!(target_os = "linux") {
            assert!(Config::load(&path)?.managed_run_transport.is_some());
        } else {
            assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        }
        let missing_prefix = managed.replace(
            "[managed_run_transport]",
            "[managed_run_transport]\negress_enabled = true",
        );
        fs::write(&path, format!("{base}\n{missing_prefix}"))?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        let with_prefix=managed.replace("[managed_run_transport]","[managed_run_transport]\negress_enabled = true\nproducer_scope_prefix = \"pool/00000000-0000-4000-8000-000000000001/\"");
        fs::write(&path, format!("{base}\n{with_prefix}"))?;
        if cfg!(target_os = "linux") {
            assert!(
                Config::load(&path)?
                    .managed_run_transport
                    .is_some_and(|value| value.egress_enabled)
            );
        }
        fs::write(
            &path,
            format!(
                "{base}\n{}",
                with_prefix.replace("000000000001/\"", "000000000001//\"")
            ),
        )?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        let enabled = managed.replace(
            "[managed_run_transport]",
            "[managed_run_transport]\nfrontend_enabled = true\nmcp_server = \"pool\"",
        );
        fs::write(&path, format!("{base}\n{enabled}"))?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        let reader = r#"
[managed_run_reader]
executable = "/fixture/run"
sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
run_store_id = "store_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
run_route_id = "run-route"
bridge_store_id = "00000000-0000-4000-8000-000000000001"
bridge_route_id = "bridge-route"
producer = "fixture"
"#;
        fs::write(&path, format!("{base}\n{enabled}\n{reader}"))?;
        if cfg!(target_os = "linux") {
            assert!(
                Config::load(&path)?
                    .managed_run_transport
                    .is_some_and(|value| value.frontend_enabled)
            );
        }
        // A separate reader binary remains valid, but its route must match transport.
        let separate_reader = reader.replace("/fixture/run", "/fixture/run-reader");
        fs::write(&path, format!("{base}\n{enabled}\n{separate_reader}"))?;
        if cfg!(target_os = "linux") {
            let loaded = Config::load(&path)?;
            let reader = loaded.managed_run_reader.ok_or("missing reader")?;
            let transport = loaded.managed_run_transport.ok_or("missing transport")?;
            assert_ne!(reader.executable, transport.executable);
            assert!(reader.route == transport.route);
        }
        for (original, foreign) in [
            (
                "store_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "store_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            ("run-route", "foreign-run-route"),
            (
                "00000000-0000-4000-8000-000000000001",
                "00000000-0000-4000-8000-000000000002",
            ),
            ("bridge-route", "foreign-bridge-route"),
            ("producer = \"fixture\"", "producer = \"foreign\""),
        ] {
            let foreign_reader = reader.replace(original, foreign);
            fs::write(&path, format!("{base}\n{enabled}\n{foreign_reader}"))?;
            assert!(
                matches!(Config::load(&path), Err(Fault::Invalid)),
                "{original}"
            );
        }
        for extra in ["unknown_field = true", "run_route_id = \"extra\""] {
            fs::write(&path, format!("{base}\n{enabled}\n{reader}\n{extra}"))?;
            assert!(
                matches!(Config::load(&path), Err(Fault::Invalid)),
                "{extra}"
            );
        }
        // P3 enrollment fails closed: it needs the managed frontend and an exact
        // role, and a role without the explicit switch is refused.
        let enrolled = enabled.replace(
            "frontend_enabled = true",
            "frontend_enabled = true\nenrollment_enabled = true\nmanaged_role = \"managed\"",
        );
        fs::write(&path, format!("{base}\n{enrolled}\n{reader}"))?;
        if cfg!(target_os = "linux") {
            assert!(
                Config::load(&path)?
                    .managed_run_transport
                    .is_some_and(|value| value.enrollment_enabled
                        && value.managed_role.as_deref() == Some("managed"))
            );
        }
        for refused in [
            enrolled.replace("\nmanaged_role = \"managed\"", ""),
            enrolled.replace("managed_role = \"managed\"", "managed_role = \"bad role\""),
            enrolled.replace("frontend_enabled = true\n", ""),
            enabled.replace(
                "frontend_enabled = true",
                "frontend_enabled = true\nmanaged_role = \"managed\"",
            ),
        ] {
            fs::write(&path, format!("{base}\n{refused}\n{reader}"))?;
            assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        }
        // E16: a server whose Codex segment would be trimmed, ambiguous or overlong is refused.
        if cfg!(target_os = "linux") {
            let named = |server: &str| {
                enabled.replace(
                    "mcp_server = \"pool\"",
                    &format!("mcp_server = \"{server}\""),
                )
            };
            fs::write(&path, format!("{base}\n{}\n{reader}", named("agent-pool")))?;
            assert!(Config::load(&path)?.managed_run_transport.is_some());
            let overlong = "p".repeat(128 - "mcp____".len() - "pool_cancel_replacement".len() + 1);
            for refused in [
                "",
                "-pool",
                "pool-",
                "_pool",
                "pool_",
                "a__b",
                "a-_b",
                "a--b",
                "a.b",
                "a b",
                overlong.as_str(),
            ] {
                fs::write(&path, format!("{base}\n{}\n{reader}", named(refused)))?;
                assert!(
                    matches!(Config::load(&path), Err(Fault::Invalid)),
                    "{refused}"
                );
            }
            fs::write(
                &path,
                format!("{base}\n{}\n{reader}", named(&overlong[1..])),
            )?;
            assert!(Config::load(&path)?.managed_run_transport.is_some());
        }
        fs::write(
            &path,
            format!(
                "{base}\n{}",
                managed.replace("/run/attempt.sock", "/run/legacy.sock")
            ),
        )?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        fs::write(
            &path,
            format!(
                "{base}\n{}",
                managed.replace("producer = \"fixture\"", "producer = \"other\"")
            ),
        )?;
        assert!(matches!(Config::load(&path), Err(Fault::Invalid)));
        Ok(())
    }

    /// Only the complete kernel identity map authorizes cross-user credential comparisons.
    #[cfg(target_os = "linux")]
    #[test]
    fn run_peer_requires_full_identity_uid_map() {
        assert!(is_identity_uid_map(b"         0          0 4294967295\n"));
        for map in [
            &b"1001 0 1\n"[..],
            &b"0 0 1\n"[..],
            &b"0 0 4294967295\n1000 1000 1\n"[..],
            &b"0 0 4294967296\n"[..],
            &b"0 0 4294967295\n\xff"[..],
            &b""[..],
        ] {
            assert!(!is_identity_uid_map(map));
        }
    }

    /// Run ancestors reject replaceable ownership, unsafe modes and symlink components.
    #[cfg(target_os = "linux")]
    #[test]
    fn shared_run_directory_rejects_unsafe_owners_modes_and_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(run_directory_attributes(0, 0o755, 1000, false));
        assert!(run_directory_attributes(1000, 0o2750, 1000, true));
        assert!(!run_directory_attributes(1001, 0o700, 1000, true));
        assert!(!run_directory_attributes(1000, 0o770, 1000, false));
        assert!(!run_directory_attributes(1000, 0o707, 1000, false));
        assert!(!run_directory_attributes(1000, 0o755, 1000, true));

        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or("task TMPDIR required")?)?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o2750))?;
        let metadata = fs::symlink_metadata(directory.path())?;
        let uid = metadata.uid();
        run_directory(&metadata, uid, true)?;
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(directory.path(), &alias)?;
        assert!(matches!(
            run_directory(&fs::symlink_metadata(&alias)?, uid, true),
            Err(Fault::Unavailable)
        ));
        Ok(())
    }

    /// Run sockets reject foreign owners, world access, special bits and symlinks.
    #[cfg(target_os = "linux")]
    #[test]
    fn shared_run_socket_rejects_unsafe_metadata_and_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").ok_or("task TMPDIR required")?)?;
        let uid = fs::symlink_metadata(directory.path())?.uid();
        let socket = directory.path().join("run.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o770))?;
        let socket_metadata = fs::symlink_metadata(&socket)?;
        run_endpoint(&socket_metadata, uid)?;
        assert!(matches!(
            run_endpoint(&socket_metadata, uid ^ 1),
            Err(Fault::Unavailable)
        ));
        let before = run_fingerprint(&socket_metadata);
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o660))?;
        let after = fs::symlink_metadata(&socket)?;
        run_endpoint(&after, uid)?;
        assert_ne!(before, run_fingerprint(&after));
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666))?;
        assert!(matches!(
            run_endpoint(&fs::symlink_metadata(&socket)?, uid),
            Err(Fault::Unavailable)
        ));
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o1770))?;
        assert!(matches!(
            run_endpoint(&fs::symlink_metadata(&socket)?, uid),
            Err(Fault::Unavailable)
        ));
        let socket_alias = directory.path().join("socket-alias");
        std::os::unix::fs::symlink(&socket, &socket_alias)?;
        assert!(matches!(
            run_endpoint(&fs::symlink_metadata(&socket_alias)?, uid),
            Err(Fault::Unavailable)
        ));
        Ok(())
    }
}
