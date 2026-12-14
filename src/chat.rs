//! Pool chat v1 command catalog, wire adapters and compact typed replies.
use crate::{
    completion,
    config::Config,
    domain::{Command, Create, Fault, Reply},
    integrations::{self, EXCHANGE_TIMEOUT},
    response::Templates,
    runtime::{SharedStore, stored},
    store::chat as state,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, net::UnixStream};

const VERSION: u32 = 1;
/// Private owner ingress operation, kept outside the MCP tool catalog.
pub(crate) const BIND_OWNER: &str = "pool_bind_owner_v1";
const MEMBER_TOOLS: [&str; 7] = [
    "pool_join",
    "pool_get",
    "pool_post",
    "pool_send_member",
    "pool_notify_owner",
    "pool_propose",
    "pool_vote",
];
const OWNER_TOOLS: [&str; 9] = [
    "pool_start",
    "pool_list",
    "pool_get",
    "pool_post",
    "pool_send_member",
    "pool_replace",
    "pool_add_members",
    "pool_close",
    "pool_completion_get",
];

/// Native Bridge harness selected by a Crew hook.
#[derive(Clone, Copy, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum OwnerHarness {
    /// Claude Code session.
    ClaudeCode,
    /// Codex thread.
    Codex,
}

impl OwnerHarness {
    /// Returns the Bridge harness component.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
        }
    }
}

/// Binding request with a native session ID and a resident-derived destination.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindOwner {
    /// Exact pool created by the owner start call.
    pub pool_id: String,
    /// Harness sending the native hook.
    pub harness: OwnerHarness,
    /// Opaque session ID provided by the harness.
    pub session_id: String,
}
/// Owner start creates one ordered ordinary Run batch.
#[derive(Serialize, Deserialize)]
pub(crate) struct Start {
    #[serde(flatten)]
    pub create: Create,
    pub members: Vec<StartMember>,
    pub owner_address: Option<String>,
    /// Defaults to enabled. Omit the default from the durable start fingerprint.
    #[serde(
        default = "crate::chat_recovery::enabled_by_default",
        skip_serializing_if = "crate::chat_recovery::is_enabled"
    )]
    pub auto_resume: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartMember {
    pub assignment: String,
    pub spec: Value,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ReplaceSeat {
    #[serde(flatten)]
    pub change: crate::domain::Change,
    pub member_id: String,
    pub member: StartMember,
}

/// Appends an ordered batch of ordinary Run seats to an existing chat.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMembers {
    #[serde(flatten)]
    pub change: crate::domain::Change,
    pub members: Vec<StartMember>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListPools {
    pub after: Option<String>,
    pub state: Option<PoolState>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PoolState {
    Open,
    Completed,
    Closed,
}

impl PoolState {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Completed => "completed",
            Self::Closed => "closed",
        }
    }
}

#[derive(Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChatSection {
    #[default]
    Overview,
    History,
    Members,
    Proposal,
    Votes,
    Criteria,
    Content,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GetPool {
    pub pool_id: String,
    #[serde(default)]
    pub section: ChatSection,
    pub after: Option<String>,
    pub field: Option<crate::domain::ContentField>,
    pub expected_revision: Option<u64>,
}

fn header() -> completion::Section {
    completion::Section::Header
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompletionGet {
    pub pool_id: String,
    pub completion_id: Option<String>,
    #[serde(default = "header")]
    pub section: completion::Section,
    pub after: Option<completion::Cursor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberCall {
    version: u32,
    pub run_store_id: String,
    pub agent_id: String,
    sequence: u32,
    pub pool_id: String,
    pub seat_id: String,
    pub tool: String,
    pub arguments: Map<String, Value>,
    pub request_id: String,
}

#[derive(Clone, Copy)]
pub(crate) enum ChatActor<'a> {
    Owner,
    Member(&'a str),
}

#[derive(Debug)]
pub(crate) enum ChatError {
    NotMember,
    SeatRetired,
    PoolClosed,
    AdmissionPending,
    Fault(Fault),
}

impl From<Fault> for ChatError {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Agreement {
    pub version: u32,
    pub completion_id: String,
    pub pool_id: String,
    pub revision: u64,
    pub event_id: String,
    pub proposal_id: String,
    pub roster_key: String,
    pub result: String,
    pub ballots: Vec<AgreementBallot>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct AgreementBallot {
    pub seat_id: String,
    pub agent_id: String,
    pub vote_event_id: String,
}

#[derive(Serialize)]
pub(crate) struct Overview {
    /// Durable state of the latest launch or replacement, including after closure.
    pub latest_admission: Option<String>,
    pub pool_id: String,
    pub name: String,
    pub purpose: String,
    pub revision: u64,
    pub state: &'static str,
    pub roster: Vec<SeatRow>,
    pub seat_count: usize,
    pub omitted_retired: i64,
    pub omitted_undeliverable: i64,
    /// Current seats whose Bridge message backlog is older than ten minutes.
    pub held_messages: Vec<HeldMessages>,
    pub ready: usize,
    pub blocked: usize,
    pub completion: Option<String>,
    pub proposal: Option<ProposalRow>,
    pub acceptance: bool,
}

#[derive(Serialize)]
pub(crate) struct SeatRow {
    pub seat_id: String,
    pub name: String,
    pub profile: String,
    pub assignment: String,
    #[serde(skip)]
    pub run_store_id: Option<String>,
    pub sequence: Option<u64>,
    pub agent_id: Option<String>,
    pub admitted: String,
    pub notice: Option<crate::domain::SeatNotice>,
    pub retired: bool,
    pub joined: bool,
    pub process: String,
}

/// Compact overview entry for a seat with an aging Bridge backlog.
#[derive(Serialize)]
pub(crate) struct HeldMessages {
    pub name: String,
    pub count: i64,
    pub since: String,
}

#[derive(Serialize)]
pub(crate) struct ProposalRow {
    pub id: String,
    pub roster_key: String,
    pub state: crate::domain::ProposalState,
}

#[derive(Serialize)]
pub(crate) struct ChatEvent {
    pub recorded_at_ms: Option<u64>,
    pub id: String,
    pub kind: String,
    pub author: String,
    pub recipient: Option<String>,
    /// Names and IDs of the members a selectively notified post woke.
    pub notify: Option<String>,
    pub body: String,
    pub message_event_id: Option<String>,
    pub part_index: Option<usize>,
    pub part_count: Option<usize>,
}

#[derive(Serialize)]
pub(crate) struct PoolRow {
    pub id: String,
    pub name: String,
    pub status: &'static str,
    pub completion: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct LaunchSeat {
    pub id: String,
    pub name: String,
    pub profile: String,
    pub current: bool,
    pub joined: bool,
    pub agent_id: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "view", rename_all = "snake_case")]
pub(crate) enum ChatReply {
    #[serde(skip)]
    Existing(Reply),
    Proposal {
        #[serde(flatten)]
        page: Box<crate::domain::View>,
        not_in_electorate: bool,
    },
    Overview(Overview),
    Members {
        pool_id: String,
        revision: u64,
        roster: Vec<SeatRow>,
        more: bool,
        next: i64,
    },
    History {
        pool_id: String,
        revision: u64,
        events: Vec<ChatEvent>,
        more: bool,
        next: String,
    },
    List {
        pools: Vec<PoolRow>,
        returned: usize,
        next: Option<String>,
    },
    Launch {
        pool_id: String,
        revision: u64,
        state: String,
        request_key: String,
        seats: Vec<LaunchSeat>,
        old_agent_id: Option<String>,
        owner_binding_hint: Option<&'static str>,
    },
    OwnerBound,
    Agreement(Agreement),
    Legacy(Box<completion::Page>),
}

/// Decodes a bounded endpoint payload without exposing deserializer diagnostics.
pub(crate) fn parse<T: DeserializeOwned>(value: Value) -> Result<T, Fault> {
    serde_json::from_value(value).map_err(|_| Fault::Invalid)
}

/// Uses the existing closed domain schemas and validators for shared chat mutations.
pub(crate) fn command(name: &str, args: Value) -> Result<Command, Fault> {
    if name == "pool_vote" {
        validate_vote_fields(&args)?;
    }
    let command: Command = parse(json!({"name":name,"arguments":args}))?;
    command.validate()?;
    Ok(command)
}

/// Reports safe, field-specific issues before the shared vote decoder runs.
fn validate_vote_fields(args: &Value) -> Result<(), Fault> {
    if let Some(evidence) = args.get("evidence") {
        let evidence = evidence.as_str().ok_or(Fault::VoteEvidence)?;
        if !evidence.is_empty() {
            crate::domain::text(evidence, crate::domain::MAX_TEXT)
                .map_err(|_| Fault::VoteEvidence)?;
        }
    }
    let Some(value) = args.get("checks") else {
        return Ok(());
    };
    let checks = value.as_array().ok_or(Fault::VoteChecks)?;
    if checks.len() > 10
        || serde_json::to_vec(value)
            .map_err(|_| Fault::VoteChecks)?
            .len()
            > 16384
    {
        return Err(Fault::VoteChecks);
    }
    if !checks.is_empty() && args["choice"] == "revoke" {
        return Err(Fault::VoteChecksUnsupported);
    }
    let mut ids = std::collections::BTreeSet::new();
    for check in checks {
        let check = check.as_object().ok_or(Fault::VoteChecks)?;
        let id = check
            .get("criterion_id")
            .and_then(Value::as_str)
            .ok_or(Fault::VoteCriterion)?;
        crate::domain::criterion_id(id).map_err(|_| Fault::VoteCriterion)?;
        if !ids.insert(id) {
            return Err(Fault::VoteCriterion);
        }
        if !matches!(
            check.get("status").and_then(Value::as_str),
            Some("met" | "unmet")
        ) {
            return Err(Fault::VoteCheckStatus);
        }
        let evidence = check
            .get("evidence")
            .and_then(Value::as_str)
            .ok_or(Fault::VoteCheckEvidence)?;
        crate::domain::text(evidence, 1024).map_err(|_| Fault::VoteCheckEvidence)?;
        if check.len() != 3 {
            return Err(Fault::VoteChecks);
        }
    }
    Ok(())
}

/// Returns the exact group owner catalog.
pub(crate) fn owner_tools() -> Vec<Value> {
    crate::tools::chat_definitions(&OWNER_TOOLS, false)
}

/// Initializes and shares embedded layouts before accepting chat mutations.
pub(crate) fn renderer() -> Result<&'static Templates, Fault> {
    static TEMPLATES: std::sync::OnceLock<Result<Templates, Fault>> = std::sync::OnceLock::new();
    TEMPLATES
        .get_or_init(|| {
            let mut entries = crate::tools::templates();
            entries.push(("chat", include_str!("templates/chat.j2")));
            Templates::new(&entries).map_err(|_| Fault::Internal)
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn text_reply(text: String, error: bool) -> CallToolResult {
    let mut reply = CallToolResult::success(vec![ContentBlock::text(text)]);
    reply.is_error = Some(error);
    reply
}

/// Recovery hint for launch receipts when template rendering fails.
pub(crate) const OWNER_BIND_HINT: &str = "Leader notices will be delivered once the session hook binds. You can also pass owner_address at pool_start.";
/// Journal and completion recovery when a launch cannot bind through owner ingress.
pub(crate) const OWNER_BIND_UNAVAILABLE: &str = "Leader session binding is unavailable. Read pool_get section=history for notices and pool_completion_get for the result.";

fn present(result: Result<ChatReply, Fault>, templates: &Templates) -> CallToolResult {
    match result {
        Ok(ChatReply::Existing(reply)) => crate::tools::present(Ok(reply), templates),
        Ok(reply) => {
            let is_error = matches!(&reply, ChatReply::Launch { state, .. } if matches!(state.as_str(), "refused" | "cancelled" | "not_launched" | "admission_expired"));
            let template = if matches!(reply, ChatReply::Proposal { .. }) {
                "pool_view"
            } else {
                "chat"
            };
            let text = templates.render(template, &reply).unwrap_or_else(|_| match &reply {
                ChatReply::Launch { pool_id, revision, state, request_key, old_agent_id, owner_binding_hint, seats } => {
                    let ids = seats.iter().map(|seat| seat.id.as_str()).collect::<Vec<_>>().join(", ");
                    format!("Pool {pool_id} revision={revision} admission={state}. Request key {request_key}. Seat IDs: {ids}. Read pool_get for current admission. Prior Run ID: {old_agent_id:?}{}", owner_binding_hint.map_or_else(String::new, |hint| format!("\n{hint}")))
                }
                ChatReply::OwnerBound => "Leader binding saved.".into(),
                ChatReply::Proposal { page, not_in_electorate } => format!(
                    "READ COMPLETED pool {} revision={}. Presentation degraded.{}",
                    page.pool.pool_id, page.pool.revision,
                    if *not_in_electorate { " Your seat is outside this proposal's frozen electorate." } else { "" },
                ),
                _ => "READ COMPLETED; presentation degraded. Repeat the read with the same cursor.".into(),
            });
            text_reply(text, is_error)
        }
        Err(Fault::ChatResearchProfile) => text_reply(
            "ERROR invalid. The research profile cannot receive pool chat notices. Use review."
                .into(),
            true,
        ),
        Err(fault) => crate::tools::present(Err(fault), templates),
    }
}

/// Selects the versioned private methods without giving them access to legacy mutation routes.
pub(crate) fn private_method(value: &Value) -> bool {
    matches!(
        value.get("method").and_then(Value::as_str),
        Some("chat_catalog_v1" | "member_call_v1")
    )
}

/// Reports a typed membership refusal without constructing an MCP tool result.
fn membership_refusal(id: Value, kind: &str, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":message,"data":{"kind":kind}}})
}

/// Serves Run's same-UID JSON-RPC catalog or member call.
pub(crate) async fn private_call(
    value: Value,
    config: &Config,
    store: &SharedStore,
    templates: &Templates,
) -> Value {
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    let invalid = || json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Invalid chat v1 parameters"}});
    if value
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|v| v != "2.0")
        || params.get("version").and_then(Value::as_u64) != Some(u64::from(VERSION))
    {
        return invalid();
    }
    let result = if value["method"] == "chat_catalog_v1" {
        let tools: Vec<_> = crate::tools::chat_definitions(&MEMBER_TOOLS, true).into_iter().map(|tool| {
            json!({"name":tool["name"],"description":tool["description"],"inputSchema":tool["inputSchema"]})
        }).collect();
        json!({"version":VERSION,"tools":tools})
    } else {
        let Ok(call) = parse::<MemberCall>(params) else {
            return invalid();
        };
        if call.version != VERSION
            || call.sequence == 0
            || crate::domain::store_id(&call.run_store_id).is_err()
            || !crate::run_status::valid_agent_id(&call.agent_id)
            || [&call.seat_id, &call.pool_id, &call.request_id]
                .iter()
                .any(|id| crate::domain::identifier(id).is_err())
            || !MEMBER_TOOLS.contains(&call.tool.as_str())
        {
            return invalid();
        }
        let result = stored(store, move |store| Ok(state::member(store, call))).await;
        let result = match result {
            Ok(Ok(mut reply)) => {
                observe_overview(config, &mut reply).await;
                Ok(reply)
            }
            Ok(Err(ChatError::Fault(fault))) if fault != Fault::Internal => Err(fault),
            Ok(Err(ChatError::NotMember)) => {
                return membership_refusal(
                    id,
                    "not_member",
                    "The Run lineage does not own this seat.",
                );
            }
            Ok(Err(ChatError::SeatRetired)) => {
                return membership_refusal(id, "seat_retired", "This seat has been retired.");
            }
            Ok(Err(ChatError::PoolClosed)) => {
                return membership_refusal(id, "pool_closed", "This pool has been closed.");
            }
            Ok(Err(ChatError::AdmissionPending)) => {
                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"Seat admission is pending. Retry after Run admission is recorded.","data":{"kind":"admission_pending","retry_after_ms":1000}}});
            }
            Ok(Err(ChatError::Fault(_))) | Err(_) => {
                return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":"Pool chat could not complete the relay."}});
            }
        };
        let reply = present(result, templates);
        json!({"version":VERSION,"content":reply.content,"is_error":reply.is_error.unwrap_or(false)})
    };
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRequest {
    tool: String,
    arguments: Value,
}

/// Executes one request from a kernel-allowlisted owner connection.
pub(crate) async fn owner_connection(
    mut stream: UnixStream,
    config: Config,
    store: SharedStore,
    templates: &Templates,
) -> Result<(), Fault> {
    let uid = stream.peer_cred().map_err(|_| Fault::Unauthorized)?.uid();
    let bytes = tokio::time::timeout(EXCHANGE_TIMEOUT, integrations::read_frame(&mut stream))
        .await
        .map_err(|_| Fault::Unavailable)??;
    let result = match crate::managed_codec::parse_raw(&bytes).and_then(parse::<OwnerRequest>) {
        Ok(request)
            if request.tool == crate::service_catalog::METHOD && request.arguments == json!({}) =>
        {
            return write(&mut stream, &crate::service_catalog::reply(true)).await;
        }
        Ok(request)
            if OWNER_TOOLS.contains(&request.tool.as_str()) || request.tool == BIND_OWNER =>
        {
            owner_call(request, &config, &store, uid).await
        }
        _ => Err(Fault::Invalid),
    };
    write(&mut stream, &present(result, templates)).await
}

/// Executes a kernel-authenticated owner command, including private hook binding.
async fn owner_call(
    request: OwnerRequest,
    config: &Config,
    store: &SharedStore,
    uid: u32,
) -> Result<ChatReply, Fault> {
    let _admission = if matches!(request.tool.as_str(), "pool_replace" | "pool_close") {
        Some(crate::chat_recovery::ADMISSION.lock().await)
    } else {
        None
    };
    let mut reply = match request.tool.as_str() {
        BIND_OWNER => {
            let input: BindOwner = parse(request.arguments)?;
            let ingress = config.owner_ingress.as_ref().ok_or(Fault::Unavailable)?;
            let address = ingress.address(uid, input.harness, &input.session_id)?;
            stored(store, move |store| {
                state::bind_owner(store, &input.pool_id, uid, &address)
            })
            .await?;
            ChatReply::OwnerBound
        }
        "pool_start" | "pool_replace" | "pool_add_members" => {
            let is_start = request.tool == "pool_start";
            let routed_uid = config
                .owner_ingress
                .as_ref()
                .filter(|ingress| ingress.has_route(uid))
                .map(|_| uid);
            stored(store, move |store| {
                let batch = match request.tool.as_str() {
                    "pool_start" => state::start(store, parse(request.arguments)?, uid)?,
                    "pool_replace" => state::replace(store, parse(request.arguments)?)?,
                    "pool_add_members" => state::add_members(store, parse(request.arguments)?)?,
                    _ => return Err(Fault::Internal),
                };
                state::launch_read(store, &batch, is_start, routed_uid)
            })
            .await?
        }
        _ => {
            stored(store, move |store| {
                state::owner_call(store, &request.tool, request.arguments)
            })
            .await?
        }
    };
    drop(_admission);
    observe_overview(config, &mut reply).await;
    Ok(reply)
}

/// Advances one batch per resident tick, rotating past unavailable Run work.
pub(crate) async fn reconcile(
    config: &Config,
    store: &SharedStore,
    cursor: &mut String,
) -> Result<(), Fault> {
    stored(store, state::expire_add_batch).await?;
    if config.run_socket.is_none() {
        return Ok(());
    }
    let after = cursor.clone();
    let Some(mut batch) = stored(store, move |store| state::next_batch(store, &after)).await?
    else {
        cursor.clear();
        return Ok(());
    };
    cursor.clone_from(&batch.id);
    if let Some(deadline) = batch.admission_deadline_ms
        && deadline <= state::receipt_clock()?
    {
        return Ok(());
    }
    let run_store = if let Some(identity) = &batch.run_store {
        identity.clone()
    } else {
        let Ok(identity) = integrations::run_store_identity(config).await else {
            return Ok(());
        };
        identity
    };
    // Reload under the store lock so close during identity discovery wins.
    let (id, identity) = (batch.id.clone(), run_store.clone());
    batch = stored(store, move |store| state::fence(store, &id, &identity)).await?;
    if batch.state != "pending" {
        return Ok(());
    }
    if let Some(deadline) = batch.admission_deadline_ms
        && deadline <= state::receipt_clock()?
    {
        return Ok(());
    }
    let fence = batch.run_store.as_deref();
    let rows = if batch.closed {
        match integrations::batch_receipt(config, &batch.id, &batch.jobs, false, fence).await {
            Ok(Some(rows)) => rows,
            Ok(None) | Err(_) => {
                return stored(store, move |store| state::defer_receipt(store, &batch.id)).await;
            }
        }
    } else {
        match integrations::start_batch(config, &batch.id, &batch.jobs, false, fence).await {
            Ok(rows) => rows,
            Err(failure) if failure.known_unadmitted => {
                return stored(store, move |store| {
                    state::settle_batch(store, &batch.id, "refused")
                })
                .await;
            }
            Err(_) => return Ok(()),
        }
    };
    stored(store, move |store| state::admitted(store, &batch, rows)).await
}

/// Adds best-effort Run process observations without making Pool reads depend on Run.
async fn observe_overview(config: &Config, reply: &mut ChatReply) {
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        process_state(config, reply),
    )
    .await;
}

async fn process_state(config: &Config, reply: &mut ChatReply) {
    let ChatReply::Overview(overview) = reply else {
        return;
    };
    if !overview
        .roster
        .iter()
        .any(|seat| !seat.retired && seat.agent_id.is_some())
    {
        return;
    }
    let Ok(run_store) = integrations::run_store_identity(config).await else {
        return;
    };
    let mut observations = tokio::task::JoinSet::new();
    for (index, seat) in overview.roster.iter().enumerate() {
        if !seat.retired
            && let Some(agent) = &seat.agent_id
            && seat.run_store_id.as_deref() == Some(&run_store)
        {
            let (agent, config) = (agent.clone(), config.clone());
            observations.spawn(async move {
                (
                    index,
                    integrations::observe_run_activity(&config, &agent).await,
                )
            });
        }
    }
    while let Some(result) = observations.join_next().await {
        if let Ok((index, Ok(observation))) = result {
            overview.roster[index].process = if observation
                .failure
                .as_ref()
                .is_some_and(crate::chat_recovery::Failure::waiting_for_quota)
            {
                "waiting for quota".into()
            } else {
                observation.runtime.into()
            };
            overview.roster[index].sequence = Some(observation.sequence);
        }
    }
}

async fn write(stream: &mut UnixStream, value: &impl Serialize) -> Result<(), Fault> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| Fault::Internal)?;
    if bytes.len() >= integrations::MAX_FRAME {
        return Err(Fault::Internal);
    }
    bytes.push(b'\n');
    tokio::time::timeout(EXCHANGE_TIMEOUT, stream.write_all(&bytes))
        .await
        .map_err(|_| Fault::Unavailable)?
        .map_err(|_| Fault::Unavailable)
}

/// Connects the owner MCP to the expected resident and forwards exactly one owner command.
pub(crate) async fn frontend(
    path: &Path,
    uid: u32,
    tool: String,
    arguments: Value,
) -> Result<CallToolResult, Fault> {
    #[cfg(target_os = "linux")]
    {
        tokio::time::timeout(EXCHANGE_TIMEOUT * 5, async {
            let mut stream = connect_owner(path, uid).await?;
            write(&mut stream, &OwnerRequest { tool, arguments }).await?;
            let bytes = integrations::read_frame(&mut stream).await?;
            if let Ok(reply) = serde_json::from_slice::<CallToolResult>(&bytes) {
                return Ok(reply);
            }
            let envelope: crate::observer::Envelope =
                serde_json::from_slice(&bytes).map_err(|_| Fault::Unavailable)?;
            Err(envelope
                .error
                .map_or(Fault::Unavailable, |error| error.code))
        })
        .await
        .map_err(|_| Fault::Unavailable)?
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, uid, tool, arguments);
        Err(Fault::Unavailable)
    }
}

/// Distinguishes a temporary miss from a role Run cannot observe.
pub(crate) enum NoticeAddress {
    Address(String),
    RestrictedRole,
}

/// Resolves a member's current native destination, fenced to its Run store.
pub(crate) async fn notice_address(
    config: &Config,
    binding: &crate::domain::Binding,
) -> Option<NoticeAddress> {
    let agent = binding.run_id.as_deref()?;
    let store = binding.run_store_id.as_deref()?;
    if integrations::run_store_identity(config)
        .await
        .ok()?
        .as_str()
        != store
    {
        return None;
    }
    let observation = integrations::observe_run(config, agent, None).await.ok()?;
    if integrations::run_store_identity(config)
        .await
        .ok()?
        .as_str()
        != store
    {
        return None;
    }
    if observation.restricted_role {
        Some(NoticeAddress::RestrictedRole)
    } else {
        observation.address.map(NoticeAddress::Address)
    }
}

/// Verifies the owner socket and peer before sending a request.
pub(crate) async fn connect_owner(path: &Path, uid: u32) -> Result<UnixStream, Fault> {
    #[cfg(target_os = "linux")]
    {
        crate::config::identity_uid_map()?;
        let before = crate::config::shared_run_socket(path, uid)?;
        let stream = UnixStream::connect(path)
            .await
            .map_err(|_| Fault::Unavailable)?;
        if stream.peer_cred().map_err(|_| Fault::Unauthorized)?.uid() != uid
            || crate::config::shared_run_socket(path, uid)? != before
        {
            return Err(Fault::Unauthorized);
        }
        Ok(stream)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, uid);
        Err(Fault::Unavailable)
    }
}

/// Cursor and short-lived cooldowns for addressed chats. Only recently sampled chats are retained.
#[derive(Default)]
struct StallSchedule {
    cursor: String,
    sampled: Vec<(String, Instant)>,
}

impl StallSchedule {
    /// Allow a new observation once the chat's cooldown expires.
    fn sample_due(&mut self, pool_id: &str, now: Instant, spacing: Duration) -> bool {
        self.sampled
            .retain(|(_, at)| now.duration_since(*at) < spacing);
        if self.sampled.iter().any(|(id, _)| id == pool_id) {
            return false;
        }
        self.sampled.push((pool_id.to_owned(), now));
        true
    }
}

/// Rotates every five seconds independently of delivery, limiting repeat reads for sparse chats.
pub(crate) async fn monitor_stalls(
    config: Config,
    store: SharedStore,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Fault> {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let spacing = Duration::from_secs(u64::from(config.stall_threshold_secs.clamp(5, 30)));
    let mut schedule = StallSchedule::default();
    while !*stopped.borrow() {
        tokio::select! {
            biased;
            _ = stopped.changed() => break,
            _ = interval.tick() => check_stall(&config, &store, &mut schedule, spacing, &mut stopped).await?,
        }
    }
    Ok(())
}

/// Samples one addressed chat, abandoning a read on shutdown before recording a notice.
async fn check_stall(
    config: &Config,
    store: &SharedStore,
    schedule: &mut StallSchedule,
    spacing: Duration,
    stopped: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(), Fault> {
    let after = schedule.cursor.clone();
    let (next, candidate) = stored(store, move |store| state::next_stall(store, &after)).await?;
    schedule.cursor = next;
    let Some(candidate) = candidate else {
        return Ok(());
    };
    if !schedule.sample_due(&candidate.pool_id, Instant::now(), spacing) {
        return Ok(());
    }
    let sample = tokio::select! {
        biased;
        _ = stopped.changed() => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(2), stall_activity(config, &candidate.roster)) => result,
    };
    let Ok(Some((sequences, idle, finished_at_ms))) = sample else {
        return Ok(());
    };
    let threshold = u64::from(config.stall_threshold_secs) * 1000;
    let now = crate::observer::now()?;
    stored(store, move |store| {
        state::record_stall(
            store,
            candidate,
            sequences,
            idle,
            finished_at_ms,
            now,
            threshold,
        )
    })
    .await
}

/// Returns fenced sequences, idle state and latest execution end time if all seats report one.
/// Unknown Run evidence defers the check.
async fn stall_activity(
    config: &Config,
    roster: &[crate::domain::Binding],
) -> Option<(Vec<u64>, bool, Option<u64>)> {
    let run_store = integrations::run_store_identity(config).await.ok()?;
    let mut probes = tokio::task::JoinSet::new();
    for (index, seat) in roster.iter().enumerate() {
        let agent = seat.run_id.clone()?;
        if seat.run_store_id.as_deref() != Some(&run_store) {
            return None;
        }
        let config = config.clone();
        probes.spawn(async move {
            (
                index,
                integrations::observe_run_activity(&config, &agent).await,
            )
        });
    }
    let mut sequences = vec![0; roster.len()];
    let mut idle = true;
    let mut finished_at_ms = Some(0);
    while let Some(sample) = probes.join_next().await {
        let (index, observation) = sample.ok()?;
        let observation = observation.ok()?;
        if observation.runtime == "unknown"
            || roster[index]
                .run_sequence
                .is_some_and(|minimum| observation.sequence < minimum)
        {
            return None;
        }
        sequences[index] = observation.sequence;
        finished_at_ms = finished_at_ms
            .zip(observation.finished_at_ms)
            .map(|(latest, finished)| latest.max(finished));
        idle &= observation.runtime != "active"
            && !observation
                .failure
                .as_ref()
                .is_some_and(crate::chat_recovery::Failure::waiting_for_quota);
    }
    (integrations::run_store_identity(config).await.ok()? == run_store).then_some((
        sequences,
        idle,
        finished_at_ms,
    ))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "chat_tests.rs"]
mod tests;
