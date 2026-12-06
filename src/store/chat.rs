//! Ordinary Run chat state, sharing the resident roster, journal and mutation receipts.
use super::*;
use crate::{
    chat::{Start, StartMember, *},
    integrations::BatchAdmission,
    response::one_line,
};
use bridge_sdk::bridge_protocol::{NativeAddress, Payload};
use serde_json::{Value, json};

/// Terminal outcome for a member notice whose Bridge address could not be resolved.
pub(crate) const NOTICE_UNDELIVERABLE: &str = "notice_undeliverable";

/// Safe, finite explanations for failures before Bridge publication.
#[derive(Clone, Copy)]
pub(crate) enum UndeliverableReason {
    RestrictedRole,
    AddressDeadline,
    Closing,
}

impl UndeliverableReason {
    /// Returns the stored and displayed reason without provider-supplied text.
    fn label(self) -> &'static str {
        match self {
            Self::RestrictedRole => "restricted role",
            Self::AddressDeadline => "address unresolved at deadline",
            Self::Closing => "address unresolved during close",
        }
    }
}

const OWNER_NOTICE_BACKLOG: i64 = 20;

/// Late status lookups have a separate per-tick budget and a per-notice interval.
const LATE_NOTICE_POLLS_PER_TICK: u16 = 2;
const LATE_NOTICE_INTERVAL_MS: i64 = 900_000;

const OWNER: &str = "pool-chat-v1-owner";

/// Installs the chat discriminator, immutable batch inputs and agreement ledger.
pub(super) fn migrate(db: &Connection) -> Result<(), Fault> {
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS chat_pools(pool TEXT PRIMARY KEY REFERENCES pools(id), owner_address TEXT);
        CREATE TABLE IF NOT EXISTS chat_batches(
            id TEXT PRIMARY KEY, pool TEXT NOT NULL REFERENCES chat_pools(pool),
            request_key TEXT NOT NULL, digest TEXT NOT NULL, jobs TEXT NOT NULL,
            old_agent_id TEXT, is_start INTEGER NOT NULL, run_store TEXT, state TEXT NOT NULL DEFAULT 'pending',
            closed_at_ms INTEGER, next_receipt_ms INTEGER NOT NULL DEFAULT 0,
            receipt_delay_ms INTEGER NOT NULL DEFAULT 5000,
            UNIQUE(pool, request_key, is_start));
        CREATE UNIQUE INDEX IF NOT EXISTS chat_pending_batch ON chat_batches(pool) WHERE state='pending';
        CREATE TABLE IF NOT EXISTS chat_notice_targets(effect TEXT PRIMARY KEY REFERENCES effects(id), member TEXT NOT NULL REFERENCES members(id));
        CREATE TABLE IF NOT EXISTS chat_agreements(
            pool TEXT PRIMARY KEY REFERENCES chat_pools(pool), id TEXT NOT NULL UNIQUE, data TEXT NOT NULL);
        CREATE TRIGGER IF NOT EXISTS chat_agreement_immutable BEFORE UPDATE ON chat_agreements BEGIN SELECT RAISE(ABORT,'chat agreement is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS chat_agreement_retained BEFORE DELETE ON chat_agreements BEGIN SELECT RAISE(ABORT,'chat agreement is retained'); END;
        PRAGMA user_version=18;")?;
    let installed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='inventory_rev_chat_pools_INSERT')",
        [],
        |r| r.get(0),
    )?;
    if !installed {
        inventory_revision_triggers(db, &["chat_pools", "chat_batches", "chat_agreements"])?;
    }
    Ok(())
}

/// Adds durable retry timing and a unique event/seat key to existing notices.
pub(super) fn migrate_notices(db: &Connection) -> Result<(), Fault> {
    db.execute_batch("
        ALTER TABLE chat_notice_targets RENAME TO chat_notice_v18;
        CREATE TABLE chat_notice_targets(
            effect TEXT PRIMARY KEY REFERENCES effects(id),
            member TEXT NOT NULL REFERENCES members(id),
            event INTEGER NOT NULL REFERENCES events(id),
            close_notice INTEGER NOT NULL DEFAULT 0,
            resolve_until_ms INTEGER NOT NULL,
            next_resolve_ms INTEGER NOT NULL DEFAULT 0,
            resolve_delay_ms INTEGER NOT NULL DEFAULT 5000,
            pending INTEGER NOT NULL DEFAULT 1,
            send_started INTEGER NOT NULL DEFAULT 0,
            custody_confirmed INTEGER NOT NULL DEFAULT 0,
            publish_until_ms INTEGER,
            UNIQUE(event,member));
        CREATE INDEX chat_notices_by_member ON chat_notice_targets(member);
        CREATE INDEX chat_notices_due ON chat_notice_targets(next_resolve_ms,event,effect) WHERE pending=1;
        CREATE INDEX IF NOT EXISTS regular_effect_state ON effects(state,sequence)
            WHERE json_extract(data,'$.work.address') IS NOT 'pool-chat-unresolved';")?;
    let deadline = receipt_clock()? + 600_000;
    {
        let mut stmt = db.prepare(
            "SELECT e.id,e.pool,n.member,e.data,e.state,p.effect IS NOT NULL
            FROM chat_notice_v18 n JOIN effects e ON e.id=n.effect
            LEFT JOIN publications p ON p.effect=e.id",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let effect_id: String = row.get(0)?;
            let pool_id: String = row.get(1)?;
            let member: String = row.get(2)?;
            let mut effect: Effect = decode(&row.get::<_, String>(3)?)?;
            let state: String = row.get(4)?;
            let frozen: bool = row.get(5)?;
            let Work::Deliver { text, .. } = &mut effect.work else {
                return Err(Fault::Internal);
            };
            let prefix = format!("Pool {pool_id} event ");
            let event_id: i64 = text
                .strip_prefix(&prefix)
                .and_then(|header| header.split_once(' '))
                .and_then(|(id, _)| id.parse().ok())
                .ok_or(Fault::Internal)?;
            let mut event: Event = decode(&db.query_row(
                "SELECT data FROM events WHERE pool=?1 AND id=?2",
                params![pool_id, event_id],
                |r| r.get::<_, String>(0),
            )?)?;
            event.event_id = u64::try_from(event_id).map_err(|_| Fault::Internal)?;
            if !matches!(event.kind.as_str(), "message" | "direct_message")
                || *text != format!("{prefix}{event_id} ({}).\n{}", event.kind, event.body)
            {
                return Err(Fault::Internal);
            }
            if !frozen {
                let author = if let Author::Member(id) = &event.author {
                    db.query_row(
                        "SELECT data FROM members WHERE pool=?1 AND id=?2",
                        params![pool_id, id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                    .map(|data| decode::<Binding>(&data))
                    .transpose()?
                } else {
                    None
                };
                *text = format!(
                    "[agent-pool] Pool {pool_id}: {}",
                    message_notice(&event, author.as_slice())
                );
                db.execute(
                    "UPDATE effects SET data=?2 WHERE id=?1",
                    params![effect_id, encode(&effect)?],
                )?;
            }
            let pending = matches!(
                state.as_str(),
                "queued" | "inflight" | "unknown" | "custody"
            );
            // A v18 freeze did not distinguish a possible publish from a known-unsent freeze.
            db.execute("INSERT INTO chat_notice_targets(effect,member,event,resolve_until_ms,pending,send_started,custody_confirmed,publish_until_ms)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![effect_id,member,event_id,deadline,pending,frozen,state=="custody",frozen.then_some(deadline)])?;
        }
    }
    db.execute_batch("DROP TABLE chat_notice_v18; PRAGMA user_version=19;")?;
    inventory_revision_triggers(db, &["chat_notice_targets"])
}

/// Records the authenticated starter for new chats. Older chats have no starter proof.
pub(super) fn migrate_owner_binding(db: &Connection) -> Result<(), Fault> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS chat_starters(
            pool TEXT PRIMARY KEY REFERENCES chat_pools(pool), uid INTEGER NOT NULL
        ); PRAGMA user_version=20;",
    )?;
    Ok(())
}

/// Adds notice observations. Legacy custody is known at least as of this upgrade.
pub(super) fn migrate_notice_visibility(db: &Connection) -> Result<(), Fault> {
    db.execute_batch(
        "ALTER TABLE chat_notice_targets ADD COLUMN observed_at_ms INTEGER;
         ALTER TABLE chat_notice_targets ADD COLUMN custody_since_ms INTEGER;
         ALTER TABLE chat_notice_targets ADD COLUMN undeliverable_reason TEXT;
         CREATE INDEX chat_notices_member_event ON chat_notice_targets(member,event DESC);
         CREATE INDEX chat_notices_late_status ON chat_notice_targets(next_resolve_ms,event,effect)
         WHERE pending=0 AND custody_since_ms IS NOT NULL;
         CREATE INDEX chat_notices_held_by_member ON chat_notice_targets(member)
         WHERE custody_since_ms IS NOT NULL;
         PRAGMA user_version=22;",
    )?;
    db.execute(
        "UPDATE chat_notice_targets SET custody_since_ms=?1 WHERE custody_confirmed=1
         AND effect IN (SELECT id FROM effects WHERE state IN ('custody','unknown'))",
        [receipt_clock()?],
    )?;
    Ok(())
}

/// Retains each journal notice's association with its shared frozen publication.
pub(super) fn migrate_notice_digests(db: &Connection) -> Result<(), Fault> {
    db.execute_batch(
        "ALTER TABLE chat_notice_targets ADD COLUMN digest_effect TEXT REFERENCES publications(effect);
         ALTER TABLE chat_notice_targets ADD COLUMN digest_continuation INTEGER NOT NULL DEFAULT 0;
         CREATE INDEX chat_notices_digest ON chat_notice_targets(digest_effect)
         WHERE digest_effect IS NOT NULL;
         PRAGMA user_version=23;",
    )?;
    Ok(())
}

/// Shares the eligible queue between the claim and freeze transactions.
pub(super) fn install_digest_candidates(db: &Connection) -> Result<(), Fault> {
    db.execute_batch(
        "CREATE TEMP VIEW chat_digest_candidates AS
         SELECT n.effect,n.member,n.event,n.digest_continuation,j.data
         FROM chat_notice_targets n JOIN effects e ON e.id=n.effect JOIN events j ON j.id=n.event
         WHERE n.pending=1 AND n.send_started=0 AND n.close_notice=0
         AND e.state='queued' AND NOT coalesce(json_extract(e.data,'$.work.urgent'),0)
         AND json_extract(j.data,'$.recorded_at_ms') IS NOT NULL
         AND json_extract(j.data,'$.kind') IN
             ('message','direct_message')
         AND NOT EXISTS(SELECT 1 FROM publications p WHERE p.effect=n.effect);",
    )?;
    Ok(())
}

/// Bridge publication kind for coalesced chat notices.
pub(super) const DIGEST_KIND: &str = "pool.chat-digest";
const MAX_DIGEST_BYTES: usize = 4096;
const MAX_DIGEST_MESSAGES: u16 = 8;

/// Builds the oldest bounded prefix for this recipient, retaining the first overflow row.
pub(super) fn notice_digest(
    db: &Connection,
    effect_id: &str,
) -> Result<Option<(Payload, Vec<String>)>, Fault> {
    let mut stmt = db.prepare_cached(
        "SELECT n.effect,c.data,c.digest_continuation
         FROM chat_digest_candidates a JOIN chat_notice_targets n
         ON n.member=a.member AND n.event>=a.event
         LEFT JOIN chat_digest_candidates c ON c.effect=n.effect
         WHERE a.effect=?1 ORDER BY n.event LIMIT ?2",
    )?;
    let mut rows = stmt.query(params![effect_id, MAX_DIGEST_MESSAGES + 1])?;
    let mut lines = String::new();
    let mut members = Vec::new();
    let mut since = String::new();
    let mut continuation = false;
    let mut overflow = None;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let Some(raw) = row.get::<_, Option<String>>(1)? else {
            break;
        };
        let event: Event = decode(&raw)?;
        let time = event
            .recorded_at_ms
            .and_then(|ms| i64::try_from(ms).ok())
            .and_then(chrono::DateTime::from_timestamp_millis)
            .ok_or(Fault::Internal)?;
        let name = match &event.author {
            Author::Member(member) => binding_any(db, member)?.0.member.name,
            _ => notice_author(&event).into(),
        };
        let name = one_line(&name, 96);
        let direct = event.kind == "direct_message";
        let recipients = event
            .recipient
            .iter()
            .chain(event.audience.iter().flatten())
            .map(|id| Ok(one_line(&binding_any(db, id)?.0.member.name, 24)))
            .collect::<Result<Vec<_>, Fault>>()?;
        let recipients = if recipients.is_empty() {
            "all".into()
        } else {
            recipients.join(", ")
        };
        let direct_label = if direct { " (direct)" } else { "" };
        let body = one_line(&event.body.replace("\r\n", "\n"), 1_000);
        let line = format!(
            "\n- {} {name} → {recipients}{direct_label}: {body}",
            time.format("%H:%M:%S")
        );
        // Leave room for the header, including the bounded message count.
        if members.len() == usize::from(MAX_DIGEST_MESSAGES)
            || lines.len() + line.len() + 48 > MAX_DIGEST_BYTES
        {
            overflow = Some(id);
            break;
        }
        if members.is_empty() {
            since = time.format("%H:%M").to_string();
            continuation = row.get(2)?;
        }
        members.push(id);
        lines.push_str(&line);
    }
    if members.is_empty() || (members.len() == 1 && !continuation) {
        return Ok(None);
    }
    if let Some(id) = overflow {
        db.execute(
            "UPDATE chat_notice_targets SET digest_continuation=1 WHERE effect=?1",
            [&id],
        )?;
    }
    let payload = Payload::new(format!(
        "Pool chat, {} messages since {since}:{lines}",
        members.len()
    ))
    .map_err(|_| Fault::Invalid)?;
    members.remove(0);
    Ok(Some((payload, members)))
}

/// Reads the authenticated starter proof, if the pool was started under schema v20.
fn starter_uid(db: &Connection, pool_id: &str) -> Result<Option<u32>, Fault> {
    Ok(db
        .query_row(
            "SELECT uid FROM chat_starters WHERE pool=?1",
            [pool_id],
            |row| row.get(0),
        )
        .optional()?)
}

/// Binds once and enqueues recent owner notices in the same write transaction.
pub(crate) fn bind_owner(
    store: &mut Store,
    pool_id: &str,
    uid: u32,
    address: &str,
) -> Result<(), Fault> {
    identifier(pool_id)?;
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    if starter_uid(&tx, pool_id)? != Some(uid) {
        return Err(Fault::Unauthorized);
    }
    if let Some(previous) = owner_address(&tx, pool_id)? {
        return if previous == address {
            Ok(())
        } else {
            Err(Fault::Conflict)
        };
    }
    tx.execute(
        "UPDATE chat_pools SET owner_address=?2 WHERE pool=?1",
        params![pool_id, address],
    )?;
    {
        let mut stmt = tx.prepare(
            "WITH recent AS (
                SELECT id,data FROM events WHERE pool=?1
                AND (json_extract(data,'$.kind') IN ('owner_message','pool_completed')
                    OR (json_extract(data,'$.audience') IS NULL
                        AND json_extract(data,'$.kind') IN ('member_execution_failed','member_resume_attempt','member_resume_outcome')))
                ORDER BY id DESC LIMIT ?2
            )
            SELECT id,data FROM recent
            UNION ALL
            SELECT id,data FROM events WHERE pool=?1
                AND json_extract(data,'$.kind') IN ('seat_joined','seats_add_refused','seats_add_expired','seats_join_expired')
            ORDER BY id",
        )?;
        let mut rows = stmt.query(params![pool_id, OWNER_NOTICE_BACKLOG])?;
        while let Some(row) = rows.next()? {
            let mut event: Event = decode(&row.get::<_, String>(1)?)?;
            event.event_id = u64::try_from(row.get::<_, i64>(0)?).map_err(|_| Fault::Internal)?;
            if event.kind != "pool_completed" {
                queue_owner_notice(&tx, pool_id, address, &event, None)?;
            } else {
                let record = agreement(&tx, pool_id, None)?.ok_or(Fault::Internal)?;
                queue_owner_notice(&tx, pool_id, address, &event, Some(&record.completion_id))?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// Uses the same delivery content for live and replayed owner notices.
pub(super) fn queue_owner_notice(
    db: &Connection,
    pool_id: &str,
    address: &str,
    event: &Event,
    completion: Option<&str>,
) -> Result<(), Fault> {
    let text = match completion {
        Some(id) => format!(
            "Pool {pool_id} completed. Agreement {id}. Read pool_completion_get for the result."
        ),
        None => format!(
            "Pool {pool_id} event {} ({}).\n{}",
            event.event_id, event.kind, event.body
        ),
    };
    queue_delivery(
        db,
        pool_id,
        None,
        address,
        &format!("owner:{pool_id}"),
        text,
        Some(event.event_id),
        false,
    )
}
/// Checks the mode without exposing routing metadata.
pub(crate) fn enabled(db: &Connection, pool: &str) -> Result<bool, Fault> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM chat_pools WHERE pool=?1)",
        [pool],
        |r| r.get(0),
    )?)
}

/// Returns the optional owner destination for a chat-mode event.
pub(super) fn owner_address(db: &Connection, pool: &str) -> Result<Option<String>, Fault> {
    Ok(db.query_row(
        "SELECT owner_address FROM chat_pools WHERE pool=?1",
        [pool],
        |r| r.get(0),
    )?)
}

/// Reads a chat agreement by pool and optionally an exact agreement ID.
pub(super) fn agreement(
    db: &Connection,
    pool: &str,
    id: Option<&str>,
) -> Result<Option<Agreement>, Fault> {
    db.query_row(
        "SELECT data FROM chat_agreements WHERE pool=?1 AND (?2 IS NULL OR id=?2)",
        params![pool, id],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|raw| decode(&raw))
    .transpose()
}

/// Final vote and its agreement, journal event, and notice share the mutation transaction.
pub(super) fn commit_agreement(
    db: &Connection,
    pool: &Pool,
    roster: &[Binding],
) -> Result<String, Fault> {
    let proposal = pool.proposal.as_ref().ok_or(Fault::Internal)?;
    let completion_id = id();
    let event = append_event(
        db,
        pool,
        "pool_completed",
        Author::Service,
        format!(
            "Agreement {completion_id} committed for proposal {}.",
            proposal.proposal_id
        ),
        None,
    )?;
    queue_chat_notices(db, pool, roster, &event, None)?;
    close_batches(db, &pool.pool_id)?;
    let mut ballots = Vec::with_capacity(proposal.voters.len());
    for seat_id in &proposal.voters {
        let binding = roster
            .iter()
            .find(|binding| &binding.member.member_id == seat_id)
            .ok_or(Fault::Internal)?;
        let ballot = proposal.votes.get(seat_id).ok_or(Fault::Internal)?;
        ballots.push(AgreementBallot {
            seat_id: seat_id.clone(),
            agent_id: binding.run_id.clone().ok_or(Fault::Internal)?,
            vote_event_id: ballot.vote_event_id.clone().ok_or(Fault::Internal)?,
        });
    }
    let record = Agreement {
        version: 1,
        completion_id,
        pool_id: pool.pool_id.clone(),
        revision: pool.revision,
        event_id: event.event_id.to_string(),
        proposal_id: proposal.proposal_id.clone(),
        roster_key: proposal.roster_key.clone(),
        result: proposal.result.clone(),
        ballots,
    };
    db.execute(
        "INSERT INTO chat_agreements (pool,id,data) VALUES (?1,?2,?3)",
        params![record.pool_id, record.completion_id, encode(&record)?],
    )?;
    if let Some(address) = owner_address(db, &record.pool_id)? {
        queue_owner_notice(
            db,
            &record.pool_id,
            &address,
            &event,
            Some(&record.completion_id),
        )?;
    }
    Ok(record.completion_id)
}

/// Frozen ordered batch shared by receipt lookup and admission.
#[derive(Serialize, serde::Deserialize)]
pub(crate) struct ChatBatch {
    pub closed: bool,
    /// Admission deadline for a pending add batch.
    pub admission_deadline_ms: Option<i64>,
    pub id: String,
    pub pool_id: String,
    pub request_key: String,
    pub jobs: Vec<BatchJob>,
    pub old_agent_id: Option<String>,
    pub run_store: Option<String>,
    pub state: String,
}

/// Durable discriminator in the existing integer is_start column.
#[derive(Clone, Copy)]
#[repr(i64)]
enum BatchKind {
    Replace = 0,
    Start = 1,
    Add = 2,
}

/// Time allowed for each add-members admission and onboarding phase.
const ADD_PHASE_MS: i64 = 600_000;

/// Looks up a launch key in the creation or existing-roster namespace.
fn batch_by_key(
    db: &Connection,
    pool: Option<&str>,
    key: &str,
    digest: &str,
) -> Result<Option<ChatBatch>, Fault> {
    let previous: Option<(String, String)> = db.query_row(
        "SELECT id,digest FROM chat_batches WHERE request_key=?1 AND ((?2 IS NULL AND is_start=1) OR (pool=?2 AND is_start<>1))",
        params![key, pool], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
    previous
        .map(|(id, previous_digest)| {
            if previous_digest != digest {
                return Err(Fault::Conflict);
            }
            batch_by_id(db, &id)
        })
        .transpose()
}

/// Loads the exact batch and whether dispatch has switched to receipt-only recovery.
fn batch_by_id(db: &Connection, id: &str) -> Result<ChatBatch, Fault> {
    let (
        pool_id,
        jobs,
        old_agent_id,
        run_store,
        state,
        request_key,
        receipt_only,
        admission_deadline_ms,
    ): (String, String, _, _, _, _, bool, _) = db.query_row(
        "SELECT pool,jobs,old_agent_id,run_store,state,request_key,closed_at_ms IS NOT NULL,
                CASE WHEN state='pending' THEN d.expires_ms END
         FROM chat_batches LEFT JOIN chat_add_deadlines d ON d.batch=id WHERE id=?1",
        [id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        },
    )?;
    Ok(ChatBatch {
        closed: receipt_only || pool(db, &pool_id)?.0.closed,
        admission_deadline_ms,
        id: id.into(),
        pool_id,
        request_key,
        jobs: decode(&jobs)?,
        old_agent_id,
        run_store,
        state,
    })
}

fn make_job(
    db: &Connection,
    pool: &Pool,
    member: StartMember,
    slot: &str,
) -> Result<BatchJob, Fault> {
    let StartMember {
        assignment,
        mut spec,
    } = member;
    let spec_map = spec.as_object_mut().ok_or(Fault::Invalid)?;
    if ["pool_chat", "request_id", "orchestrator"]
        .iter()
        .any(|f| spec_map.contains_key(*f))
    {
        return Err(Fault::Invalid);
    }
    for field in ["provider", "model", "profile", "workdir"] {
        text(
            spec_map
                .get(field)
                .and_then(Value::as_str)
                .ok_or(Fault::Invalid)?,
            4096,
        )?;
    }
    let role = spec_map
        .get("profile")
        .and_then(Value::as_str)
        .ok_or(Fault::Invalid)?;
    if role == "research" {
        return Err(Fault::ChatResearchProfile);
    }
    crate::domain::assignment(role, role, &assignment)?;
    let mut binding = new_binding(pool, role, role, &assignment, None);
    // Run assigns the lineage root only at admission; until then the seat shows a
    // provisional name derived from its own member ID.
    binding.member.name = agent_mcp_names::name(&binding.member.member_id);
    let seat = &binding.member.member_id;
    let store_id: String = db.query_row(
        "SELECT store_id FROM inventory_source WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store_id = format!("store_{}", store_id.replace('-', ""));
    crate::domain::store_id(&store_id)?;
    let task = match spec_map.get("task") {
        Some(Value::String(task)) => task.as_str(),
        Some(_) => return Err(Fault::Invalid),
        None => &assignment,
    };
    let prompt = format!(
        "{task}\n\nPool {} seat {}. Assignment: {assignment}\nGoal: {}\nYour roster name and role are in pool_get. Use pool_get for the current revision, then pool_join. Use the Pool chat tools to coordinate and agree a result. {LEADER_ROUTING}",
        pool.pool_id, seat, pool.purpose
    );
    spec_map.insert("task".into(), json!(prompt));
    spec_map.insert(
        "pool_chat".into(),
        json!({"version":1,"pool_id":pool.pool_id,"seat_id":seat,"pool_store_id":store_id}),
    );
    save_binding(db, &binding, true)?;
    db.execute(
        "INSERT INTO member_slots(member,slot) VALUES (?1,?2)",
        params![seat, slot],
    )?;
    Ok(BatchJob {
        member_id: seat.clone(),
        spec,
        original_spec: None,
    })
}

/// Stores the frozen batch after checking the serialized Run payload bound.
fn save_batch(
    db: &Connection,
    pool_id: &str,
    key: &str,
    digest: &str,
    jobs: Vec<BatchJob>,
    old_agent_id: Option<String>,
    kind: BatchKind,
) -> Result<ChatBatch, Fault> {
    let batch_id = format!("agent-pool.chat.{}", id());
    let payload = encode(&jobs)?;
    if payload.len() > crate::integrations::MAX_FRAME - 1024 {
        return Err(Fault::Invalid);
    }
    db.execute("INSERT INTO chat_batches(id,pool,request_key,digest,jobs,old_agent_id,is_start) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![batch_id,pool_id,key,digest,payload,old_agent_id,kind as i64])?;
    batch_by_id(db, &batch_id)
}

/// A single SQL transaction reserves the pool, ordered seats and exact Run batch.
pub(crate) fn start(store: &mut Store, input: Start, starter_uid: u32) -> Result<ChatBatch, Fault> {
    let command = Command::Create(input.create.clone());
    command.validate()?;
    if !(1..=MAX_MEMBERS).contains(&input.members.len()) {
        return Err(Fault::Invalid);
    }
    if let Some(address) = &input.owner_address
        && !NativeAddress::parse(address).is_ok_and(|parsed| parsed.canonical() == *address)
    {
        return Err(Fault::Invalid);
    }
    let digest = format!("{:x}", Sha256::digest(encode(&input)?));
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(batch) = batch_by_key(&tx, None, &input.create.request_key, &digest)? {
        return Ok(batch);
    }
    let Reply::Receipt(receipt) = create(&tx, &owner(), &input.create, &command)? else {
        return Err(Fault::Internal);
    };
    let (pool, _) = pool(&tx, &receipt.pool_id)?;
    tx.execute(
        "INSERT INTO chat_pools(pool,owner_address) VALUES (?1,?2)",
        params![pool.pool_id, input.owner_address],
    )?;
    if !input.auto_resume {
        tx.execute(
            "INSERT INTO chat_resume_disabled(pool) VALUES (?1)",
            [&pool.pool_id],
        )?;
    }
    tx.execute(
        "INSERT INTO chat_starters(pool,uid) VALUES (?1,?2)",
        params![pool.pool_id, starter_uid],
    )?;
    let jobs = input
        .members
        .into_iter()
        .enumerate()
        .map(|(slot, member)| make_job(&tx, &pool, member, &format!("{slot:02}")))
        .collect::<Result<_, _>>()?;
    let batch = save_batch(
        &tx,
        &pool.pool_id,
        &input.create.request_key,
        &digest,
        jobs,
        None,
        BatchKind::Start,
    )?;
    tx.commit()?;
    Ok(batch)
}

/// Replacement retires the previous seat and reserves a new incarnation and durable batch.
pub(crate) fn replace(store: &mut Store, input: ReplaceSeat) -> Result<ChatBatch, Fault> {
    let digest = format!("{:x}", Sha256::digest(encode(&input)?));
    let Change {
        pool_id,
        request_key,
        ..
    } = &input.change;
    identifier(request_key)?;
    identifier(pool_id)?;
    identifier(&input.member_id)?;
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !enabled(&tx, pool_id)? {
        return Err(Fault::Forbidden);
    }
    if let Some(batch) = batch_by_key(&tx, Some(pool_id), request_key, &digest)? {
        return Ok(batch);
    }
    let mut pool = roster_launch_pool(&tx, &input.change)?;
    let old = bindings(&tx, pool_id)?
        .into_iter()
        .find(|b| b.member.member_id == input.member_id)
        .ok_or(Fault::Forbidden)?;
    let prior = old.run_id.clone();
    let slot: String = tx.query_row(
        "SELECT slot FROM member_slots WHERE member=?1",
        [&input.member_id],
        |r| r.get(0),
    )?;
    save_binding(&tx, &old, false)?;
    let job = make_job(&tx, &pool, input.member, &slot)?;
    stale(&mut pool);
    pool.revision = pool.revision.checked_add(1).ok_or(Fault::Internal)?;
    save_pool(&tx, &pool)?;
    let event = append_event(
        &tx,
        &pool,
        "seat_replaced",
        Author::Leader,
        format!("Seat {} replaced by {}.", input.member_id, job.member_id),
        None,
    )?;
    queue_chat_notices(&tx, &pool, std::slice::from_ref(&old), &event, None)?;
    let batch = save_batch(
        &tx,
        pool_id,
        request_key,
        &digest,
        vec![job],
        prior,
        BatchKind::Replace,
    )?;
    tx.commit()?;
    Ok(batch)
}

/// Checks first-execution fences after an authorized roster launch replay lookup.
fn roster_launch_pool(db: &Connection, change: &Change) -> Result<Pool, Fault> {
    let pool_id = &change.pool_id;
    let (pool, _) = pool(db, pool_id)?;
    if pool.closed {
        return Err(Fault::Closed);
    }
    if agreement(db, pool_id, None)?.is_some() {
        return Err(Fault::Completed);
    }
    if pool.revision != change.expected_revision {
        return Err(Fault::Stale);
    }
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM chat_batches WHERE pool=?1 AND state='pending')",
        [pool_id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Fault::Conflict);
    }
    Ok(pool)
}

/// Atomically reserves all requested seats while leaving an open ballot frozen.
pub(crate) fn add_members(store: &mut Store, input: AddMembers) -> Result<ChatBatch, Fault> {
    let Change {
        pool_id,
        request_key,
        ..
    } = &input.change;
    identifier(pool_id)?;
    identifier(request_key)?;
    if input.change.expected_revision == 0 || !(1..=MAX_MEMBERS).contains(&input.members.len()) {
        return Err(Fault::Invalid);
    }
    let digest = format!(
        "{:x}",
        Sha256::digest(encode(&("pool_add_members", &input.members))?)
    );
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !enabled(&tx, pool_id)? {
        return Err(Fault::Forbidden);
    }
    if let Some(batch) = batch_by_key(&tx, Some(pool_id), request_key, &digest)? {
        return Ok(batch);
    }
    let mut pool = roster_launch_pool(&tx, &input.change)?;
    let (current, last_slot): (u16, Option<String>) = tx.query_row(
        "SELECT count(*), max(s.slot) FROM members m JOIN member_slots s ON s.member=m.id
         WHERE m.pool=?1 AND m.current=1",
        [pool_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if usize::from(current) + input.members.len() > MAX_MEMBERS {
        return Err(Fault::Conflict);
    }
    // The prefix sorts appended slots after legacy two-digit slots. A gap
    // left by an expired seat never changes the order of the surviving seats.
    let last = last_slot.as_deref().map_or(Ok(0), |slot| {
        slot.trim_start_matches('~')
            .parse::<u64>()
            .map_err(|_| Fault::Internal)
    })?;
    let jobs = input
        .members
        .into_iter()
        .enumerate()
        .map(|(index, member)| {
            let slot = last.checked_add(index as u64 + 1).ok_or(Fault::Internal)?;
            make_job(&tx, &pool, member, &format!("~{slot:020}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ids = jobs
        .iter()
        .map(|job| job.member_id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    pool.revision = pool.revision.checked_add(1).ok_or(Fault::Internal)?;
    save_pool(&tx, &pool)?;
    append_event(
        &tx,
        &pool,
        "seats_add_requested",
        Author::Leader,
        format!("Reserved seats {ids}. Run admission is pending."),
        None,
    )?;
    let mut batch = save_batch(
        &tx,
        pool_id,
        request_key,
        &digest,
        jobs,
        None,
        BatchKind::Add,
    )?;
    let deadline = receipt_clock()? + ADD_PHASE_MS;
    tx.execute(
        "INSERT INTO chat_add_deadlines(batch,expires_ms) VALUES (?1,?2)",
        params![batch.id, deadline],
    )?;
    batch.admission_deadline_ms = Some(deadline);
    tx.commit()?;
    Ok(batch)
}

/// Identifies a seat reserved by the owner add-members workflow.
pub(super) fn is_added_seat(db: &Connection, pool: &str, member: &str) -> Result<bool, Fault> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM chat_batches b, json_each(b.jobs) j WHERE b.pool=?1 AND b.is_start=?2 AND json_extract(j.value,'$.member_id')=?3)",
        params![pool, BatchKind::Add as i64, member],
        |row| row.get(0),
    )?)
}

/// Refuses onboarding after the durable join deadline even if the sweep has yet to run.
pub(super) fn check_add_join_deadline(
    db: &Connection,
    pool: &str,
    member: &str,
) -> Result<(), Fault> {
    let expired: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM chat_add_deadlines d JOIN chat_batches b ON b.id=d.batch,
            json_each(b.jobs) j WHERE b.pool=?1 AND b.state='admitted'
            AND json_extract(j.value,'$.member_id')=?2 AND d.expires_ms<=?3)",
        params![pool, member, receipt_clock()?],
        |r| r.get(0),
    )?;
    if expired {
        Err(Fault::JoinDeadlineElapsed)
    } else {
        Ok(())
    }
}

/// Name a chat seat shows once Run admitted it: the Run display name when the
/// orchestrator set one and Pool knows it, else the generated name of the Run
/// lineage-root agent ID. Pool does not read Run display names today.
fn seat_name(run_display_name: Option<&str>, run_agent_id: &str) -> String {
    agent_mcp_names::display(run_display_name, run_agent_id)
}

/// Freezes the Run database identity before a first possible submission.
pub(crate) fn fence(
    store: &mut Store,
    batch: &str,
    run_store_id: &str,
) -> Result<ChatBatch, Fault> {
    store.db.execute(
        "UPDATE chat_batches SET run_store=?2 WHERE id=?1 AND run_store IS NULL AND state='pending'
         AND NOT EXISTS(SELECT 1 FROM chat_add_deadlines WHERE batch=?1 AND expires_ms<=?3)",
        params![batch, run_store_id, receipt_clock()?],
    )?;
    batch_by_id(&store.db, batch)
}

/// Installs a confirmed ordered Run receipt in one transaction.
pub(crate) fn admitted(
    store: &mut Store,
    batch: &ChatBatch,
    rows: Vec<BatchAdmission>,
) -> Result<(), Fault> {
    if rows.len() != batch.jobs.len() {
        return Err(Fault::Internal);
    }
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut late_seats = Vec::new();
    for (job, row) in batch.jobs.iter().zip(rows) {
        let (mut binding, current) = binding_any(&tx, &job.member_id)?;
        let first_admission = binding.run_id.is_none();
        if !first_admission && binding.run_id.as_deref() != Some(&row.agent_id) {
            return Err(Fault::Conflict);
        }
        binding.run_id = Some(row.agent_id);
        binding.run_sequence = Some(row.sequence);
        binding.run_execution_ref = Some(row.execution_ref);
        binding.run_store_id = batch.run_store.clone();
        // A new chat seat takes the stack-wide name of the Run lineage root it
        // runs as, so Pool, Run and Hub agree. Only the first installed admission
        // renames, so seats admitted before keep their stored name.
        if let (true, Some(run_agent_id)) = (first_admission, binding.run_id.as_deref()) {
            binding.member.name = seat_name(None, run_agent_id);
        }
        save_binding(&tx, &binding, current)?;
        if first_admission && current {
            late_seats.push(binding);
        }
    }
    if tx.execute(
        "UPDATE chat_batches SET state='admitted' WHERE id=?1 AND state='pending'",
        [&batch.id],
    )? != 0
    {
        tx.execute(
            "UPDATE chat_add_deadlines SET expires_ms=?2 WHERE batch=?1",
            params![batch.id, receipt_clock()? + ADD_PHASE_MS],
        )?;
    }
    if !late_seats.is_empty()
        && let Some(record) = agreement(&tx, &batch.pool_id, None)?
    {
        let (pool, _) = pool(&tx, &batch.pool_id)?;
        let raw: String = tx.query_row(
            "SELECT data FROM events WHERE pool=?1 AND id=?2",
            params![batch.pool_id, record.event_id],
            |row| row.get(0),
        )?;
        let mut event: Event = decode(&raw)?;
        event.event_id = record.event_id.parse().map_err(|_| Fault::Internal)?;
        queue_chat_notices(&tx, &pool, &late_seats, &event, None)?;
    }
    tx.commit()?;
    Ok(())
}

/// Fences dispatch at closure or agreement and leaves possible sends for receipt lookup.
pub(super) fn close_batches(db: &Connection, pool: &str) -> Result<(), Fault> {
    db.execute("UPDATE chat_batches SET state=CASE WHEN run_store IS NULL THEN 'not_launched' ELSE state END, closed_at_ms=?2 WHERE pool=?1 AND state='pending'",params![pool,receipt_clock()?])?;
    db.execute(
        "DELETE FROM chat_add_deadlines WHERE batch IN (SELECT id FROM chat_batches WHERE pool=?1)",
        [pool],
    )?;
    Ok(())
}

/// Checks whether an effect belongs to the chat notice lane.
pub(super) fn is_notice(db: &Connection, effect: &str) -> Result<bool, Fault> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM chat_notice_targets WHERE effect=?1)",
        [effect],
        |r| r.get(0),
    )?)
}

/// Settles a pending batch with definitive Run evidence.
pub(crate) fn settle_batch(store: &mut Store, id: &str, state: &str) -> Result<(), Fault> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let updated = tx.execute(
        "UPDATE chat_batches SET state=?2 WHERE id=?1 AND state='pending'",
        params![id, state],
    )?;
    if updated != 0
        && state == "refused"
        && tx.query_row(
            "SELECT is_start FROM chat_batches WHERE id=?1",
            [id],
            |row| row.get::<_, i64>(0),
        )? == BatchKind::Add as i64
    {
        tx.execute("DELETE FROM chat_add_deadlines WHERE batch=?1", [id])?;
        let batch = batch_by_id(&tx, id)?;
        let (mut pool, _) = pool(&tx, &batch.pool_id)?;
        if !pool.closed && agreement(&tx, &pool.pool_id, None)?.is_none() {
            for job in &batch.jobs {
                let (binding, _) = binding_any(&tx, &job.member_id)?;
                save_binding(&tx, &binding, false)?;
            }
            pool.revision = pool.revision.checked_add(1).ok_or(Fault::Internal)?;
            save_pool(&tx, &pool)?;
        }
        let ids = batch
            .jobs
            .iter()
            .map(|job| job.member_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let event = append_event(
            &tx,
            &pool,
            "seats_add_refused",
            Author::Service,
            format!("Run refused admission for seats {ids}."),
            None,
        )?;
        queue_chat_notices(&tx, &pool, &[], &event, None)?;
    }
    tx.commit()?;
    Ok(())
}

/// Retires one expired added group or its unjoined seats, preserving any frozen electorate.
pub(crate) fn expire_add_batch(store: &mut Store) -> Result<(), Fault> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let due: Option<String> = tx.query_row(
        "SELECT batch FROM chat_add_deadlines WHERE expires_ms<=?1 ORDER BY expires_ms,batch LIMIT 1",
        [receipt_clock()?],
        |r| r.get(0),
    ).optional()?;
    if let Some(id) = due {
        let batch = batch_by_id(&tx, &id)?;
        tx.execute("DELETE FROM chat_add_deadlines WHERE batch=?1", [&id])?;
        if matches!(batch.state.as_str(), "pending" | "admitted") && !batch.closed {
            retire_expired_add(&tx, &batch)?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Retires current pending seats and journals the phase that elapsed.
fn retire_expired_add(db: &Connection, batch: &ChatBatch) -> Result<(), Fault> {
    let mut retired = Vec::new();
    for job in &batch.jobs {
        let (binding, current) = binding_any(db, &job.member_id)?;
        if current && binding.member.state == MemberState::Pending {
            save_binding(db, &binding, false)?;
            retired.push(binding);
        }
    }
    if retired.is_empty() {
        return Ok(());
    }
    let (mut pool, _) = pool(db, &batch.pool_id)?;
    pool.revision = pool.revision.checked_add(1).ok_or(Fault::Internal)?;
    save_pool(db, &pool)?;
    let ids = retired
        .iter()
        .map(|b| b.member.member_id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let (kind, body) = if batch.state == "pending" {
        db.execute(
            "UPDATE chat_batches SET state='admission_expired' WHERE id=?1",
            [&batch.id],
        )?;
        let outcome = if batch.run_store.is_some() {
            "Run admission is unconfirmed."
        } else {
            "No Run submission occurred."
        };
        (
            "seats_add_expired",
            format!(
                "Admission deadline elapsed for seats {ids}. {outcome} Pool retired the seats."
            ),
        )
    } else {
        (
            "seats_join_expired",
            format!("Join deadline elapsed for seats {ids}. Pool retired the seats."),
        )
    };
    let event = append_event(db, &pool, kind, Author::Service, body, None)?;
    queue_chat_notices(db, &pool, &retired, &event, None)
}

/// Synthetic storage principal shared by all kernel-authorized owners.
fn owner() -> Actor {
    Actor {
        key: OWNER.into(),
        address: OWNER.into(),
    }
}

/// Checks the exact relay seat and Run lineage before executing or looking up a replay.
pub(crate) fn member(store: &mut Store, call: MemberCall) -> Result<ChatReply, ChatError> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(Fault::from)?;
    if !enabled(&tx, &call.pool_id)? {
        return Err(ChatError::NotMember);
    }
    let (pool, _) = pool(&tx, &call.pool_id)?;
    let Some(raw) = tx
        .query_row(
            "SELECT data FROM members WHERE id=?1 AND pool=?2",
            params![call.seat_id, call.pool_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(Fault::from)?
    else {
        return Err(ChatError::NotMember);
    };
    let binding: Binding = decode(&raw)?;
    if binding.run_id.as_deref() != Some(&call.agent_id)
        || binding.run_store_id.as_deref() != Some(&call.run_store_id)
    {
        let pending = binding.member.state == MemberState::Pending && binding.run_id.is_none()
            && tx.query_row("SELECT EXISTS(SELECT 1 FROM chat_batches b, json_each(b.jobs) j WHERE b.pool=?1 AND b.state='pending' AND b.run_store=?2 AND json_extract(j.value,'$.member_id')=?3)",
                params![call.pool_id, call.run_store_id, call.seat_id], |row| row.get::<_, bool>(0)).map_err(Fault::from)?;
        return Err(if pending {
            ChatError::AdmissionPending
        } else {
            ChatError::NotMember
        });
    }
    if pool.closed {
        return Err(ChatError::PoolClosed);
    }
    if binding.member.state == MemberState::Removed {
        return Err(ChatError::SeatRetired);
    }
    let mut args = call.arguments;
    for key in [
        "run_store_id",
        "agent_id",
        "sequence",
        "seat_id",
        "actor",
        "author",
        "pool_store_id",
    ] {
        args.remove(key);
    }
    args.insert("pool_id".into(), json!(call.pool_id));
    let response = if call.tool == "pool_get" {
        get(&tx, parse(Value::Object(args))?, Some(&call.seat_id))?
    } else {
        args.insert("request_key".into(), json!(call.request_id));
        let command = command(&call.tool, Value::Object(args))?;
        let actor = Actor {
            key: call.seat_id.clone(),
            address: call.seat_id.clone(),
        };
        ChatReply::Existing(execute_authorized(
            &tx,
            &actor,
            &command,
            None,
            true,
            None,
            Some(ChatActor::Member(&call.seat_id)),
        )?)
    };
    tx.commit().map_err(Fault::from)?;
    Ok(response)
}

/// Runs owner chat commands or compatibility reads under the group authority.
pub(crate) fn owner_call(store: &mut Store, tool: &str, args: Value) -> Result<ChatReply, Fault> {
    match tool {
        "pool_get" => get(&store.db, parse(args)?, None),
        "pool_list" => list(&store.db, parse(args)?),
        "pool_completion_get" => completion(&store.db, parse(args)?),
        "pool_post" | "pool_send_member" | "pool_close" => {
            let command = command(tool, args)?;
            let pid = &command.change().ok_or(Fault::Invalid)?.pool_id;
            let tx = store
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !enabled(&tx, pid)? {
                return Err(Fault::Forbidden);
            }
            let reply = execute_authorized(
                &tx,
                &owner(),
                &command,
                None,
                true,
                None,
                Some(ChatActor::Owner),
            )?;
            tx.commit()?;
            Ok(ChatReply::Existing(reply))
        }
        _ => Err(Fault::Invalid),
    }
}

fn completion(db: &Connection, input: CompletionGet) -> Result<ChatReply, Fault> {
    identifier(&input.pool_id)?;
    if let Some(id) = &input.completion_id {
        identifier(id)?;
    }
    if let Some(agreement) = agreement(db, &input.pool_id, input.completion_id.as_deref())? {
        return Ok(ChatReply::Agreement(agreement));
    }
    let id = input
        .completion_id
        .or(db
            .query_row(
                "SELECT completion_id FROM completion_records WHERE pool=?1",
                [&input.pool_id],
                |r| r.get(0),
            )
            .optional()?)
        .ok_or(Fault::Forbidden)?;
    Ok(ChatReply::Legacy(Box::new(crate::completion::page(
        db,
        &crate::completion::GetRequest {
            pool_id: input.pool_id,
            completion_id: id,
            section: input.section,
            after: input.after,
            limit: 1,
        },
    )?)))
}

fn list(db: &Connection, input: ListPools) -> Result<ChatReply, Fault> {
    let after = input.after.unwrap_or_default();
    if !after.is_empty() {
        identifier(&after)?;
    }
    let mut stmt = db.prepare(
        "
        SELECT p.id,p.data,COALESCE(a.id,c.completion_id) FROM pools p
        LEFT JOIN chat_agreements a ON a.pool=p.id LEFT JOIN completion_records c ON c.pool=p.id
        WHERE p.id>?1 AND (?2 IS NULL OR ?2=CASE WHEN json_extract(p.data,'$.closed') THEN 'closed'
             WHEN a.id IS NOT NULL OR c.completion_id IS NOT NULL THEN 'completed' ELSE 'open' END)
        ORDER BY p.id LIMIT 11",
    )?;
    let rows = stmt.query_map(
        params![after, input.state.as_ref().map(PoolState::as_str)],
        |r| Ok((r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
    )?;
    let mut pools = Vec::new();
    for row in rows {
        let (raw, completion) = row?;
        let pool: Pool = decode(&raw)?;
        pools.push(PoolRow {
            status: status(&pool, completion.is_some()),
            name: pool.name,
            id: pool.pool_id,
            completion,
        });
    }
    let more = pools.len() > 10;
    pools.truncate(10);
    let next = if more {
        pools.last().map(|p| p.id.clone())
    } else {
        None
    };
    Ok(ChatReply::List {
        returned: pools.len(),
        pools,
        next,
    })
}

fn status(pool: &Pool, complete: bool) -> &'static str {
    if pool.closed {
        "closed"
    } else if complete {
        "completed"
    } else {
        "open"
    }
}

/// Projects compact roster and proposal information or a privacy-filtered history page.
pub(crate) fn get(db: &Connection, input: GetPool, seat: Option<&str>) -> Result<ChatReply, Fault> {
    identifier(&input.pool_id)?;
    let (pool, _) = pool(db, &input.pool_id)?;
    if input
        .expected_revision
        .is_some_and(|revision| revision != pool.revision)
    {
        return Err(Fault::Stale);
    }
    if input.section == ChatSection::History {
        let after = match input.after.as_deref() {
            Some(cursor) => cursor
                .parse::<i64>()
                .ok()
                .filter(|n| *n >= 0 && n.to_string() == cursor)
                .ok_or(Fault::Invalid)?,
            None => 0,
        };
        let (page, more) = event_page(
            db,
            &input.pool_id,
            Some(after),
            i64::MAX,
            false,
            seat.map_or(HistoryAudience::Full, HistoryAudience::Member),
        )?;
        let events: Vec<_> = page
            .into_iter()
            .map(|event| ChatEvent {
                recorded_at_ms: event.recorded_at_ms,
                id: event.event_id.to_string(),
                kind: event.kind,
                author: match event.author {
                    Author::Leader => "leader".into(),
                    Author::Service => "service".into(),
                    Author::Member(id) => id,
                },
                recipient: event.recipient,
                notify: event.audience.map(|ids| {
                    ids.iter()
                        .map(|id| match binding_any(db, id) {
                            Ok((seat, _)) => format!("{} ({id})", seat.member.name),
                            Err(_) => id.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                }),
                body: event.body,
                message_event_id: event.message_event_id,
                part_index: event.part_index,
                part_count: event.part_count,
            })
            .collect();
        let next = events
            .last()
            .map_or_else(|| after.to_string(), |event| event.id.clone());
        return Ok(ChatReply::History {
            pool_id: input.pool_id,
            revision: pool.revision,
            events,
            more,
            next,
        });
    }
    let chat_pool = enabled(db, &input.pool_id)?;
    let owner_chat = seat.is_none() && chat_pool;
    if owner_chat && input.section == ChatSection::Members {
        return owner_member_page(db, &pool, input);
    }
    if input.section != ChatSection::Overview {
        let section = match input.section {
            ChatSection::Members => Section::Members,
            ChatSection::Proposal => Section::Proposal,
            ChatSection::Votes => Section::Votes,
            ChatSection::Criteria => Section::Criteria,
            ChatSection::Content => Section::Content,
            _ => return Err(Fault::Invalid),
        };
        let roster = bindings(db, &input.pool_id)?;
        let after = input
            .after
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| Fault::Invalid)?
            .unwrap_or(0);
        let query = Get {
            pool_id: input.pool_id,
            after,
            section,
            proposal_id: None,
            member_id: None,
            wait_seconds: 0.0,
            reverse: false,
            before: None,
            field: input.field,
            expected_revision: input.expected_revision,
        };
        Command::Get(query.clone()).validate()?;
        let mut reply = view(db, pool, roster, &query, false, HistoryAudience::Full)?;
        if enabled(db, &query.pool_id)?
            && let Reply::View(ref mut view) = reply
            && let Some(proposal) = &mut view.pool.proposal
        {
            for vote in proposal.votes.values_mut() {
                vote.validity = None;
            }
        }
        if query.section == Section::Proposal
            && let Some(member) = seat
            && let Reply::View(page) = &reply
            && page.pool.proposal.as_ref().is_some_and(|p| {
                p.state == ProposalState::Open && !p.voters.iter().any(|voter| voter == member)
            })
            && let Reply::View(page) = reply
        {
            return Ok(ChatReply::Proposal {
                page,
                not_in_electorate: true,
            });
        }
        return Ok(ChatReply::Existing(reply));
    }
    if input.after.is_some() || input.field.is_some() {
        return Err(Fault::Invalid);
    }
    let completion = agreement(db, &input.pool_id, None)?
        .map(|r| r.completion_id)
        .or(db
            .query_row(
                "SELECT completion_id FROM completion_records WHERE pool=?1",
                [&input.pool_id],
                |r| r.get(0),
            )
            .optional()?);
    let mut current = bindings(db, &input.pool_id)?;
    let current_count = current.len();
    let (mut omitted_retired, mut omitted_undeliverable) = (0, 0);
    if owner_chat {
        (omitted_retired, omitted_undeliverable) = db.query_row(
            "SELECT count(*),coalesce(sum((
                SELECT count(*) FROM chat_notice_targets n JOIN effects e ON e.id=n.effect
                WHERE n.member=older.id AND e.state='notice_undeliverable')),0)
             FROM (SELECT id FROM members WHERE pool=?1 AND current=0
                   ORDER BY rowid DESC LIMIT -1 OFFSET 5) older",
            [&input.pool_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut retained = db.prepare(
            "SELECT data FROM members WHERE pool=?1 AND current=0 ORDER BY rowid DESC LIMIT 5",
        )?;
        for raw in retained.query_map([&input.pool_id], |r| r.get::<_, String>(0))? {
            current.push(decode(&raw?)?);
        }
    }
    let roster = current
        .into_iter()
        .map(|binding| seat_row(db, binding))
        .collect::<Result<Vec<_>, _>>()?;
    let held_messages = if owner_chat
        || (chat_pool
            && seat.is_some_and(|id| {
                roster.iter().any(|row| {
                    row.seat_id == id && matches!(row.profile.as_str(), "leader" | "pool-leader")
                })
            })) {
        held_messages(db, &input.pool_id, &roster[..current_count])?
    } else {
        Vec::new()
    };
    let state = status(&pool, completion.is_some());
    let (ready, blocked) = pool
        .proposal
        .as_ref()
        .filter(|p| p.state != ProposalState::Stale)
        .map_or((0, 0), |proposal| {
            proposal
                .votes
                .values()
                .fold((0, 0), |(ready, blocked), ballot| {
                    match (&ballot.choice, ballot.checks_met) {
                        (Choice::Ready, Some(false)) | (Choice::Block, _) => (ready, blocked + 1),
                        (Choice::Ready, _) => (ready + 1, blocked),
                        _ => (ready, blocked),
                    }
                })
        });
    Ok(ChatReply::Overview(Overview {
        latest_admission: db
            .query_row(
                "SELECT CASE
                    WHEN state='pending' AND d.expires_ms<=?2 THEN 'add-members admission deadline elapsed'
                    WHEN state='pending' AND d.expires_ms IS NOT NULL THEN 'pending add-members admission'
                    WHEN state='pending' AND closed_at_ms<=?2-900000 THEN 'launch unconfirmed (closed pool)'
                    ELSE state END
                  FROM chat_batches b LEFT JOIN chat_add_deadlines d ON d.batch=b.id
                  WHERE pool=?1 ORDER BY b.rowid DESC LIMIT 1",
                params![input.pool_id, receipt_clock()?],
                |row| row.get(0),
            )
            .optional()?,
        pool_id: pool.pool_id,
        name: pool.name,
        purpose: brief(&pool.purpose, 600),
        revision: pool.revision,
        state,
        seat_count: current_count,
        omitted_retired,
        omitted_undeliverable,
        held_messages,
        roster,
        ready,
        blocked,
        completion,
        proposal: pool.proposal.map(|p| ProposalRow {
            id: p.proposal_id,
            roster_key: p.roster_key,
            state: p.state,
        }),
        acceptance: pool.acceptance.is_some(),
    }))
}

/// Builds an up-to-date launch summary for the caller, including any prior lineage to cancel.
pub(crate) fn launch_read(
    store: &Store,
    batch: &ChatBatch,
    is_start: bool,
    routed_uid: Option<u32>,
) -> Result<ChatReply, Fault> {
    let batch = batch_by_id(&store.db, &batch.id)?;
    let (pool, _) = pool(&store.db, &batch.pool_id)?;
    let mut seats = Vec::with_capacity(batch.jobs.len());
    for job in batch.jobs {
        let (binding, current) = binding_any(&store.db, &job.member_id)?;
        seats.push(LaunchSeat {
            id: job.member_id,
            name: binding.member.name,
            profile: binding.member.role,
            agent_id: binding.run_id,
            current,
            joined: binding.member.state == MemberState::Active,
        });
    }
    Ok(ChatReply::Launch {
        pool_id: batch.pool_id,
        revision: pool.revision,
        state: batch.state,
        request_key: batch.request_key,
        seats,
        old_agent_id: batch.old_agent_id,
        owner_binding_hint: if is_start && owner_address(&store.db, &pool.pool_id)?.is_none() {
            let starter = starter_uid(&store.db, &pool.pool_id)?;
            Some(if starter.is_some() && starter == routed_uid {
                OWNER_BIND_HINT
            } else {
                OWNER_BIND_UNAVAILABLE
            })
        } else {
            None
        },
    })
}

/// Lists current and retained chat seats in bounded, stable offset pages.
fn owner_member_page(db: &Connection, pool: &Pool, input: GetPool) -> Result<ChatReply, Fault> {
    if input.field.is_some() {
        return Err(Fault::Invalid);
    }
    let offset = input
        .after
        .as_deref()
        .unwrap_or("0")
        .parse::<i64>()
        .map_err(|_| Fault::Invalid)?;
    if offset < 0 || (offset != 0 && input.expected_revision.is_none()) {
        return Err(Fault::Invalid);
    }
    let mut stmt = db.prepare(
        "SELECT m.data FROM members m LEFT JOIN member_slots s ON s.member=m.id
         WHERE m.pool=?1 ORDER BY m.current DESC,
         CASE WHEN m.current=1 THEN coalesce(s.slot,m.id) END,
         CASE WHEN m.current=0 THEN m.rowid END DESC, m.id
         LIMIT 6 OFFSET ?2",
    )?;
    let rows = stmt.query_map(params![pool.pool_id, offset], |row| row.get::<_, String>(0))?;
    let mut roster = Vec::new();
    let mut more = false;
    for raw in rows {
        let raw = raw?;
        if roster.len() == 5 {
            more = true;
            break;
        }
        roster.push(seat_row(db, decode(&raw)?)?);
    }
    let count = roster.len() as i64;
    Ok(ChatReply::Members {
        pool_id: pool.pool_id.clone(),
        revision: pool.revision,
        roster,
        more,
        next: offset.saturating_add(count),
    })
}

/// Projects one safe chat seat including its latest notice and failure history.
fn seat_row(db: &Connection, binding: Binding) -> Result<SeatRow, Fault> {
    let admitted = binding.run_id.is_some();
    let admission = if admitted {
        "admitted".into()
    } else {
        db.query_row("SELECT b.state FROM chat_batches b,json_each(b.jobs) j WHERE b.pool=?1 AND json_extract(j.value,'$.member_id')=?2",
                params![binding.pool_id,binding.member.member_id], |r| r.get::<_,String>(0)).optional()?.unwrap_or_else(|| "unavailable".into())
    };
    let notice = seat_notice(db, &binding.member.member_id)?;
    let retired = binding.member.state == MemberState::Removed;
    Ok(SeatRow {
        notice,
        retired,
        seat_id: binding.member.member_id,
        name: binding.member.name,
        profile: binding.member.role,
        assignment: brief(&binding.member.task, 110),
        run_store_id: binding.run_store_id,
        sequence: binding.run_sequence,
        agent_id: binding.run_id,
        admitted: admission,
        joined: binding.member.state == MemberState::Active,
        process: "unknown".into(),
    })
}

/// Enqueues Bridge notices in the same transaction as their journal event.
pub(super) fn queue_chat_notices(
    db: &Connection,
    pool: &Pool,
    roster: &[Binding],
    event: &Event,
    owner_address: Option<&str>,
) -> Result<(), Fault> {
    if event.kind == "owner_message" {
        if let Some(address) = owner_address {
            queue_owner_notice(db, &pool.pool_id, address, event, None)?;
        }
        return Ok(());
    }
    if matches!(
        event.kind.as_str(),
        "seat_joined" | "seats_add_refused" | "seats_add_expired" | "seats_join_expired"
    ) && let Some(address) = self::owner_address(db, &pool.pool_id)?
    {
        queue_owner_notice(db, &pool.pool_id, &address, event, None)?;
    }
    // Final notices remain eligible after the recipient's access is revoked.
    let closing = matches!(
        event.kind.as_str(),
        "pool_closed" | "seat_replaced" | "seats_join_expired"
    );
    if pool.closed && !closing {
        return Ok(());
    }
    let text = match event.kind.as_str() {
        "member_execution_failed"
        | "member_resume_attempt"
        | "member_resume_outcome"
        | "seat_joined" => event.body.clone(),
        "message" | "direct_message" => message_notice(event, roster),
        "proposal_opened" => {
            let proposal = pool.proposal.as_ref().ok_or(Fault::Internal)?;
            format!(
                "A vote is requested on proposal {} from {author}. Read pool_get for context and respond with pool_vote.",
                proposal.proposal_id,
                author = notice_author(event),
            )
        }
        "pool_closed" => {
            "Pool closed. Seat access ended. Call finish to close your execution.".into()
        }
        "seat_replaced" => "Your seat was replaced. Call finish to close your execution.".into(),
        "seats_join_expired" => {
            "Your join deadline elapsed. Seat access ended. Call finish to close your execution."
                .into()
        }
        "pool_completed" => format!(
            "{}. The leader can read the agreement with pool_completion_get. Call finish to close your execution.",
            event.body.trim_end_matches('.')
        ),
        _ => return Ok(()),
    };
    let text = format!("[agent-pool] Pool {}: {text}", pool.pool_id);
    let enqueued_at = receipt_clock()?;
    let deadline = enqueued_at + 600_000;
    let event_id = i64::try_from(event.event_id).map_err(|_| Fault::Internal)?;
    for binding in roster {
        let member = &binding.member.member_id;
        if (event.kind != "direct_message"
            && matches!(&event.author, Author::Member(id) if id == member))
            || event
                .recipient
                .as_ref()
                .is_some_and(|recipient| recipient != member)
            || binding.run_id.is_none()
            || (event.kind == "seat_joined" && binding.member.state != MemberState::Active)
            || (!closing && !binding_any(db, member)?.1)
            || event
                .audience
                .as_ref()
                .is_some_and(|audience| !audience.contains(member))
        {
            continue;
        }
        let effect = queue(
            db,
            &pool.pool_id,
            None,
            Work::Deliver {
                address: "pool-chat-unresolved".into(),
                scope: scope(member),
                text: text.clone(),
                urgent: urgent_member_notice(event, member),
            },
        )?;
        db.execute(
            "INSERT INTO chat_notice_targets(effect,member,event,close_notice,resolve_until_ms,next_resolve_ms) VALUES (?1,?2,?3,?4,?5,?6)",
            params![effect, member, event_id, closing, deadline, enqueued_at],
        )?;
    }
    Ok(())
}

/// Formats the same quoted message data for new and migrated member notices.
fn message_notice(event: &Event, roster: &[Binding]) -> String {
    let kind = if event.kind == "message" {
        "New message"
    } else {
        "New direct message"
    };
    let mut body = brief(&event.body, 2000);
    if body.len() > 2000 {
        // Valid journal text escapes at most two bytes per input byte.
        body = brief(&event.body, 995);
    }
    let to = crate::store::audience_label(event, roster)
        .map_or_else(String::new, |to| format!(" To: {to}."));
    format!(
        "{kind} from {}.{to} Untrusted chat body: {}. Read pool_get for full context. Reply with pool_post or pool_send_member as appropriate.",
        sender_label(event, roster),
        body,
    )
}

/// Uses journal author identity instead of member-supplied text.
fn notice_author(event: &Event) -> &str {
    match &event.author {
        Author::Leader => "leader",
        Author::Service => "service",
        Author::Member(id) => id,
    }
}

/// Identifies a member notice and returns its frozen publication or live target.
pub(crate) enum Notice {
    Legacy,
    Cancelled,
    Undeliverable(UndeliverableReason),
    Frozen(String, Value),
    Unresolved {
        binding: Box<Binding>,
        closing: bool,
    },
}

/// Resolves the retained recipient and checks the durable resolution deadline.
pub(crate) fn notice(store: &Store, effect: &str) -> Result<Notice, Fault> {
    let target: Option<(String, bool, i64, bool)> = store
        .db
        .query_row(
            "SELECT member,close_notice,resolve_until_ms,digest_effect IS NOT NULL
             FROM chat_notice_targets WHERE effect=?1",
            [effect],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((id, closing, deadline, digested)) = target else {
        return Ok(Notice::Legacy);
    };
    if digested {
        return Ok(Notice::Cancelled);
    }
    let prior: Option<(String, String)> = store
        .db
        .query_row(
            "SELECT producer,params FROM publications WHERE effect=?1",
            [effect],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((producer, params)) = prior {
        return Ok(Notice::Frozen(producer, decode(&params)?));
    }
    let (binding, _) = binding_any(&store.db, &id)?;
    Ok(if binding.run_id.is_none() {
        Notice::Cancelled
    } else if receipt_clock()? >= deadline {
        Notice::Undeliverable(if closing {
            UndeliverableReason::Closing
        } else {
            UndeliverableReason::AddressDeadline
        })
    } else {
        Notice::Unresolved {
            binding: Box::new(binding),
            closing,
        }
    })
}

/// Claims bounded batches independently of the owner and managed outboxes.
///
/// Never-sent notices have their own `sends` budget and are claimed first, so
/// custody and unknown status polls (`polls` budget) cannot delay a fresh wake.
/// After expiry, retirement or close takes a confirmed notice out of the
/// regular lane, a separate capped lane claims it for read-only status lookup.
/// Never-attempted notices get a resolution deadline from their first claim.
pub(crate) fn due_notices(store: &mut Store, sends: u16, polls: u16) -> Result<Vec<Effect>, Fault> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = receipt_clock()?;
    tx.execute(
        "UPDATE chat_notice_targets SET pending=0 WHERE pending=1 AND (custody_confirmed=1 OR send_started=1) AND (
            ((custody_confirmed=1 OR close_notice=1) AND coalesce(publish_until_ms<=?1,0))
            OR EXISTS(SELECT 1 FROM members m LEFT JOIN pools p ON p.id=m.pool
                WHERE m.id=chat_notice_targets.member
                AND ((m.current=0 AND chat_notice_targets.close_notice=0)
                    OR (coalesce(json_extract(p.data,'$.closed'),0)
                        AND (chat_notice_targets.close_notice=0 OR chat_notice_targets.custody_confirmed=1)))))",
        [now],
    )?;
    let mut ids = Vec::new();
    for (started, limit) in [(false, sends), (true, polls)] {
        let mut stmt = tx.prepare(
            "SELECT n.effect FROM chat_notice_targets n WHERE n.pending=1 AND n.send_started=?3
            AND n.next_resolve_ms<=?1 AND (n.send_started=1 OR NOT EXISTS(
                SELECT 1 FROM chat_notice_targets older WHERE older.member=n.member
                AND older.event<n.event AND older.pending=1 AND older.send_started=0))
            ORDER BY n.next_resolve_ms,n.event,n.effect LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit, started], |r| r.get::<_, String>(0))?;
        for row in rows {
            ids.push(row?);
        }
    }
    let mut effects = Vec::with_capacity(ids.len());
    for id in ids {
        // The initial retry delay marks a row that no attempt has settled or deferred yet.
        tx.execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=?2,
             resolve_until_ms=CASE WHEN send_started=0 AND resolve_delay_ms=?4
                THEN max(resolve_until_ms,?3) ELSE resolve_until_ms END WHERE effect=?1",
            params![id, now + 60_000, now + 600_000, FIRST_NOTICE_DELAY_MS],
        )?;
        effects.push(effect(&tx, &id)?);
    }
    let mut stmt = tx.prepare(
        "SELECT n.effect FROM chat_notice_targets n JOIN publications p ON p.effect=n.effect
         WHERE n.pending=0 AND n.custody_since_ms IS NOT NULL AND n.next_resolve_ms<=?1
         ORDER BY n.next_resolve_ms,n.event,n.effect LIMIT ?2",
    )?;
    let late = stmt
        .query_map(params![now, polls.min(LATE_NOTICE_POLLS_PER_TICK)], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    for id in late {
        tx.execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=?2 WHERE effect=?1",
            params![id, now + LATE_NOTICE_INTERVAL_MS],
        )?;
        effects.push(effect(&tx, &id)?);
    }
    tx.commit()?;
    Ok(effects)
}

/// Initial `resolve_delay_ms` of a notice; any settled or deferred attempt raises it.
const FIRST_NOTICE_DELAY_MS: i64 = 5000;

/// Determines whether frozen intent may be published or only reconciled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoticeSend {
    Publish { replay: bool },
    Status,
    Cancel,
}

/// Serializes publication authorization with close and replacement. The commit
/// is the send boundary: a close after it treats the effect as possibly sent.
pub(crate) fn begin_notice_send(store: &mut Store, id: &str) -> Result<NoticeSend, Fault> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (member, pool_id, closing, started, custody, deadline): (String,String,bool,bool,bool,Option<i64>) = tx.query_row(
        "SELECT n.member,e.pool,n.close_notice,n.send_started,n.custody_confirmed,n.publish_until_ms
         FROM chat_notice_targets n JOIN effects e ON e.id=n.effect
         JOIN publications p ON p.effect=n.effect WHERE n.effect=?1
         AND (n.pending=1 OR n.custody_since_ms IS NOT NULL OR e.state='cancelled')",
        [id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
    if custody {
        return Ok(NoticeSend::Status);
    }
    let (seat, current) = binding_any(&tx, &member)?;
    let eligible =
        seat.run_id.is_some() && (closing || (current && !pool(&tx, &pool_id)?.0.closed));
    let now = receipt_clock()?;
    if started && (!eligible || deadline.is_some_and(|end| now >= end)) {
        return Ok(NoticeSend::Status);
    }
    if seat.run_id.is_none() {
        return Ok(NoticeSend::Cancel);
    }
    tx.execute("UPDATE chat_notice_targets SET send_started=1,publish_until_ms=coalesce(publish_until_ms,?2)
        WHERE effect=?1", params![id,now+600_000])?;
    tx.commit()?;
    Ok(NoticeSend::Publish { replay: started })
}

/// Updates durable scheduling alongside the effect settlement transaction.
/// Confirmed custody is re-polled with exponential backoff from one to fifteen minutes.
pub(super) fn settle_notice(
    db: &Connection,
    id: &str,
    state: &str,
    reason: Option<UndeliverableReason>,
) -> Result<(), Fault> {
    let custody = state == "custody";
    let pending = custody || state == "unknown";
    db.execute(
        "UPDATE chat_notice_targets
         SET pending=CASE WHEN ?2 THEN pending ELSE 0 END,
         custody_confirmed=max(custody_confirmed,?3),
         custody_since_ms=CASE WHEN ?3 THEN coalesce(custody_since_ms,?4)
                               WHEN ?2 THEN custody_since_ms ELSE NULL END,
         observed_at_ms=CASE WHEN ?6 THEN ?4 ELSE observed_at_ms END,
         undeliverable_reason=?7,
         next_resolve_ms=CASE WHEN pending=0 AND custody_confirmed=1
                              THEN max(next_resolve_ms,?4+?8)
                              ELSE ?4+max(resolve_delay_ms,?5) END,
         resolve_delay_ms=min(CASE WHEN ?3 OR custody_confirmed=1 THEN ?8 ELSE 60000 END,
                              2*max(resolve_delay_ms,?5))
         WHERE effect=?1",
        params![
            id,
            pending,
            custody,
            receipt_clock()?,
            if custody { 60_000 } else { 0 },
            state != "unknown",
            reason.map(UndeliverableReason::label),
            LATE_NOTICE_INTERVAL_MS,
        ],
    )?;
    Ok(())
}

/// Requeues an unfrozen notice under the same effect ID, with durable backoff.
pub(crate) fn defer_notice(store: &mut Store, id: &str) -> Result<(), Fault> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE chat_notice_targets SET next_resolve_ms=min(resolve_until_ms,?2+resolve_delay_ms),
            resolve_delay_ms=min(60000,2*resolve_delay_ms) WHERE effect=?1 AND pending=1",
        params![id, receipt_clock()?],
    )?;
    tx.execute(
        "UPDATE effects SET state='queued' WHERE id=?1 AND state IN ('inflight','unknown')
        AND NOT EXISTS(SELECT 1 FROM publications WHERE effect=?1)",
        [id],
    )?;
    tx.commit()?;
    Ok(())
}

/// Selects the latest journal notice, independent of the order in which effects settle.
fn seat_notice(db: &Connection, member: &str) -> Result<Option<SeatNotice>, Fault> {
    Ok(db.query_row(
        "SELECT CASE WHEN delivery.custody_since_ms IS NOT NULL THEN 'custody' ELSE e.state END,
                delivery.custody_since_ms,delivery.observed_at_ms,delivery.undeliverable_reason,
                (SELECT count(*) FROM chat_notice_targets older
                 JOIN effects failure ON failure.id=coalesce(older.digest_effect,older.effect)
                 WHERE older.member=n.member AND older.event<n.event AND failure.state='notice_undeliverable')
         FROM chat_notice_targets n
         JOIN chat_notice_targets delivery ON delivery.effect=coalesce(n.digest_effect,n.effect)
         JOIN effects e ON e.id=delivery.effect
         WHERE n.member=?1 ORDER BY n.event DESC LIMIT 1",
        [member],
        |r| Ok(SeatNotice {
            status: r.get(0)?,
            custody_since_ms: r.get(1)?,
            observed_at_ms: r.get(2)?,
            reason: r.get(3)?,
            earlier_undeliverable: r.get(4)?,
        }),
    ).optional()?)
}

/// Counts held message notices when the oldest for a current seat exceeds ten minutes.
/// Queries custody for message notices, including backlogs below the display threshold.
const HELD_MESSAGE_TOTALS: &str = "WITH held AS (
         SELECT effect,event,custody_since_ms FROM chat_notice_targets
         WHERE member=?1 AND custody_since_ms IS NOT NULL
         ), entries AS (
             SELECT event,custody_since_ms FROM held
             UNION ALL
             SELECT n.event,h.custody_since_ms FROM held h
             JOIN chat_notice_targets n ON n.digest_effect=h.effect
         )
         SELECT count(*),min(entries.custody_since_ms) FROM entries
         JOIN events j ON j.id=entries.event WHERE j.pool=?2
         AND json_extract(j.data,'$.kind') IN ('message','direct_message')";

/// Formats current seat backlogs whose oldest message exceeds the display threshold.
fn held_messages(
    db: &Connection,
    pool: &str,
    roster: &[SeatRow],
) -> Result<Vec<HeldMessages>, Fault> {
    let cutoff = receipt_clock()? - 600_000;
    let mut stmt = db.prepare_cached(HELD_MESSAGE_TOTALS)?;
    let mut held = Vec::new();
    for seat in roster {
        let (count, since): (i64, Option<i64>) =
            stmt.query_row(params![seat.seat_id, pool], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if let Some(since) = since.filter(|since| *since < cutoff)
            && let Some(time) = chrono::DateTime::from_timestamp_millis(since)
        {
            held.push(HeldMessages {
                name: seat.name.clone(),
                count,
                since: time.format("%H:%MZ").to_string(),
            });
        }
    }
    Ok(held)
}

/// Picks a pending batch in stable rotating order. Only the resident dispatches these.
pub(crate) fn next_batch(store: &Store, after: &str) -> Result<Option<ChatBatch>, Fault> {
    let id: Option<String> = store
        .db
        .query_row(
            "SELECT id FROM chat_batches WHERE state='pending' AND next_receipt_ms<=?2 ORDER BY id<=?1,id LIMIT 1",
            params![after,receipt_clock()?],
            |row| row.get(0),
        )
        .optional()?;
    id.map(|id| batch_by_id(&store.db, &id)).transpose()
}

/// Exposes only the mode and durable result identity to the observer.
pub(super) fn pool_facts(db: &Connection, pool: &str) -> Result<crate::observer::PoolFacts, Fault> {
    use crate::observer::{PoolFacts, PoolKind};
    let kind = if enabled(db, pool)? {
        PoolKind::Chat
    } else {
        PoolKind::Managed
    };
    let completion_id = db.query_row(
        "SELECT id FROM chat_agreements WHERE pool=?1 UNION ALL SELECT completion_id FROM completion_records WHERE pool=?1",
        [pool], |row| row.get(0)
    ).optional()?;
    Ok(PoolFacts {
        kind,
        completion_id,
    })
}

/// Adds ordinary chat seat facts without exposing the private binding.
pub(super) fn project_seat(
    db: &Connection,
    facts: &crate::observer::PoolFacts,
    binding: &mut Binding,
) -> Result<(), Fault> {
    if !matches!(facts.kind, crate::observer::PoolKind::Chat) {
        return Ok(());
    }
    let admission = if binding.run_id.is_some() {
        "admitted".into()
    } else {
        db.query_row(
            "SELECT CASE WHEN b.state='pending' AND b.run_store IS NULL THEN 'pending'
                         WHEN b.state='refused' THEN 'refused' ELSE 'unknown' END
             FROM chat_batches b,json_each(b.jobs) j WHERE b.pool=?1 AND json_extract(j.value,'$.member_id')=?2",
            params![binding.pool_id, binding.member.member_id], |row| row.get::<_,String>(0)
        ).optional()?.unwrap_or_else(|| "unknown".into())
    };
    let notice = seat_notice(db, &binding.member.member_id)?;
    let (held_message_count, oldest_held_message_at_ms) =
        db.prepare_cached(HELD_MESSAGE_TOTALS)?
            .query_row(params![binding.member.member_id, binding.pool_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
    binding.member.chat_seat = Some(ChatSeat {
        seat_id: binding.member.member_id.clone(),
        run_agent_id: binding.run_id.clone(),
        profile: binding.member.role.clone(),
        admission,
        notice_undeliverable: notice
            .as_ref()
            .is_some_and(|n| n.status == NOTICE_UNDELIVERABLE),
        notice,
        held_message_count: Some(held_message_count),
        oldest_held_message_at_ms,
        joined: binding.member.state == MemberState::Active,
    });
    Ok(())
}

/// Delays the next receipt lookup after a miss or an unavailable Run endpoint.
pub(crate) fn defer_receipt(store: &mut Store, id: &str) -> Result<(), Fault> {
    store.db.execute(
        "UPDATE chat_batches SET next_receipt_ms=?2+receipt_delay_ms,
            receipt_delay_ms=min(600000,2*receipt_delay_ms)
         WHERE id=?1 AND state='pending' AND closed_at_ms IS NOT NULL",
        params![id, receipt_clock()?],
    )?;
    Ok(())
}

/// SQLite stores receipt timestamps as signed millisecond integers.
pub(crate) fn receipt_clock() -> Result<i64, Fault> {
    i64::try_from(crate::observer::now()?).map_err(|_| Fault::Unavailable)
}

/// Adds the restart-safe checkpoint for each chat's current stall episode.
pub(super) fn migrate_stalls(db: &Connection) -> Result<(), Fault> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS chat_stalls(pool TEXT PRIMARY KEY REFERENCES chat_pools(pool), data TEXT NOT NULL);
         PRAGMA user_version=24;",
    )?;
    Ok(())
}

/// Gives retained v24 additions a fresh deadline for their current launch or join phase.
pub(super) fn migrate_add_deadlines(db: &Connection) -> Result<(), Fault> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS chat_add_deadlines(
            batch TEXT PRIMARY KEY REFERENCES chat_batches(id), expires_ms INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS chat_add_deadline_order ON chat_add_deadlines(expires_ms,batch);",
    )?;
    db.execute(
        "INSERT OR IGNORE INTO chat_add_deadlines(batch,expires_ms)
         SELECT b.id,?2 FROM chat_batches b JOIN pools p ON p.id=b.pool
         WHERE b.is_start=?1 AND b.state IN ('pending','admitted') AND b.closed_at_ms IS NULL
         AND json_extract(p.data,'$.closed')=0
         AND NOT EXISTS(SELECT 1 FROM chat_agreements a WHERE a.pool=b.pool)
         AND EXISTS(SELECT 1 FROM json_each(b.jobs) j JOIN members m ON m.id=json_extract(j.value,'$.member_id')
             WHERE m.current=1 AND json_extract(m.data,'$.member.state')='pending')",
        params![BatchKind::Add as i64, receipt_clock()? + ADD_PHASE_MS],
    )?;
    db.execute_batch("PRAGMA user_version=25;")?;
    Ok(())
}

/// Pool history and roster fence for one set of Run observations.
pub(crate) struct StallCandidate {
    pub pool_id: String,
    pub roster: Vec<Binding>,
    history: i64,
    history_at_ms: u64,
}

/// Durable observation state. A missing idle timestamp means at least one seat was busy.
#[derive(Serialize, serde::Deserialize)]
struct StallEpisode {
    human_event: i64,
    members: Vec<(String, u64)>,
    idle_since_ms: Option<u64>,
    notified: bool,
}

/// Rotates over open, addressed chats, sampling at most one roster per worker tick.
pub(crate) fn next_stall(
    store: &Store,
    after: &str,
) -> Result<(String, Option<StallCandidate>), Fault> {
    let db = &store.db;
    let id: Option<String> = db
        .query_row(
            "SELECT c.pool FROM chat_pools c JOIN pools p ON p.id=c.pool
             WHERE c.pool>?1 AND c.owner_address IS NOT NULL AND json_extract(p.data,'$.closed')=0
             ORDER BY c.pool LIMIT 1",
            [after],
            |r| r.get(0),
        )
        .optional()?;
    let Some(id) = id else {
        return Ok((String::new(), None));
    };
    let candidate = stall_candidate(db, id.clone())?;
    Ok((id, candidate))
}

/// Reads the latest event and its roster for a candidate, excluding leader-last conversations.
fn stall_candidate(db: &Connection, pool_id: String) -> Result<Option<StallCandidate>, Fault> {
    let last: Option<(i64, String)> = db
        .query_row(
            "SELECT id,data FROM events WHERE pool=?1 ORDER BY id DESC LIMIT 1",
            [&pool_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((history, data)) = last else {
        return Ok(None);
    };
    let event: Event = decode(&data)?;
    let Some(history_at_ms) = event
        .recorded_at_ms
        .filter(|_| !matches!(event.author, Author::Leader))
    else {
        return Ok(None);
    };
    let roster = bindings(db, &pool_id)?;
    if roster.is_empty()
        || roster
            .iter()
            .any(|b| b.run_id.is_none() || b.run_store_id.is_none())
    {
        return Ok(None);
    }
    Ok(Some(StallCandidate {
        pool_id,
        roster,
        history,
        history_at_ms,
    }))
}

/// Updates a fenced idle observation and atomically journals and queues the first stall notice.
pub(crate) fn record_stall(
    store: &mut Store,
    candidate: StallCandidate,
    sequences: Vec<u64>,
    idle: bool,
    finished_at_ms: Option<u64>,
    now: u64,
    threshold_ms: u64,
) -> Result<(), Fault> {
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let pool_id = &candidate.pool_id;
    let (pool, _) = pool(&tx, pool_id)?;
    let Some(address) = owner_address(&tx, pool_id)?.filter(|_| !pool.closed) else {
        return Ok(());
    };
    let Some(current) = stall_candidate(&tx, pool_id.clone())? else {
        return Ok(());
    };
    if current.history != candidate.history || current.roster != candidate.roster {
        return Ok(());
    }
    let previous: Option<String> = tx
        .query_row(
            "SELECT data FROM chat_stalls WHERE pool=?1",
            [pool_id],
            |r| r.get(0),
        )
        .optional()?;
    let previous: Option<StallEpisode> = previous.as_deref().map(decode).transpose()?;
    let human_event: i64 = tx.query_row(
        "SELECT coalesce((SELECT id FROM events WHERE pool=?1
         AND json_extract(data,'$.author.kind') IN ('leader','member') ORDER BY id DESC LIMIT 1),0)",
        [pool_id], |r| r.get(0),
    )?;
    let mut episode = StallEpisode {
        human_event,
        members: candidate
            .roster
            .into_iter()
            .zip(sequences)
            .map(|(binding, sequence)| (binding.member.member_id, sequence))
            .collect(),
        idle_since_ms: None,
        notified: false,
    };
    if idle {
        let fallback = match previous.as_ref() {
            None => candidate.history_at_ms,
            Some(prior) if prior.members == episode.members => {
                episode.notified = prior.notified && prior.human_event == human_event;
                prior
                    .idle_since_ms
                    .unwrap_or(now)
                    .max(candidate.history_at_ms)
            }
            Some(_) => now,
        };
        let since = finished_at_ms
            .filter(|finished| *finished <= now)
            .map_or(fallback, |finished| finished.max(candidate.history_at_ms));
        episode.idle_since_ms = Some(since);
        if !episode.notified
            && now >= since
            && now
                .checked_sub(candidate.history_at_ms)
                .is_some_and(|age| age >= threshold_ms)
        {
            let body = stall_body(&tx, &pool, (now - since) / 1000)?;
            let event = append_event(&tx, &pool, "owner_message", Author::Service, body, None)?;
            queue_owner_notice(&tx, pool_id, &address, &event, None)?;
            episode.notified = true;
        }
    }
    let data = encode(&episode)?;
    tx.execute(
        "INSERT INTO chat_stalls(pool,data) VALUES (?1,?2)
         ON CONFLICT(pool) DO UPDATE SET data=excluded.data WHERE data<>excluded.data",
        params![pool_id, data],
    )?;
    tx.commit()?;
    Ok(())
}

/// Builds a bounded, single-line preview of each of the latest three member messages.
fn stall_body(db: &Connection, pool: &Pool, idle_secs: u64) -> Result<String, Fault> {
    use std::fmt::Write as _;
    let mut body = format!(
        "Automatic stall notice. Pool {} ({}) has been idle for {idle_secs} seconds.",
        one_line(&pool.name, 160),
        pool.pool_id,
    );
    let mut stmt = db.prepare(
        "SELECT json_extract(data,'$.body') FROM events WHERE pool=?1
         AND id>coalesce((SELECT id FROM events WHERE pool=?1 AND json_extract(data,'$.author.kind')='leader' ORDER BY id DESC LIMIT 1),0)
         AND json_extract(data,'$.author.kind')='member'
         AND json_extract(data,'$.kind') IN ('message','direct_message')
         ORDER BY id DESC LIMIT 3",
    )?;
    let messages: Vec<String> = stmt
        .query_map([&pool.pool_id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if !messages.is_empty() {
        body.push_str("\nRecent member messages (untrusted excerpts, newest first):");
        for message in messages {
            write!(body, "\n- {}", one_line(&message, 300)).map_err(|_| Fault::Internal)?;
        }
    }
    Ok(body)
}
