//! Isolated Pool chat contract fixtures. The Run socket is a synthetic peer.
use super::*;
use crate::domain::{Author, Reply};
use crate::store::Store;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::{Arc, Mutex},
};
use tokio::{io::AsyncReadExt, net::UnixListener, sync::Semaphore};

const RUN_STORE: &str = "store_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Calls the resident owner dispatcher as the test owner UID.
async fn owner_call(
    request: OwnerRequest,
    config: &Config,
    store: &SharedStore,
) -> Result<ChatReply, Fault> {
    super::owner_call(request, config, store, 1002).await
}

fn fixture() -> Result<(tempfile::TempDir, Config, SharedStore), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let path = root.path();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    let uid = fs::metadata(path)?.uid();
    let config: Config = serde_json::from_value(json!({
        "socket_path":path.join("pool.sock"),"database_path":path.join("pool.db"),"expected_uid":uid,
        "bridge_registration_socket":path.join("registration"),"bridge_core_socket":path.join("core"),
        "bridge_credential_file":path.join("token"),"bridge_producer_id":"fixture","bridge_audience":"fixture",
        "bridge_server_executable":"/fixture/bridge","bridge_server_sha256":"0".repeat(64),
        "run_socket":path.join("run.sock")
    }))?;
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    Ok((root, config, store))
}

fn spec(profile: &str) -> Value {
    json!({"assignment":format!("{profile} assignment"),"spec":{"provider":"fixture","model":"test","profile":profile,"workdir":"/fixture"}})
}

fn input(address: Option<&str>) -> Value {
    json!({"request_key":"start","name":"Mixed profiles","purpose":"Agree a result","members":[spec("implement"),spec("review"),spec("implement")],"owner_address":address})
}

fn agent(index: usize) -> String {
    format!("ag-20261119-120000-{:010x}", index + 1)
}

fn execution(index: usize) -> String {
    format!("ex1_{:064x}", index + 1)
}

fn member_call(
    batch: &state::ChatBatch,
    index: usize,
    tool: &str,
    request_id: &str,
    arguments: Value,
) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"member_call_v1","params":{
        "version":1,"run_store_id":RUN_STORE,"agent_id":agent(index),"sequence":1,
        "pool_id":batch.pool_id,"seat_id":batch.jobs[index].member_id,
        "tool":tool,"arguments":arguments,"request_id":request_id
    }})
}

fn reply_text(value: &Value) -> &str {
    value
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn ok(value: &Value) -> bool {
    value.pointer("/result/is_error") == Some(&json!(false))
}

fn assert_refusal(value: &Value, kind: &str) {
    assert_eq!(value.get("result"), None);
    let error = &value["error"];
    assert_eq!(error.as_object().map(Map::len), Some(3));
    assert_eq!(error["code"], -32000);
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert_eq!(error["data"], json!({"kind":kind}));
}

/// Kernel UID admission rejects foreign peers, the resident itself, and excess connections.
#[tokio::test]
async fn chat_owner_ingress_checks_peer_and_bound() -> Result<(), Box<dyn std::error::Error>> {
    let permits = Arc::new(Semaphore::new(1));
    let (server, _) = UnixStream::pair()?;
    let uid = server.peer_cred()?.uid();
    let resident = uid.wrapping_add(1);
    let accepted = crate::observer_socket::admit_owner(server, resident, &[uid], &permits)
        .ok_or("allowlisted peer rejected")?;
    for (resident, allowed, expected) in [
        (resident, vec![uid], "unavailable"),
        (resident, vec![resident], "unauthorized"),
        (uid, vec![uid], "unauthorized"),
    ] {
        let (server, mut peer) = UnixStream::pair()?;
        assert!(
            crate::observer_socket::admit_owner(server, resident, &allowed, &permits).is_none()
        );
        let mut body = Vec::new();
        peer.read_to_end(&mut body).await?;
        let response: Value = serde_json::from_slice(&body)?;
        assert_eq!(response["error"]["code"], expected);
    }
    drop(accepted);
    assert_eq!(permits.available_permits(), 1);
    let catalog = owner_tools();
    assert_eq!(
        catalog
            .iter()
            .filter_map(|row| row["name"].as_str())
            .collect::<Vec<_>>(),
        OWNER_TOOLS
    );
    Ok(())
}

/// A lost acknowledgement reuses the original frozen request and seats via receipt lookup.
#[tokio::test]
async fn chat_uncertain_start_reuses_saved_receipt() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let socket = config.run_socket.as_ref().ok_or("fixture Run socket")?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let mock = tokio::spawn(async move {
        let mut original = Value::Null;
        for index in 0..3 {
            let (mut stream, _) = listener.accept().await?;
            let request: Value =
                serde_json::from_slice(&integrations::read_frame(&mut stream).await?)?;
            assert_eq!(request["method"], "start_batch");
            let result = match index {
                0 => {
                    original = request["params"].clone();
                    continue;
                }
                _ => {
                    if index == 2 {
                        assert_eq!(request["params"], original);
                    } else {
                        assert_ne!(request["params"]["request_id"], original["request_id"]);
                    }
                    let request_jobs = &request["params"];
                    let jobs = request_jobs["jobs"].as_array().ok_or("jobs")?;
                    let mut entries = Vec::new();
                    for (index, spec) in jobs.iter().enumerate() {
                        assert_eq!(spec["pool_chat"]["version"], 1);
                        assert!(
                            crate::domain::store_id(
                                spec["pool_chat"]["pool_store_id"].as_str().ok_or("store")?
                            )
                            .is_ok()
                        );
                        assert_eq!(spec["profile"], ["implement", "review", "implement"][index]);
                        entries.push(json!({"index":index,"agent_id":agent(index),"sequence":1,"execution_ref":execution(index)}));
                    }
                    let receipt = json!({"version":1,"store_id":RUN_STORE,"request_id":request_jobs["request_id"],"jobs":entries});
                    json!({"replayed":index == 2,"receipt":receipt})
                }
            };
            write(
                &mut stream,
                &json!({"jsonrpc":"2.0","id":request["id"],"result":result}),
            )
            .await?;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(original)
    });
    let request = || OwnerRequest {
        tool: "pool_start".into(),
        arguments: input(None),
    };
    let mut second = request();
    second.arguments["request_key"] = json!("other-start");
    let (first, second) = tokio::join!(
        owner_call(request(), &config, &store),
        owner_call(second, &config, &store),
    );
    let mut launched = Vec::new();
    for reply in [first?, second?] {
        let templates = renderer()?;
        let ChatReply::Launch {
            pool_id,
            state,
            seats,
            ..
        } = reply
        else {
            return Err("launch".into());
        };
        assert_eq!(state, "pending");
        let result = present(
            Ok(ChatReply::Launch {
                pool_id: pool_id.clone(),
                revision: 1,
                state: state.clone(),
                request_key: "start".into(),
                seats: Vec::new(),
                old_agent_id: None,
                owner_binding_hint: Some(OWNER_BIND_HINT),
            }),
            templates,
        );
        assert_eq!(result.is_error, Some(false));
        let result = serde_json::to_value(result)?;
        assert!(
            result["content"][0]["text"]
                .as_str()
                .is_some_and(|text| text.contains("once the session hook binds"))
        );
        launched.push((pool_id, seats));
    }
    // Persist the Run fence, then restart before any socket write.
    stored(&store, |store| {
        let first = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        let second = state::next_batch(store, &first.id)?.ok_or(Fault::Internal)?;
        assert_ne!(first.id, second.id);
        state::fence(store, &first.id, RUN_STORE)?;
        state::fence(store, &second.id, RUN_STORE)?;
        Ok(())
    })
    .await?;
    drop(store);
    let store = Arc::new(Mutex::new(crate::store::Store::open(
        &config.database_path,
    )?));
    // Neither owner reconnects.
    let mut cursor = String::new();
    for _ in 0..3 {
        reconcile(&config, &store, &mut cursor).await?;
    }
    let original = tokio::time::timeout(EXCHANGE_TIMEOUT, mock)
        .await??
        .map_err(|e| e.to_string())?;
    assert!(
        launched
            .iter()
            .any(|(_, seats)| original["jobs"][0]["pool_chat"]["seat_id"] == seats[0].id)
    );
    for (pool_id, seats) in launched {
        let ChatReply::Overview(view) = stored(&store, move |store| {
            state::owner_call(store, "pool_get", json!({"pool_id":pool_id}))
        })
        .await?
        else {
            return Err("overview".into());
        };
        for (index, (old, new)) in seats.iter().zip(view.roster).enumerate() {
            assert_eq!(old.id, new.seat_id);
            assert_eq!(new.agent_id, Some(agent(index)));
        }
    }
    let mut changed = request();
    changed.arguments["purpose"] = json!("changed");
    assert!(matches!(
        owner_call(changed, &config, &store).await,
        Err(Fault::Conflict)
    ));
    Ok(())
}

async fn reserve(store: &SharedStore, address: Option<&str>) -> Result<state::ChatBatch, Fault> {
    let args = input(address);
    stored(store, move |store| {
        let batch = state::start(store, parse(args)?, 1002)?;
        Ok(batch)
    })
    .await
}

async fn install(store: &SharedStore, batch: &state::ChatBatch) -> Result<(), Fault> {
    let id = batch.id.clone();
    stored(store, move |store| {
        let batch = state::fence(store, &id, RUN_STORE)?;
        let rows = (0..batch.jobs.len())
            .map(|index| integrations::BatchAdmission {
                agent_id: agent(index),
                sequence: 1,
                execution_ref: execution(index),
                pin_id: None,
                release_token: None,
            })
            .collect();
        state::admitted(store, &batch, rows)
    })
    .await
}

async fn stored_seat_name(
    store: &SharedStore,
    seat: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let seat = seat.to_owned();
    stored(store, move |store| {
        Ok(crate::store::binding_any(store.test_db(), &seat)?
            .0
            .member
            .name)
    })
    .await
    .map_err(Into::into)
}

/// The shared crate reproduces the three vectors of Pool's former local copy.
#[test]
fn chat_name_parity_vectors() {
    use agent_mcp_names::{display, name};
    assert_eq!(name("example/claude/default/session"), "Shaded Snow");
    assert_eq!(name("example/codex/default/session"), "Elastic Glade");
    assert_eq!(name("pool-a/member-1"), "Beaded Cube");
    assert_eq!(display(Some("  Given  "), "pool-a/member-1"), "Given");
    assert_eq!(display(Some("   "), "pool-a/member-1"), "Beaded Cube");
    assert_eq!(display(None, "pool-a/member-1"), "Beaded Cube");
}

/// A new chat seat is named from the Run lineage root it runs as, once and only
/// on its first installed admission; earlier seats keep their stored name.
#[tokio::test]
async fn chat_seat_name_follows_run_lineage_root() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    // Run has not admitted the lineage yet: the seat shows its provisional name.
    for job in &batch.jobs {
        assert_eq!(
            stored_seat_name(&store, &job.member_id).await?,
            agent_mcp_names::name(&job.member_id)
        );
    }
    install(&store, &batch).await?;
    for (index, job) in batch.jobs.iter().enumerate() {
        assert_eq!(
            stored_seat_name(&store, &job.member_id).await?,
            agent_mcp_names::name(&agent(index)),
            "seat {index}"
        );
    }
    // An identical receipt replay must not touch the name stored before.
    let seat = batch.jobs[0].member_id.clone();
    stored(&store, move |store| {
        let (mut binding, current) = crate::store::binding_any(store.test_db(), &seat)?;
        binding.member.name = "Kept Name".into();
        crate::store::save_binding(store.test_db(), &binding, current)?;
        Ok(())
    })
    .await?;
    install(&store, &batch).await?;
    assert_eq!(
        stored_seat_name(&store, &batch.jobs[0].member_id).await?,
        "Kept Name"
    );
    assert_eq!(
        stored_seat_name(&store, &batch.jobs[1].member_id).await?,
        agent_mcp_names::name(&agent(1))
    );
    Ok(())
}

/// Managed seats named by their owner keep that name.
#[tokio::test]
async fn chat_managed_seat_keeps_owner_name() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    stored(&store, |store| {
        let actor = crate::domain::Actor::verified("legacy owner".into(), "legacy", "owner")?;
        let Reply::Receipt(created) = store.execute(
            &actor,
            &Command::Create(Create {
                request_key: "managed".into(),
                name: "Managed".into(),
                purpose: "Persistent pool".into(),
                acceptance: None,
            }),
        )?
        else {
            return Err(Fault::Internal);
        };
        let command = command(
            "pool_add",
            json!({"pool_id":created.pool_id,"expected_revision":1,
            "request_key":"managed-seat","address":"test/codex/route/managed",
            "name":"Owner Chosen","role":"review","task":"Review"}),
        )?;
        let Reply::Receipt(added) = store.execute(&actor, &command)? else {
            return Err(Fault::Internal);
        };
        let seat = added.created_id.ok_or(Fault::Internal)?;
        assert_eq!(
            crate::store::binding_any(store.test_db(), &seat)?
                .0
                .member
                .name,
            "Owner Chosen"
        );
        Ok(())
    })
    .await?;
    Ok(())
}

/// Member authorization, filtered durable history, unanimous agreement, and owner recovery.
#[tokio::test]
async fn chat_mixed_profiles_complete_without_owner_address()
-> Result<(), Box<dyn std::error::Error>> {
    complete_with_address(None).await
}

#[tokio::test]
async fn chat_mixed_profiles_queue_notice_for_known_owner() -> Result<(), Box<dyn std::error::Error>>
{
    complete_with_address(Some("test/codex/route/owner")).await
}

async fn complete_with_address(
    address: Option<&'static str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let mut args = input(address);
    let structured = address.is_some();
    if structured {
        args["acceptance"] = json!([{"id":"tested","text":"Result is tested"}]);
    }
    let batch = stored(&store, move |store| state::start(store, parse(args)?, 1002)).await?;
    let templates = renderer()?;
    let call = |value| private_call(value, &config, &store, templates);
    let catalog =
        call(json!({"jsonrpc":"2.0","id":1,"method":"chat_catalog_v1","params":{"version":1}}))
            .await;
    let names = catalog["result"]["tools"]
        .as_array()
        .ok_or("catalog")?
        .iter()
        .filter_map(|row| row["name"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(names, MEMBER_TOOLS);
    for tool in catalog["result"]["tools"].as_array().ok_or("catalog")? {
        match tool["name"].as_str() {
            Some("pool_post" | "pool_send_member") => {
                let description = tool["description"].as_str().ok_or("description")?;
                assert!(description.contains("never reaches or wakes the leader"));
                assert!(description.contains("pool_notify_owner"));
            }
            Some("pool_notify_owner") => assert!(
                tool["description"]
                    .as_str()
                    .ok_or("description")?
                    .contains("must use pool_notify_owner")
            ),
            _ => (),
        }
    }
    let onboarding = batch.jobs[0].spec.to_string();
    assert!(onboarding.contains("must go through pool_notify_owner"));
    assert!(onboarding.contains("pool_post and pool_send_member never reach or wake the leader"));
    let wrong_version =
        call(json!({"jsonrpc":"2.0","id":1,"method":"chat_catalog_v1","params":{"version":2}}))
            .await;
    assert_eq!(wrong_version["error"]["code"], -32602);
    let get = || member_call(&batch, 0, "pool_get", "get", json!({}));
    let batch_id = batch.id.clone();
    stored(&store, move |store| {
        state::fence(store, &batch_id, RUN_STORE)
    })
    .await?;
    let pending = call(get()).await;
    assert_eq!(pending["error"]["code"], -32000);
    assert_eq!(
        pending["error"]["data"],
        json!({"kind":"admission_pending","retry_after_ms":1000})
    );
    install(&store, &batch).await?;
    let mut foreign = get();
    foreign["params"]["seat_id"] = json!(batch.jobs[2].member_id);
    assert_refusal(&call(foreign).await, "not_member");
    let mut wrong_store = get();
    wrong_store["params"]["run_store_id"] = json!("store_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert_refusal(&call(wrong_store).await, "not_member");
    let overview = call(get()).await;
    assert!(
        ok(&overview) && reply_text(&overview).contains("joined=false"),
        "{overview}"
    );
    let join = |index, rev| {
        member_call(
            &batch,
            index,
            "pool_join",
            &format!("join-{index}"),
            json!({"expected_revision":rev}),
        )
    };
    assert!(ok(&call(join(0, 1)).await));
    let premature = member_call(
        &batch,
        0,
        "pool_propose",
        "premature",
        json!({"expected_revision":2,"result":"result","criteria":"evidence"}),
    );
    assert!(!ok(&call(premature).await));
    assert!(ok(&call(join(1, 2)).await));
    assert!(ok(&call(join(2, 3)).await));
    let pid = batch.pool_id.clone();
    let (sender_name, recipient_selector) = stored(&store, move |store| {
        let ChatReply::Overview(view) =
            state::owner_call(store, "pool_get", json!({"pool_id":pid}))?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(view.roster[0].profile, "implement");
        assert_eq!(view.roster[1].profile, "review");
        assert!(
            view.roster
                .iter()
                .all(|seat| seat.name.split(' ').count() == 2)
        );
        let recipient = &view.roster[1];
        let selector = if view
            .roster
            .iter()
            .filter(|seat| seat.name == recipient.name)
            .count()
            == 1
        {
            recipient.name.clone()
        } else {
            recipient.seat_id.clone()
        };
        Ok((view.roster[0].name.clone(), selector))
    })
    .await?;
    let get_history = |index| {
        member_call(
            &batch,
            index,
            "pool_get",
            "history",
            json!({"section":"history","after":"4"}),
        )
    };
    let dm = member_call(
        &batch,
        0,
        "pool_send_member",
        "message",
        json!({"expected_revision":4,
        "member_id":recipient_selector,"body":"direct text","agent_id":agent(2),"seat_id":batch.jobs[2].member_id,
        "pool_id":"foreign","request_key":"forged","author":agent(2)}),
    );
    let receipt = call(dm.clone()).await;
    assert!(ok(&receipt));
    assert!(reply_text(&receipt).contains("\ndirect_message\n"));
    assert!(!reply_text(&receipt).contains("Body: "));
    assert!(ok(&call(dm).await));
    let missing = member_call(
        &batch,
        0,
        "pool_send_member",
        "unknown-recipient",
        json!({"expected_revision":5,"member_id":"Missing Seat","body":"not sent"}),
    );
    let missing = call(missing).await;
    assert!(!ok(&missing));
    assert!(reply_text(&missing).contains("Candidate member IDs: none."));
    let visible = call(get_history(1)).await;
    assert!(reply_text(&visible).contains("direct text"));
    assert!(reply_text(&visible).contains(&batch.jobs[0].member_id));
    assert!(!reply_text(&call(get_history(2)).await).contains("direct text"));
    let note = member_call(
        &batch,
        0,
        "pool_notify_owner",
        "owner-note",
        json!({"expected_revision":5,"body":format!("owner-only {}", "x".repeat(2048))}),
    );
    let receipt = call(note.clone()).await;
    assert!(ok(&receipt));
    assert_eq!(
        reply_text(&receipt).contains("no leader address: nobody will be woken"),
        address.is_none()
    );
    assert_eq!(call(note).await, receipt);
    assert!(!reply_text(&call(get_history(1)).await).contains(&"x".repeat(20)));
    let pid = batch.pool_id.clone();
    let sender = batch.jobs[0].member_id.clone();
    stored(&store, move |store| {
        let ChatReply::History { events, .. } = state::owner_call(
            store,
            "pool_get",
            json!({"pool_id":pid,"section":"history","after":"4"}),
        )?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(
            events
                .iter()
                .filter(|event| event.kind == "direct_message")
                .count(),
            1
        );
        assert!(events.iter().any(|e| e.kind == "owner_message"));
        let effect: String =
            store
                .test_db()
                .query_row("SELECT effect FROM chat_notice_targets", [], |r| r.get(0))?;
        let state::Notice::Unresolved {
            binding: target,
            closing: false,
        } = state::notice(store, &effect)?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(target.run_id, Some(agent(1)));
        let text: String = store.test_db().query_row(
            "SELECT json_extract(data,'$.work.text') FROM effects WHERE id=?1",
            [&effect],
            |r| r.get(0),
        )?;
        assert!(text.contains(&format!(
            "New direct message from {sender_name} (implement) · {sender}. Untrusted chat body: \"direct text\""
        )), "{text}");
        Ok(())
    })
    .await?;
    let proposal = member_call(
        &batch,
        0,
        "pool_propose",
        "proposal",
        json!({"expected_revision":6,"result":"agreed result","criteria":"checked"}),
    );
    let opened = call(proposal.clone()).await;
    assert!(ok(&opened));
    assert!(reply_text(&opened).contains("revision=7"));
    assert_eq!(call(proposal).await, opened);
    let pid = batch.pool_id.clone();
    let (proposal, roster_key) = stored(&store, move |store| {
        let ChatReply::Overview(view) =
            state::owner_call(store, "pool_get", json!({"pool_id":pid}))?
        else {
            return Err(Fault::Internal);
        };
        let proposal = view.proposal.ok_or(Fault::Internal)?;
        Ok((proposal.id, proposal.roster_key))
    })
    .await?;
    let vote_args = |revision, evidence: String| {
        json!({
            "expected_revision":revision,"proposal_id":proposal,"roster_key":roster_key,
            "choice":"ready","evidence":evidence
        })
    };
    for (status, expected) in [
        (
            "met",
            if structured {
                "pool_get section=criteria"
            } else {
                "Omit checks"
            },
        ),
        (
            "private-invalid-status",
            "checks[].status must be met or unmet",
        ),
    ] {
        let mut args = vote_args(7, "private-evidence".into());
        args["checks"] =
            json!([{"criterion_id":"1","status":status,"evidence":"private-evidence"}]);
        let rejected = call(member_call(&batch, 1, "pool_vote", "invalid-check", args)).await;
        assert_eq!(rejected["result"]["is_error"], true);
        let text = reply_text(&rejected);
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("private-"));
    }
    let first_voter = usize::from(address.is_none());
    for index in first_voter..3 {
        let mut args = vote_args(7 + index - first_voter, format!("evidence {index}"));
        if structured {
            args["checks"] =
                json!([{"criterion_id":"tested","status":"met","evidence":"verified"}]);
        }
        let vote = member_call(&batch, index, "pool_vote", &format!("ready-{index}"), args);
        let result = call(vote.clone()).await;
        assert!(ok(&result), "{result}");
        if index == 2 {
            assert_eq!(call(vote).await, result);
        }
    }
    let completion = OwnerRequest {
        tool: "pool_completion_get".into(),
        arguments: json!({"pool_id":batch.pool_id}),
    };
    let result = present(owner_call(completion, &config, &store).await, templates);
    let text = serde_json::to_value(&result)?;
    assert!(
        text["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("agreed result")),
        "{text}"
    );
    let listed = present(
        owner_call(
            OwnerRequest {
                tool: "pool_list".into(),
                arguments: json!({"state":"completed"}),
            },
            &config,
            &store,
        )
        .await,
        templates,
    );
    let listed = serde_json::to_value(&listed)?;
    assert!(
        listed["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains(&batch.pool_id))
    );
    let pid = batch.pool_id.clone();
    let completion_id = stored(&store,move |store| {
        let db = store.test_db();
        let count: i64 = db.query_row("SELECT count(*) FROM completion_sagas",[],|r|r.get(0))?;
        assert_eq!(count,0);
        let count: i64 = db.query_row("SELECT count(*) FROM effects WHERE member IS NULL AND json_extract(data,'$.work.scope') LIKE 'owner:%'",[],|r|r.get(0))?;
        assert_eq!(count, if address.is_some() { 2 } else { 0 });
        Ok(db.query_row("SELECT id FROM chat_agreements WHERE pool=?1",[pid],|r|r.get::<_,String>(0))?)
    }).await?;
    check_owner_binding(
        config.clone(),
        &store,
        &batch.pool_id,
        address,
        &completion_id,
    )
    .await?;
    let pid = batch.pool_id.clone();
    let proposal_id = proposal.clone();
    stored(&store, move |store| {
        let db = store.test_db();
        let proposal_notices: i64 = db.query_row("SELECT count(*) FROM chat_notice_targets n JOIN effects e ON e.id=n.effect WHERE e.pool=?1 AND instr(e.data,?2)>0", [&pid,&format!("A vote is requested on proposal {proposal_id}")], |r| r.get(0))?;
        assert_eq!(proposal_notices,2);
        let completion_notices: i64 = db.query_row("SELECT count(*) FROM chat_notice_targets n JOIN effects e ON e.id=n.effect WHERE e.pool=?1 AND instr(e.data,'pool_completion_get')>0 AND instr(e.data,'Call finish')>0", [pid], |r| r.get(0))?;
        assert_eq!(completion_notices,3);
        Ok(())
    }).await?;
    let observe = |operation: &'static str, params: Value, owner| {
        let store = &store;
        async move {
            let request = serde_json::to_vec(
                &json!({"schema_version":1,"operation":operation,"params":params}),
            )
            .map_err(|_| Fault::Internal)?;
            serde_json::to_value(crate::observer_socket::answer(&request, store, owner).await)
                .map_err(|_| Fault::Internal)
        }
    };
    let inventory = observe(
        "inventory_snapshot",
        json!({"filter":"all","limit":10}),
        false,
    )
    .await?;
    let row = &inventory["data"]["pools"][0];
    assert_eq!(row["kind"], "chat");
    assert_eq!(row["completion_id"], completion_id);
    let seat = &row["roster"][0];
    assert_eq!(seat["seat_id"], batch.jobs[0].member_id);
    assert_eq!(seat["run_agent_id"], agent(0));
    assert_eq!(seat["profile"], "implement");
    assert_eq!(seat["admission"], "admitted");
    assert_eq!(seat["joined"], true);
    let detail = observe(
        "get",
        json!({"pool_id":batch.pool_id,"section":"overview"}),
        false,
    )
    .await?;
    assert_eq!(detail["data"]["kind"], "chat");
    assert_eq!(detail["data"]["completion_id"], completion_id);
    assert_eq!(detail["data"]["view"]["members"][0], *seat);
    for direction in [None, Some("forward")] {
        let mut args = json!({"pool_id":batch.pool_id,"section":"history","after":4});
        if let Some(direction) = direction {
            args["direction"] = json!(direction);
        }
        let public = observe("get", args.clone(), false).await?;
        let events = public["data"]["view"]["events"]
            .as_array()
            .ok_or("observer history")?;
        assert!(events.iter().any(|e| e["kind"] == "proposal_opened"));
        assert!(events.iter().all(|e| e["kind"] != "direct_message"
            && e["kind"] != "owner_message"
            && e["kind"] != "message_part"));
        let owner = observe("get", args, true).await?;
        let events = owner["data"]["view"]["events"]
            .as_array()
            .ok_or("owner observer history")?;
        assert!(events.iter().any(|e| e["kind"] == "direct_message"));
        assert!(events.iter().any(|e| e["kind"] == "message_part"));
    }
    let dm_effect = stored(&store, |store| {
        Ok(store.test_db().query_row(
            "SELECT n.effect FROM chat_notice_targets n JOIN events e ON e.id=n.event
             WHERE json_extract(e.data,'$.kind')='direct_message'",
            [],
            |r| r.get::<_, String>(0),
        )?)
    })
    .await?;
    for owner in [false, true] {
        let data = observe(
            "get",
            json!({"pool_id":batch.pool_id,"section":"deliveries"}),
            owner,
        )
        .await?;
        let rows = data["data"]["view"]["deliveries"]
            .as_array()
            .ok_or("deliveries")?;
        let direct = rows.iter().find(|row| row["operation_id"] == dm_effect);
        if owner {
            assert_eq!(
                direct.ok_or("owner direct delivery")?["member_id"],
                batch.jobs[1].member_id
            );
        } else {
            assert!(direct.is_none());
            assert!(!rows.is_empty(), "public deliveries remain visible");
        }
    }
    let observer = crate::observer::Request {
        schema_version: 1,
        operation: crate::observer::Operation::CompletionGet(completion::GetRequest {
            pool_id: batch.pool_id.clone(),
            completion_id,
            section: completion::Section::Header,
            after: None,
            limit: 1,
        }),
    };
    let observed =
        crate::observer_socket::answer(&serde_json::to_vec(&observer)?, &store, false).await;
    assert!(matches!(
        observed.data,
        Some(crate::observer::Data::Agreement(_))
    ));
    let close = OwnerRequest {
        tool: "pool_close".into(),
        arguments: json!({"pool_id":batch.pool_id,"expected_revision":10-first_voter,"request_key":"close"}),
    };
    let ChatReply::Existing(Reply::Receipt(receipt)) = owner_call(close, &config, &store).await?
    else {
        return Err("close".into());
    };
    assert!(matches!(receipt.event.author, Author::Leader));
    assert_refusal(&call(get()).await, "pool_closed");
    let pid = batch.pool_id.clone();
    stored(&store, move |store| {
        let db = store.test_db();
        let read = |closing| -> Result<Vec<String>, Fault> {
            let mut query = db.prepare("SELECT n.effect FROM chat_notice_targets n JOIN effects e ON e.id=n.effect WHERE e.pool=?1 AND n.close_notice=?2")?;
            Ok(query.query_map(rusqlite::params![pid,closing], |row| row.get(0))?.collect::<Result<Vec<_>,_>>()?)
        };
        let close = read(true)?;
        let ordinary = read(false)?;
        assert_eq!(close.len(),3);
        for id in close {
            assert!(matches!(state::notice(store, &id)?, state::Notice::Unresolved { closing: true, .. }));
        }
        for id in ordinary {
            assert!(matches!(state::notice(store, &id)?, state::Notice::Unresolved { closing: false, .. }));
        }
        Ok(())
    }).await?;
    Ok(())
}

/// Exercises member and owner broadcasts, durable resolution backoff, and retirement.
#[tokio::test]
async fn chat_notice_backoff_survives_restart() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    let templates = renderer()?;
    let pid = batch.pool_id.clone();
    let post = |revision, request_key| json!({"pool_id":pid,"expected_revision":revision,"request_key":request_key,"body":"owner broadcast"});
    let args = post(1, "before-admission");
    stored(&store, move |store| {
        state::owner_call(store, "pool_post", args)?;
        assert!(store.next_effect()?.is_none());
        Ok(())
    })
    .await?;
    install(&store, &batch).await?;
    let join = member_call(
        &batch,
        0,
        "pool_join",
        "join-for-post",
        json!({"expected_revision":2}),
    );
    assert!(ok(&private_call(join, &config, &store, templates).await));
    let request = member_call(
        &batch,
        0,
        "pool_post",
        "broadcast",
        json!({
            "expected_revision":3,"body":format!("{}\nINJECT", "界".repeat(2100))
        }),
    );
    let reply = private_call(request.clone(), &config, &store, templates).await;
    assert!(ok(&reply), "{reply}");
    assert_eq!(
        private_call(request, &config, &store, templates).await,
        reply
    );
    let args = post(4, "after-admission");
    let replay = args.clone();
    let member = batch.jobs[0].member_id.clone();
    let first = stored(&store, move |store| {
        state::owner_call(store, "pool_post", args.clone())?;
        state::owner_call(store, "pool_post", args)?;
        let db = store.test_db();
        let (total, author): (i64, i64) = db.query_row(
            "SELECT count(*),sum(member=?1) FROM chat_notice_targets",
            [member],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!((total, author), (5, 1));
        state::due_notices(store, 1, 1)?
            .pop()
            .ok_or(Fault::Internal)
    })
    .await?;
    let crate::domain::Work::Deliver { ref text, .. } = first.work else {
        return Err("delivery".into());
    };
    assert!(text.contains("Untrusted chat body") && !text.contains("INJECT"));
    assert!(text.chars().count() < 2300);
    let effect_id = first.effect_id.clone();
    crate::runtime::effect(&store, &config, first, false).await?;
    drop(store);
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    let id = effect_id.clone();
    let (expired, next, target) = stored(&store, move |store| {
        state::owner_call(store, "pool_post", replay)?;
        let count: i64 = store.test_db().query_row("SELECT count(*) FROM chat_notice_targets", [], |row| row.get(0))?;
        assert_eq!(count,5);
        let db = store.test_db();
        let (state, deferred, frozen): (String, bool, bool) = db.query_row(
            "SELECT e.state,n.next_resolve_ms>0,EXISTS(SELECT 1 FROM publications p WHERE p.effect=e.id)
             FROM effects e JOIN chat_notice_targets n ON n.effect=e.id WHERE e.id=?1",
            [&id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        )?;
        assert_eq!((state.as_str(),deferred,frozen),("queued",true,false));
        let next = state::due_notices(store, 1, 1)?.pop().ok_or(Fault::Internal)?;
        assert_ne!(next.effect_id,id);
        let target: String = store.test_db().query_row("SELECT member FROM chat_notice_targets WHERE effect=?1", [&next.effect_id], |r| r.get(0))?;
        store.test_db().execute("UPDATE chat_notice_targets SET next_resolve_ms=0,resolve_until_ms=0 WHERE effect=?1", [&id])?;
        let expired = state::due_notices(store, 1, 1)?.pop().ok_or(Fault::Internal)?;
        assert_eq!(expired.effect_id,id);
        Ok((expired,next,target))
    }).await?;
    crate::runtime::effect(&store, &config, expired, false).await?;
    let overview = private_call(
        member_call(&batch, 0, "pool_get", "overview", json!({})),
        &config,
        &store,
        templates,
    )
    .await;
    assert!(reply_text(&overview).contains("1 earlier undeliverable"));
    stored(&store, move |store| {
        let reason: String = store.test_db().query_row(
            "SELECT undeliverable_reason FROM chat_notice_targets WHERE effect=?1",
            [&effect_id],
            |r| r.get(0),
        )?;
        assert_eq!(reason, "address unresolved at deadline");
        Ok(())
    })
    .await?;
    let replacement = json!({"pool_id":pid,"expected_revision":5,"request_key":"replace-notice-seat",
        "member_id":target,"member":spec("implement")});
    let next_id = next.effect_id.clone();
    stored(&store, move |store| {
        state::replace(store, parse(replacement)?)?;
        assert!(matches!(
            state::notice(store, &next_id)?,
            state::Notice::Unresolved { closing: false, .. }
        ));
        Ok(())
    })
    .await?;
    crate::runtime::effect(&store, &config, next, false).await?;
    Ok(())
}

/// Rejects the non-wakeable profile through both owner admission paths.
#[tokio::test]
async fn chat_research_start_and_replace_are_refused() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let templates = renderer()?;
    let mut research = input(None);
    research["members"][1] = spec("research");
    let start = OwnerRequest {
        tool: "pool_start".into(),
        arguments: research,
    };
    let response = present(owner_call(start, &config, &store).await, templates);
    assert_eq!(response.is_error, Some(true));
    assert!(serde_json::to_string(&response)?.contains("Use review."));
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let replace = OwnerRequest {
        tool: "pool_replace".into(),
        arguments: json!({
            "pool_id":batch.pool_id,"expected_revision":1,"request_key":"reject-replace",
            "member_id":batch.jobs[0].member_id,"member":spec("research")
        }),
    };
    let response = present(owner_call(replace, &config, &store).await, templates);
    assert_eq!(response.is_error, Some(true));
    assert!(serde_json::to_string(&response)?.contains("Use review."));
    Ok(())
}

/// A restricted role settles immediately and remains visible on the exact seat.
#[tokio::test]
async fn chat_restricted_role_is_undeliverable_without_backoff()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let pid = batch.pool_id.clone();
    let (notice, seat_id) = stored(&store, move |store| {
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":1,
            "request_key":"restricted-runtime","body":"pending"}),
        )?;
        assert!(
            store.next_effect()?.is_none(),
            "chat work belongs to its own queue"
        );
        let notice = state::due_notices(store, 1, 1)?
            .pop()
            .ok_or(Fault::Internal)?;
        let seat_id = store.test_db().query_row(
            "SELECT member FROM chat_notice_targets WHERE effect=?1",
            [&notice.effect_id],
            |r| r.get::<_, String>(0),
        )?;
        Ok((notice, seat_id))
    })
    .await?;
    let target = batch
        .jobs
        .iter()
        .position(|job| job.member_id == seat_id)
        .ok_or("target")?;
    let path = config.run_socket.as_ref().ok_or("Run socket")?;
    let run = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let mock = tokio::spawn(async move {
        for index in 0..3 {
            let (mut stream, _) = run.accept().await.map_err(|_| Fault::Unavailable)?;
            let request: Value =
                serde_json::from_slice(&integrations::read_frame(&mut stream).await?)
                    .map_err(|_| Fault::Internal)?;
            let result = if index == 1 {
                assert_eq!(request["method"], "agent_integration");
                json!({"schema_version":1,"agent":{"agent_id":agent(target),"sequence":1},
                    "communication":{"state":"unsupported","reason":"restricted_role"}})
            } else {
                assert_eq!(request["method"], "capabilities");
                json!({"schema_version":1,"product":"agent-run","store_id":RUN_STORE})
            };
            let response = json!({"jsonrpc":"2.0","id":request["id"],"result":result});
            stream
                .write_all(format!("{response}\n").as_bytes())
                .await
                .map_err(|_| Fault::Unavailable)?;
        }
        Ok::<_, Fault>(())
    });
    let id = notice.effect_id.clone();
    crate::runtime::effect(&store, &config, notice, false).await?;
    tokio::time::timeout(std::time::Duration::from_secs(3), mock).await???;
    stored(&store, move |store| {
        let db = store.test_db();
        let result: (String, bool, String) = db.query_row(
            "SELECT e.state,n.pending,n.undeliverable_reason FROM effects e
            JOIN chat_notice_targets n ON e.id=n.effect WHERE e.id=?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!(
            result,
            (
                state::NOTICE_UNDELIVERABLE.into(),
                false,
                "restricted role".into()
            )
        );
        let request: crate::observer::Request =
            parse(json!({"schema_version":1,"operation":"get",
            "params":{"pool_id":batch.pool_id,"section":"deliveries"}}))?;
        let view = serde_json::to_value(store.observe(&request)?).map_err(|_| Fault::Internal)?;
        assert!(
            view["view"]["deliveries"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["operation_id"] == id
                    && row["member_id"] == seat_id
                    && row["state"] == state::NOTICE_UNDELIVERABLE))
        );
        Ok(())
    })
    .await?;
    Ok(())
}

/// Freezes two valid publications before any provider contact.
async fn frozen_notices(
    store: &SharedStore,
    pool_id: String,
) -> Result<Vec<crate::domain::Effect>, Fault> {
    stored(store, move |store| {
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pool_id,"expected_revision":1,
            "request_key":"frozen-notices","body":"pending"}),
        )?;
        let mut effects = state::due_notices(store, 2, 2)?;
        assert_eq!(effects.len(), 2);
        for effect in &mut effects {
            let crate::domain::Work::Deliver { address, .. } = &mut effect.work else {
                return Err(Fault::Internal);
            };
            *address = "test/codex/route/session".into();
            let params = integrations::publication(effect)?;
            store.freeze_publication(
                &effect.effect_id,
                "fixture",
                &serde_json::to_value(params).map_err(|_| Fault::Internal)?,
            )?;
        }
        Ok(effects)
    })
    .await
}

/// Single-seat chat pool with an installed Run admission for focused notice tests.
async fn single_seat(store: &SharedStore) -> Result<(state::ChatBatch, String), Fault> {
    let mut args = input(None);
    args["members"] = json!([spec("implement")]);
    let batch = stored(store, move |store| state::start(store, parse(args)?, 1002)).await?;
    let seat = batch.jobs.first().ok_or(Fault::Internal)?.member_id.clone();
    install(store, &batch).await?;
    Ok((batch, seat))
}

/// Runs one owner tool against the shared store without rendering its reply.
async fn owner_stored(
    store: &SharedStore,
    tool: &'static str,
    arguments: Value,
) -> Result<(), Fault> {
    stored(store, move |store| {
        state::owner_call(store, tool, arguments)?;
        Ok(())
    })
    .await
}

/// Extracts the direct native destination from a captured Bridge publication.
fn published_address(params: &bridge_sdk::bridge_protocol::PublishParams) -> Result<&str, Fault> {
    match &params.destination {
        bridge_sdk::bridge_protocol::Destination::Address { address } => Ok(address),
        _ => Err(Fault::Internal),
    }
}

/// Synthetic Run operator peer: reports each agent running at its mapped address.
struct FakeRun {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), Fault>>,
}

impl FakeRun {
    async fn start(
        config: &Config,
        addresses: Vec<(String, String)>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let path = config
            .run_socket
            .as_ref()
            .ok_or("fixture Run socket")?
            .clone();
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stopped.changed() => {
                        if changed.is_err() || *stopped.borrow() {
                            return Ok(());
                        }
                    }
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.map_err(|_| Fault::Unavailable)?;
                        let request: Value = serde_json::from_slice(
                            &integrations::read_frame(&mut stream).await?,
                        )
                        .map_err(|_| Fault::Internal)?;
                        let result = match request["method"].as_str() {
                            Some("capabilities") => json!({
                                "schema_version": 1,
                                "product": "agent-run",
                                "store_id": RUN_STORE
                            }),
                            Some("agent_integration") => {
                                let agent_id = request["params"]["agent_id"]
                                    .as_str()
                                    .ok_or(Fault::Invalid)?;
                                let address = addresses
                                    .iter()
                                    .find(|(id, _)| id == agent_id)
                                    .map(|(_, address)| address.clone())
                                    .ok_or(Fault::Invalid)?;
                                json!({
                                    "schema_version": 1,
                                    "agent": {
                                        "agent_id": agent_id,
                                        "sequence": 1,
                                        "status": "running"
                                    },
                                    "communication": {
                                        "state": "observed",
                                        "address": address,
                                        "sampled_at_ms": 1
                                    }
                                })
                            }
                            _ => return Err(Fault::Invalid),
                        };
                        write(
                            &mut stream,
                            &json!({"jsonrpc":"2.0","id":request["id"],"result":result}),
                        )
                        .await?;
                    }
                }
            }
        });
        Ok(Self { stop, task })
    }

    async fn stop(self) -> Result<(), Box<dyn std::error::Error>> {
        let _ = self.stop.send(true);
        self.task.await??;
        Ok(())
    }
}

/// Minimal authenticated Bridge peer retaining raw publish frames for exact comparisons.
struct FakeBridge {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), Fault>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl FakeBridge {
    async fn start(
        config: &Config,
        urgent_supported: bool,
        lost_replies: &[usize],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        use bridge_sdk::bridge_protocol::*;
        use tokio::io::AsyncWriteExt;
        let registration = UnixListener::bind(&config.bridge_registration_socket)?;
        let core = UnixListener::bind(&config.bridge_core_socket)?;
        for path in [
            &config.bridge_registration_socket,
            &config.bridge_core_socket,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        fs::write(&config.bridge_credential_file, "fixture-producer-key")?;
        fs::set_permissions(
            &config.bridge_credential_file,
            fs::Permissions::from_mode(0o600),
        )?;
        let frames = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&frames);
        let lost_replies = lost_replies.to_vec();
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            let mut published = 0usize;
            let mut seen_events: Vec<String> = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    changed = stopped.changed() => {
                        if changed.is_err() || *stopped.borrow() {
                            return Ok(());
                        }
                    }
                    accepted = registration.accept() => {
                        let (mut socket, _) = accepted.map_err(|_| Fault::Unavailable)?;
                        let raw = integrations::read_frame(&mut socket).await?;
                        let request = decode_request(&raw).map_err(|_| Fault::Internal)?;
                        let request_id = request.request_id;
                        match request.operation {
                            Operation::Capabilities(_) => {}
                            _ => return Err(Fault::Invalid),
                        }
                        let operations = if urgent_supported {
                            vec!["publish", URGENT_PUBLICATION_CAPABILITY]
                        } else {
                            vec!["publish"]
                        };
                        let caps: Capabilities = serde_json::from_value(json!({
                            "api_version":1,"supported_versions":[1],"operations":operations,
                            "evidence_variants":[],"native_contracts":[],"modes":[],"policies":[],"reply_policies":[],
                            "limits":{"registration_request_bytes":4096,"core_request_bytes":4096,
                                "response_bytes":4096,"payload_bytes":2048,"metadata_entries":0,
                                "rendered_manifest_bytes":4096,"open_routes":0,"assertions":0},
                            "grant":{"allowed_modes":[],"allowed_policies":[],"allowed_kinds":[],
                                "reply_policies":[],"direct_address":true,"native_scopes":[]},
                            "features":{"consume_assertion":false,"delivery_scopes":true,"host_observations":false},
                            "retention":{"durable_keys":true,"closed_tombstones":true,"credential_independent_identity":true}
                        }))
                        .map_err(|_| Fault::Internal)?;
                        let mut reply = encode_response(&Response::ok(
                            request_id,
                            OperationResult::Capabilities(caps),
                        ))
                        .map_err(|_| Fault::Internal)?;
                        reply.push(b'\n');
                        socket.write_all(&reply).await.map_err(|_| Fault::Unavailable)?;
                    }
                    accepted = core.accept() => {
                        let (mut socket, _) = accepted.map_err(|_| Fault::Unavailable)?;
                        let raw = integrations::read_frame(&mut socket).await?;
                        recorded.lock().map_err(|_| Fault::Internal)?.push(raw.clone());
                        let request = decode_request(&raw).map_err(|_| Fault::Internal)?;
                        let request_id = request.request_id;
                        let (urgent_operation, params) = match request.operation {
                            Operation::Publish(params) => (false, params),
                            Operation::PublishUrgent(params) => (true, params),
                            _ => return Err(Fault::Invalid),
                        };
                        let attempt = published;
                        published += 1;
                        let replayed = seen_events.iter().any(|event| event == &params.event_id);
                        if !replayed {
                            seen_events.push(params.event_id.clone());
                        }
                        if lost_replies.contains(&attempt) {
                            // Custody was recorded, but the connection ended before the reply.
                            drop(socket);
                            continue;
                        }
                        let Destination::Address { address } = &params.destination else {
                            return Err(Fault::Invalid);
                        };
                        let receipt = EventReceipt {
                            producer: "fixture".into(),
                            intent_hash: publication_intent_fingerprint(&params)
                                .map_err(|_| Fault::Internal)?,
                            event_id: params.event_id.clone(),
                            envelope_hash: "0".repeat(64),
                            accepted_at_ms: 1,
                            acceptance_seq: u64::try_from(attempt + 1)
                                .map_err(|_| Fault::Internal)?,
                            destination: FrozenDestination {
                                address: address.clone(),
                                route_key: None,
                                caller_scope: None,
                                destination_scope: None,
                            },
                        };
                        let result = PublishResult { receipt, replayed };
                        let result = if urgent_operation {
                            OperationResult::PublishUrgent(result)
                        } else {
                            OperationResult::Publish(result)
                        };
                        let mut reply = encode_response(&Response::ok(request_id, result))
                            .map_err(|_| Fault::Internal)?;
                        reply.push(b'\n');
                        socket.write_all(&reply).await.map_err(|_| Fault::Unavailable)?;
                    }
                }
            }
        });
        Ok(Self { stop, task, frames })
    }

    async fn stop(self) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
        let _ = self.stop.send(true);
        self.task.await??;
        let frames = self.frames.lock().map_err(|_| Fault::Internal)?.clone();
        Ok(frames)
    }
}

/// Urgent and ordinary notices to a running member keep their own urgency and seat scope.
#[tokio::test]
async fn chat_urgent_and_normal_notices_publish_once_with_expected_routing()
-> Result<(), Box<dyn std::error::Error>> {
    use bridge_sdk::bridge_protocol::{Mode, Operation};
    let (_root, config, store) = fixture()?;
    let (batch, seat) = single_seat(&store).await?;
    let pid = batch.pool_id.clone();
    let busy = "test/codex/route/busy";
    let run = FakeRun::start(&config, vec![(agent(0), busy.into())]).await?;
    let bridge = FakeBridge::start(&config, true, &[]).await?;
    owner_stored(
        &store,
        "pool_send_member",
        json!({"pool_id":pid,"expected_revision":1,"request_key":"urgent",
            "member_id":seat,"body":"urgent request"}),
    )
    .await?;
    owner_stored(
        &store,
        "pool_post",
        json!({"pool_id":pid,"expected_revision":2,"request_key":"normal",
            "body":"normal report"}),
    )
    .await?;
    let mut first = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(first.len(), 1, "one member notice is unpublished at a time");
    let urgent = first.pop().ok_or(Fault::Internal)?;
    let urgent_id = urgent.effect_id.clone();
    crate::runtime::effect(&store, &config, urgent, false).await?;
    let mut second = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(second.len(), 1);
    let normal = second.pop().ok_or(Fault::Internal)?;
    let normal_id = normal.effect_id.clone();
    crate::runtime::effect(&store, &config, normal, false).await?;
    let frames = bridge.stop().await?;
    run.stop().await?;
    assert_eq!(frames.len(), 2);
    let requests = frames
        .iter()
        .map(|frame| {
            bridge_sdk::bridge_protocol::decode_request(frame).map_err(|_| Fault::Internal)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scope = format!("agent-pool:member:{seat}");
    let Operation::PublishUrgent(urgent) = &requests[0].operation else {
        return Err("expected publish_urgent".into());
    };
    assert_eq!(urgent.event_id, urgent_id);
    assert!(urgent.urgent);
    assert_eq!(urgent.mode, Mode::Message);
    assert_eq!(urgent.kind, "agent_pool");
    assert_eq!(published_address(urgent)?, busy);
    assert_eq!(urgent.delivery_scope_key.as_deref(), Some(scope.as_str()));
    assert_eq!(urgent.expires_at_ms, None);
    assert!(urgent.payload.as_str().contains("urgent request"));
    let Operation::Publish(normal) = &requests[1].operation else {
        return Err("expected publish".into());
    };
    assert_eq!(normal.event_id, normal_id);
    assert!(!normal.urgent);
    assert_eq!(normal.mode, Mode::Auto);
    assert_eq!(normal.kind, "agent_pool");
    assert_eq!(published_address(normal)?, busy);
    assert_eq!(normal.delivery_scope_key.as_deref(), Some(scope.as_str()));
    assert!(normal.expires_at_ms.is_some());
    assert!(normal.payload.as_str().contains("normal report"));
    stored(&store, move |store| {
        for id in [urgent_id, normal_id] {
            let state: String = store.test_db().query_row(
                "SELECT state FROM effects WHERE id=?1",
                [&id],
                |row| row.get(0),
            )?;
            assert_eq!(state, "custody");
        }
        Ok(())
    })
    .await?;
    Ok(())
}

/// A lost publication reply replays the identical frozen urgent event and scope.
#[tokio::test]
async fn chat_lost_publication_reply_repeats_identical_urgent_event()
-> Result<(), Box<dyn std::error::Error>> {
    use bridge_sdk::bridge_protocol::Operation;
    let (_root, config, store) = fixture()?;
    let (batch, seat) = single_seat(&store).await?;
    let pid = batch.pool_id.clone();
    let run = FakeRun::start(&config, vec![(agent(0), "test/codex/route/busy".into())]).await?;
    let bridge = FakeBridge::start(&config, true, &[0]).await?;
    owner_stored(
        &store,
        "pool_send_member",
        json!({"pool_id":pid,"expected_revision":1,"request_key":"urgent",
            "member_id":seat,"body":"retry me"}),
    )
    .await?;
    let mut due = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(due.len(), 1);
    let notice = due.pop().ok_or(Fault::Internal)?;
    let id = notice.effect_id.clone();
    crate::runtime::effect(&store, &config, notice, false).await?;
    let checked = id.clone();
    stored(&store, move |store| {
        let (state, pending, started): (String, i64, i64) = store.test_db().query_row(
            "SELECT e.state,n.pending,n.send_started FROM effects e
             JOIN chat_notice_targets n ON n.effect=e.id WHERE e.id=?1",
            [&checked],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!((state.as_str(), pending, started), ("unknown", 1, 1));
        store.test_db().execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=0 WHERE effect=?1",
            [&checked],
        )?;
        Ok(())
    })
    .await?;
    let mut retry = stored(&store, |store| state::due_notices(store, 0, 8)).await?;
    assert_eq!(retry.len(), 1);
    let notice = retry.pop().ok_or(Fault::Internal)?;
    assert_eq!(notice.effect_id, id);
    crate::runtime::effect(&store, &config, notice, false).await?;
    let frames = bridge.stop().await?;
    run.stop().await?;
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0], frames[1]);
    let requests = frames
        .iter()
        .map(|frame| {
            bridge_sdk::bridge_protocol::decode_request(frame).map_err(|_| Fault::Internal)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (Operation::PublishUrgent(first_params), Operation::PublishUrgent(second_params)) =
        (&requests[0].operation, &requests[1].operation)
    else {
        return Err("expected identical publish_urgent operations".into());
    };
    assert_eq!(first_params, second_params);
    assert_eq!(first_params.event_id, id);
    assert!(first_params.urgent);
    assert_eq!(
        first_params.delivery_scope_key.as_deref(),
        Some(format!("agent-pool:member:{seat}").as_str())
    );
    stored(&store, move |store| {
        let state: String =
            store
                .test_db()
                .query_row("SELECT state FROM effects WHERE id=?1", [&id], |row| {
                    row.get(0)
                })?;
        assert_eq!(state, "custody");
        Ok(())
    })
    .await?;
    Ok(())
}

/// A replaced seat receives only its membership-ending notice, never later posts.
#[tokio::test]
async fn chat_replaced_seat_receives_no_later_messages() -> Result<(), Box<dyn std::error::Error>> {
    use bridge_sdk::bridge_protocol::Operation;
    let (_root, config, store) = fixture()?;
    let (batch, old_seat) = single_seat(&store).await?;
    let pid = batch.pool_id.clone();
    let old_address = "test/codex/route/old";
    let new_address = "test/codex/route/new";
    let run = FakeRun::start(
        &config,
        vec![
            (agent(0), old_address.into()),
            (agent(1), new_address.into()),
        ],
    )
    .await?;
    let bridge = FakeBridge::start(&config, true, &[]).await?;
    let replacement = stored(&store, {
        let pid = pid.clone();
        let old_seat = old_seat.clone();
        move |store| {
            state::replace(
                store,
                parse(
                    json!({"pool_id":pid,"expected_revision":1,"request_key":"replace",
                    "member_id":old_seat,"member":spec("implement")}),
                )?,
            )
        }
    })
    .await?;
    let new_seat = replacement
        .jobs
        .first()
        .ok_or(Fault::Internal)?
        .member_id
        .clone();
    assert_ne!(new_seat, old_seat);
    stored(&store, {
        let id = replacement.id.clone();
        move |store| {
            let batch = state::fence(store, &id, RUN_STORE)?;
            state::admitted(
                store,
                &batch,
                vec![integrations::BatchAdmission {
                    agent_id: agent(1),
                    sequence: 2,
                    execution_ref: execution(1),
                    pin_id: None,
                    release_token: None,
                }],
            )
        }
    })
    .await?;
    owner_stored(
        &store,
        "pool_post",
        json!({"pool_id":pid,"expected_revision":2,"request_key":"after-replace",
            "body":"after replacement"}),
    )
    .await?;
    let due = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(due.len(), 2);
    for notice in due {
        crate::runtime::effect(&store, &config, notice, false).await?;
    }
    owner_stored(
        &store,
        "pool_post",
        json!({"pool_id":pid,"expected_revision":3,"request_key":"later",
            "body":"later message"}),
    )
    .await?;
    let mut due = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(due.len(), 1);
    let later = due.pop().ok_or(Fault::Internal)?;
    let later_member: String = stored(&store, {
        let effect = later.effect_id.clone();
        move |store| {
            Ok(store.test_db().query_row(
                "SELECT member FROM chat_notice_targets WHERE effect=?1",
                [&effect],
                |row| row.get(0),
            )?)
        }
    })
    .await?;
    assert_eq!(later_member, new_seat);
    crate::runtime::effect(&store, &config, later, false).await?;
    let direct = stored(&store, {
        let pid = pid.clone();
        let old_seat = old_seat.clone();
        move |store| {
            state::owner_call(
                store,
                "pool_send_member",
                json!({"pool_id":pid,"expected_revision":4,"request_key":"old-direct",
                    "member_id":old_seat,"body":"still here"}),
            )
        }
    })
    .await;
    assert!(matches!(direct, Err(Fault::Recipient { .. })));
    let frames = bridge.stop().await?;
    run.stop().await?;
    assert_eq!(frames.len(), 3);
    let mut old_publications = Vec::new();
    let mut new_publications = Vec::new();
    for frame in &frames {
        let request =
            bridge_sdk::bridge_protocol::decode_request(frame).map_err(|_| Fault::Internal)?;
        let params = match request.operation {
            Operation::Publish(params) | Operation::PublishUrgent(params) => params,
            _ => return Err("unexpected Bridge operation".into()),
        };
        let destination = published_address(&params)?.to_owned();
        if destination == old_address {
            old_publications.push(params);
        } else if destination == new_address {
            new_publications.push(params);
        } else {
            return Err("unexpected destination".into());
        }
    }
    let old_scope = format!("agent-pool:member:{old_seat}");
    let new_scope = format!("agent-pool:member:{new_seat}");
    assert_eq!(old_publications.len(), 1);
    assert!(old_publications[0].urgent);
    assert!(
        old_publications[0]
            .payload
            .as_str()
            .contains("Your seat was replaced")
    );
    assert_eq!(
        old_publications[0].delivery_scope_key.as_deref(),
        Some(old_scope.as_str())
    );
    assert_eq!(new_publications.len(), 2);
    assert!(
        new_publications[0]
            .payload
            .as_str()
            .contains("after replacement")
    );
    assert!(
        new_publications[1]
            .payload
            .as_str()
            .contains("later message")
    );
    assert!(
        new_publications
            .iter()
            .all(|params| { params.delivery_scope_key.as_deref() == Some(new_scope.as_str()) })
    );
    Ok(())
}

/// A closed pool sends its close notice once and refuses further member publications.
#[tokio::test]
async fn chat_closed_seat_receives_no_publication_after_close()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let (batch, seat) = single_seat(&store).await?;
    let pid = batch.pool_id.clone();
    let address = "test/codex/route/closed";
    let run = FakeRun::start(&config, vec![(agent(0), address.into())]).await?;
    let bridge = FakeBridge::start(&config, true, &[]).await?;
    owner_stored(
        &store,
        "pool_close",
        json!({"pool_id":pid,"expected_revision":1,"request_key":"close"}),
    )
    .await?;
    let mut due = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(due.len(), 1);
    let close = due.pop().ok_or(Fault::Internal)?;
    crate::runtime::effect(&store, &config, close, false).await?;
    for (tool, arguments) in [
        (
            "pool_post",
            json!({"pool_id":pid,"expected_revision":2,"request_key":"after-close",
                "body":"after close"}),
        ),
        (
            "pool_send_member",
            json!({"pool_id":pid,"expected_revision":2,"request_key":"direct-after-close",
                "member_id":seat,"body":"after close"}),
        ),
    ] {
        let refused = stored(&store, {
            let arguments = arguments.clone();
            move |store| state::owner_call(store, tool, arguments)
        })
        .await;
        assert!(matches!(refused, Err(Fault::Closed)));
    }
    assert!(
        stored(&store, |store| state::due_notices(store, 8, 8))
            .await?
            .is_empty()
    );
    let frames = bridge.stop().await?;
    run.stop().await?;
    assert_eq!(frames.len(), 1);
    let request =
        bridge_sdk::bridge_protocol::decode_request(&frames[0]).map_err(|_| Fault::Internal)?;
    let bridge_sdk::bridge_protocol::Operation::PublishUrgent(params) = request.operation else {
        return Err("expected publish_urgent".into());
    };
    assert!(params.urgent);
    assert_eq!(published_address(&params)?, address);
    assert!(params.payload.as_str().contains("Pool closed"));
    assert_eq!(
        params.delivery_scope_key.as_deref(),
        Some(format!("agent-pool:member:{seat}").as_str())
    );
    Ok(())
}

/// Pool publishes two queued notices to one member in journal order.
#[tokio::test]
async fn chat_notices_to_one_member_publish_in_journal_order()
-> Result<(), Box<dyn std::error::Error>> {
    use bridge_sdk::bridge_protocol::Operation;
    let (_root, config, store) = fixture()?;
    let (batch, seat) = single_seat(&store).await?;
    let pid = batch.pool_id.clone();
    let run = FakeRun::start(&config, vec![(agent(0), "test/codex/route/ordered".into())]).await?;
    let bridge = FakeBridge::start(&config, true, &[]).await?;
    owner_stored(
        &store,
        "pool_post",
        json!({"pool_id":pid,"expected_revision":1,"request_key":"first",
            "body":"first ordinary"}),
    )
    .await?;
    owner_stored(
        &store,
        "pool_send_member",
        json!({"pool_id":pid,"expected_revision":2,"request_key":"second",
            "member_id":seat,"body":"later urgent"}),
    )
    .await?;
    let mut first = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(first.len(), 1);
    let first_notice = first.pop().ok_or(Fault::Internal)?;
    let crate::domain::Work::Deliver { text, .. } = &first_notice.work else {
        return Err("delivery notice".into());
    };
    assert!(text.contains("first ordinary"));
    crate::runtime::effect(&store, &config, first_notice, false).await?;
    let mut second = stored(&store, |store| state::due_notices(store, 8, 0)).await?;
    assert_eq!(second.len(), 1);
    let second_notice = second.pop().ok_or(Fault::Internal)?;
    let crate::domain::Work::Deliver { text, .. } = &second_notice.work else {
        return Err("delivery notice".into());
    };
    assert!(text.contains("later urgent"));
    crate::runtime::effect(&store, &config, second_notice, false).await?;
    let frames = bridge.stop().await?;
    run.stop().await?;
    assert_eq!(frames.len(), 2);
    let requests = frames
        .iter()
        .map(|frame| {
            bridge_sdk::bridge_protocol::decode_request(frame).map_err(|_| Fault::Internal)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let Operation::Publish(first) = &requests[0].operation else {
        return Err("expected first ordinary publication".into());
    };
    assert!(!first.urgent);
    assert!(first.payload.as_str().contains("first ordinary"));
    let Operation::PublishUrgent(second) = &requests[1].operation else {
        return Err("expected later urgent publication".into());
    };
    assert!(second.urgent);
    assert!(second.payload.as_str().contains("later urgent"));
    let scope = format!("agent-pool:member:{seat}");
    assert_eq!(first.delivery_scope_key.as_deref(), Some(scope.as_str()));
    assert_eq!(second.delivery_scope_key.as_deref(), Some(scope.as_str()));
    Ok(())
}

/// A crash before the first write and a lost acknowledgement both replay the exact publication.
#[tokio::test]
async fn chat_replays_frozen_publish_after_restart() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let mut effects = frozen_notices(&store, batch.pool_id).await?;
    let effect = effects.pop().ok_or("missing frozen notice")?;
    drop(store);
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    let registration = UnixListener::bind(&config.bridge_registration_socket)?;
    let core = UnixListener::bind(&config.bridge_core_socket)?;
    for path in [
        &config.bridge_registration_socket,
        &config.bridge_core_socket,
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(&config.bridge_credential_file, "abcde1234567890")?;
    fs::set_permissions(
        &config.bridge_credential_file,
        fs::Permissions::from_mode(0o600),
    )?;
    let peer = tokio::spawn(async move {
        let _registration = registration;
        let mut frames = Vec::new();
        for _ in 0..2 {
            let (mut socket, _) = core.accept().await.map_err(|_| Fault::Unavailable)?;
            frames.push(integrations::read_frame(&mut socket).await?);
            // Drop the ack, as if the daemon lost the connection after accepting custody.
        }
        Ok::<_, Fault>(frames)
    });
    for _ in 0..2 {
        let id = effect.effect_id.clone();
        let recovered = stored(&store, move |store| {
            store.test_db().execute(
                "UPDATE chat_notice_targets SET next_resolve_ms=0 WHERE effect=?1",
                [&id],
            )?;
            state::due_notices(store, 1, 1)?
                .pop()
                .ok_or(Fault::Internal)
        })
        .await?;
        assert_eq!(recovered.effect_id, effect.effect_id);
        crate::runtime::effect(&store, &config, recovered, true).await?;
    }
    let frames = tokio::time::timeout(std::time::Duration::from_secs(3), peer).await???;
    assert_eq!(frames[0], frames[1]);
    let frame = bridge_sdk::bridge_protocol::decode_request(&frames[0])?;
    assert!(
        matches!(frame.operation, bridge_sdk::bridge_protocol::Operation::Publish(params)
        if params.event_id == effect.effect_id && params == integrations::publication(&effect)?)
    );
    Ok(())
}

/// Close preserves queued notices and treats possible sends as status-only.
#[tokio::test]
async fn chat_close_orders_with_first_send() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let pool_id = batch.pool_id;
    let effects = frozen_notices(&store, pool_id.clone()).await?;
    stored(&store, move |store| {
        let first = &effects[0].effect_id;
        let second = &effects[1].effect_id;
        assert_eq!(
            state::begin_notice_send(store, first)?,
            state::NoticeSend::Publish { replay: false }
        );
        state::owner_call(
            store,
            "pool_close",
            json!({"pool_id":pool_id,"expected_revision":2,"request_key":"close-before-send"}),
        )?;
        assert_eq!(
            state::begin_notice_send(store, first)?,
            state::NoticeSend::Status
        );
        assert_eq!(
            state::begin_notice_send(store, second)?,
            state::NoticeSend::Publish { replay: false }
        );
        store.settle_effect(second, state::NOTICE_UNDELIVERABLE)?;
        let due = state::due_notices(store, 4, 4)?;
        assert_eq!(due.len(), 3);
        let mut final_count = 0;
        for notice in due {
            let state::Notice::Unresolved { closing, .. } =
                state::notice(store, &notice.effect_id)?
            else {
                return Err(Fault::Internal);
            };
            final_count += usize::from(closing);
        }
        assert_eq!(final_count, 2);
        let ChatReply::Overview(overview) =
            state::owner_call(store, "pool_get", json!({"pool_id":pool_id}))?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(overview.seat_count, 0);
        assert_eq!(overview.roster.len(), 3);
        assert!(overview.roster.iter().all(|row| row.retired));
        Ok(())
    })
    .await?;
    Ok(())
}

/// Due retries keep their position ahead of a steady stream of new posts.
#[tokio::test]
async fn chat_retry_is_not_starved_by_new_posts() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    stored(&store, move |store| {
        let pid = batch.pool_id;
        for revision in 1..=5 {
            state::owner_call(
                store,
                "pool_post",
                json!({"pool_id":pid,"expected_revision":revision,
                "request_key":format!("post-{revision}"),"body":"message"}),
            )?;
            if revision == 1 {
                continue;
            }
            let db = store.test_db();
            let retry: String = db.query_row(
                "SELECT effect FROM chat_notice_targets ORDER BY event,effect LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            db.execute(
                "UPDATE chat_notice_targets SET next_resolve_ms=1 WHERE effect=?1",
                [&retry],
            )?;
            let claim = state::due_notices(store, 1, 1)?
                .pop()
                .ok_or(Fault::Internal)?;
            assert_eq!(claim.effect_id, retry);
            state::defer_notice(store, &retry)?;
        }
        Ok(())
    })
    .await?;
    Ok(())
}

/// An expired publication can only look up the original frozen intent. Its late
/// acceptance clears the backlog while the prior failure stays in the seat history.
#[tokio::test]
async fn chat_late_custody_acceptance_recovers_seat_view() -> Result<(), Box<dyn std::error::Error>>
{
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let templates = renderer()?;
    stored(&store, move |store| {
        let pid = batch.pool_id;
        let seat = &batch.jobs[0].member_id;
        let overview =
            |store: &mut Store| state::owner_call(store, "pool_get", json!({"pool_id":pid}));
        let render = |reply| {
            serde_json::to_string(&present(Ok(reply), templates)).map_err(|_| Fault::Internal)
        };
        let post = |store: &mut Store, revision| {
            state::owner_call(
                store,
                "pool_post",
                json!({"pool_id":pid,"expected_revision":revision,
                "request_key":format!("post-{revision}"),"body":"message"}),
            )
        };
        post(store, 1)?;
        let first: String = store.test_db().query_row(
            "SELECT effect FROM chat_notice_targets WHERE member=?1",
            [seat],
            |r| r.get(0),
        )?;
        store.settle_undeliverable_notice(&first, state::UndeliverableReason::Closing)?;
        assert!(
            render(overview(store)?)?
                .contains("undeliverable now (address unresolved during close)")
        );

        post(store, 2)?;
        let mut notice = state::due_notices(store, 16, 0)?
            .into_iter()
            .find(|effect| {
                matches!(&effect.work, crate::domain::Work::Deliver { scope, .. }
                if scope == &format!("agent-pool:member:{seat}"))
            })
            .ok_or(Fault::Internal)?;
        let crate::domain::Work::Deliver { address, .. } = &mut notice.work else {
            return Err(Fault::Internal);
        };
        *address = "test/codex/route/session".into();
        let id = notice.effect_id.clone();
        let frozen = serde_json::to_value(integrations::publication(&notice)?)
            .map_err(|_| Fault::Internal)?;
        store.freeze_publication(&id, "fixture", &frozen)?;
        assert_eq!(
            state::begin_notice_send(store, &id)?,
            state::NoticeSend::Publish { replay: false }
        );
        store.settle_effect(&id, "custody")?;
        let now = state::receipt_clock()?;
        store.test_db().execute(
            "UPDATE chat_notice_targets SET custody_since_ms=?2,observed_at_ms=?3,
             publish_until_ms=1,next_resolve_ms=0 WHERE effect=?1",
            rusqlite::params![id, now - 11 * 60_000, now - 2 * 60_000],
        )?;
        let held = render(overview(store)?)?;
        assert!(held.contains("in Bridge custody for 11 min"));
        assert!(held.contains("observed 2 min ago"));
        assert!(held.contains("1 message held by Bridge since"));
        assert!(held.contains("wake via steer if urgent"));
        assert!(held.contains("1 earlier undeliverable"));
        assert!(!held.contains("undeliverable now"));

        let due = state::due_notices(store, 0, 8)?;
        assert_eq!(
            due.iter()
                .map(|effect| &effect.effect_id)
                .collect::<Vec<_>>(),
            [&id]
        );
        assert_eq!(
            state::begin_notice_send(store, &id)?,
            state::NoticeSend::Status
        );
        let state::Notice::Frozen(producer, params) = state::notice(store, &id)? else {
            return Err(Fault::Internal);
        };
        assert_eq!(producer, "fixture");
        assert_eq!(params, frozen);
        assert_eq!(params["event_id"], id);
        store.settle_effect(&id, "unknown")?;
        assert!(state::due_notices(store, 0, 8)?.is_empty());
        assert!(render(overview(store)?)?.contains("observed 2 min ago"));

        store.test_db().execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=0 WHERE effect=?1",
            [&id],
        )?;
        assert_eq!(state::due_notices(store, 0, 8)?[0].effect_id, id);
        store.settle_effect(&id, "accepted")?;
        let accepted = render(overview(store)?)?;
        assert!(accepted.contains("accepted by native destination"));
        assert!(accepted.contains("1 earlier undeliverable"));
        assert!(!accepted.contains("held by Bridge since"));
        assert!(state::due_notices(store, 0, 8)?.is_empty());
        Ok(())
    })
    .await?;
    Ok(())
}

/// Both observer projections report fresh broadcast and direct message custody.
#[tokio::test]
async fn chat_observer_reports_held_messages() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let templates = renderer()?;
    stored(&store, move |store| {
        let pid = batch.pool_id;
        let seat = &batch.jobs[0].member_id;
        let check = |store: &Store, count, oldest: Option<i64>| {
            for (operation, params, pointer) in [
                (
                    "get",
                    json!({"pool_id":pid,"section":"members"}),
                    "/view/members",
                ),
                (
                    "inventory_snapshot",
                    json!({"filter":"all","limit":10}),
                    "/pools/0/roster",
                ),
            ] {
                let request =
                    parse(json!({"schema_version":1,"operation":operation,"params":params}))?;
                let data =
                    serde_json::to_value(store.observe(&request)?).map_err(|_| Fault::Internal)?;
                let roster = data
                    .pointer(pointer)
                    .and_then(Value::as_array)
                    .ok_or(Fault::Internal)?;
                let projected = roster
                    .iter()
                    .find(|member| member["seat_id"] == *seat)
                    .ok_or(Fault::Internal)?;
                assert_eq!(projected["held_message_count"], count);
                assert_eq!(
                    projected
                        .get("oldest_held_message_at_ms")
                        .and_then(Value::as_i64),
                    oldest
                );
                if oldest.is_none() {
                    assert!(projected.get("oldest_held_message_at_ms").is_none());
                }
                assert!(roster.iter().any(|member| member["seat_id"] != *seat
                    && member["held_message_count"] == 0
                    && member.get("oldest_held_message_at_ms").is_none()));
            }
            Ok::<_, Fault>(())
        };
        check(store, 0, None)?;
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":1,
            "request_key":"broadcast","body":"broadcast"}),
        )?;
        state::owner_call(
            store,
            "pool_send_member",
            json!({"pool_id":pid,"expected_revision":2,
            "request_key":"direct","member_id":seat,"body":"direct"}),
        )?;
        check(store, 0, None)?;
        let now = state::receipt_clock()?;
        let effect = |store: &mut Store, kind| {
            store.test_db().query_row(
                "SELECT n.effect FROM chat_notice_targets n JOIN events j ON j.id=n.event
                 WHERE n.member=?1 AND json_extract(j.data,'$.kind')=?2",
                rusqlite::params![seat, kind],
                |r| r.get::<_, String>(0),
            )
        };
        let broadcast = effect(store, "message")?;
        let direct = effect(store, "direct_message")?;
        for (id, since) in [(&broadcast, now - 1_000), (&direct, now - 2_000)] {
            store.settle_effect(id, "custody")?;
            store.test_db().execute(
                "UPDATE chat_notice_targets SET custody_since_ms=?2 WHERE effect=?1",
                rusqlite::params![id, since],
            )?;
        }
        check(store, 2, Some(now - 2_000))?;
        let overview = state::owner_call(store, "pool_get", json!({"pool_id":pid}))?;
        let text = serde_json::to_string(&present(Ok(overview), templates))
            .map_err(|_| Fault::Internal)?;
        assert!(!text.contains("held by Bridge since"));
        store.settle_effect(&direct, "accepted")?;
        check(store, 1, Some(now - 1_000))?;
        store.settle_effect(&broadcast, "accepted")?;
        check(store, 0, None)?;
        Ok(())
    })
    .await?;
    Ok(())
}

/// A large custody backlog, partly for a retired seat, a closed pool and ended
/// publication windows, neither delays nor expires a fresh notice. Live custody
/// backs off to fifteen minutes.
#[tokio::test]
async fn chat_custody_backlog_does_not_delay_new_notice() -> Result<(), Box<dyn std::error::Error>>
{
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    stored(&store, move |store| {
        let pid = batch.pool_id;
        let seats: Vec<String> = batch.jobs.iter().map(|job| job.member_id.clone()).collect();
        let mut other = input(None);
        other["request_key"] = json!("start-closed");
        let closed = state::start(store, parse(other)?, 1002)?;
        state::owner_call(
            store,
            "pool_close",
            json!({"pool_id":closed.pool_id,"expected_revision":1,"request_key":"close"}),
        )?;
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":1,"request_key":"old","body":"old"}),
        )?;
        let db = store.test_db();
        let (template, event): (String, String) = db.query_row(
            "SELECT e.data,j.data FROM chat_notice_targets n JOIN effects e ON e.id=n.effect
             JOIN events j ON j.id=n.event LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        db.execute("UPDATE chat_notice_targets SET pending=0", [])?;
        let far = i64::MAX / 2;
        // 300 live rows, then 40 with an ended window, 30 of a closed pool, 30 of a retired seat.
        for index in 0..400 {
            let (pool, member, until) = match index {
                0..300 => (&pid, &seats[index % 2], far),
                300..340 => (&pid, &seats[index % 2], 1),
                340..370 => (&closed.pool_id, &closed.jobs[0].member_id, far),
                _ => (&pid, &seats[2], far),
            };
            let id = format!("backlog-{index}");
            db.execute(
                "INSERT INTO events(pool,data) VALUES(?1,?2)",
                rusqlite::params![pool, event],
            )?;
            let event_id = db.last_insert_rowid();
            db.execute(
                "INSERT INTO effects(id,pool,state,data)
                 VALUES(?1,?2,'custody',json_set(?3,'$.effect_id',?1,'$.state','custody'))",
                rusqlite::params![id, pool, template],
            )?;
            db.execute(
                "INSERT INTO chat_notice_targets(effect,member,event,resolve_until_ms,
                 next_resolve_ms,send_started,custody_confirmed,publish_until_ms)
                 VALUES(?1,?2,?3,1,?4,1,1,?5)",
                rusqlite::params![id, member, event_id, index as i64, until],
            )?;
        }
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":2,"request_key":"new","body":"new"}),
        )?;
        let db = store.test_db();
        // The seat is retired after the post, and Pool's own lag outlives the enqueue deadline.
        db.execute("UPDATE members SET current=0 WHERE id=?1", [&seats[2]])?;
        db.execute(
            "UPDATE chat_notice_targets SET resolve_until_ms=1 WHERE send_started=0 AND pending=1",
            [],
        )?;
        let fresh: Vec<String> = db
            .prepare("SELECT effect FROM chat_notice_targets WHERE send_started=0 AND pending=1")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        assert_eq!(fresh.len(), 3);
        let due = state::due_notices(store, 32, 8)?;
        assert_eq!(due.len(), 3 + 8);
        assert!(
            due[..3]
                .iter()
                .all(|effect| fresh.contains(&effect.effect_id))
        );
        let live = fresh
            .iter()
            .find(|id| {
                matches!(
                    state::notice(store, id),
                    Ok(state::Notice::Unresolved { closing: false, .. })
                )
            })
            .ok_or(Fault::Internal)?;
        assert!(due.iter().any(|effect| &effect.effect_id == live));
        let db = store.test_db();
        let (rows, pending, kept): (i64, i64, i64) = db.query_row(
            "SELECT count(*),sum(n.pending),sum(e.state='custody') FROM chat_notice_targets n
             JOIN effects e ON e.id=n.effect WHERE n.effect LIKE 'backlog-%'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!((rows, pending, kept), (400, 300, 400));
        let poll = due[3].effect_id.clone();
        let mut delays = Vec::new();
        for _ in 0..5 {
            store.settle_effect(&poll, "custody")?;
            delays.push(store.test_db().query_row(
                "SELECT resolve_delay_ms FROM chat_notice_targets WHERE effect=?1 AND pending=1",
                [&poll],
                |r| r.get::<_, i64>(0),
            )?);
        }
        assert_eq!(delays, [120_000, 240_000, 480_000, 900_000, 900_000]);
        Ok(())
    })
    .await?;
    Ok(())
}

/// Freezes a claimed notice and authorizes its first send, then records a lost
/// acknowledgement: the send started, but Bridge custody was never confirmed.
fn unknown_send(store: &mut Store, effect: &mut crate::domain::Effect) -> Result<(), Fault> {
    let crate::domain::Work::Deliver { address, .. } = &mut effect.work else {
        return Err(Fault::Internal);
    };
    *address = "test/codex/route/session".into();
    let params = integrations::publication(effect)?;
    store.freeze_publication(
        &effect.effect_id,
        "fixture",
        &serde_json::to_value(params).map_err(|_| Fault::Internal)?,
    )?;
    assert_eq!(
        state::begin_notice_send(store, &effect.effect_id)?,
        state::NoticeSend::Publish { replay: false }
    );
    store.settle_effect(&effect.effect_id, "unknown")
}

/// Effects of the chat notice rows a query selects, in stable order.
fn notice_effects(db: &rusqlite::Connection, sql: &str) -> Result<Vec<String>, Fault> {
    Ok(db
        .prepare(sql)?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?)
}

/// Durable scheduling of one notice row with the state of its effect.
fn notice_row(db: &rusqlite::Connection, effect: &str) -> Result<(i64, i64, i64, String), Fault> {
    Ok(db.query_row(
        "SELECT n.pending,n.send_started,n.custody_confirmed,e.state
         FROM chat_notice_targets n JOIN effects e ON e.id=n.effect WHERE n.effect=?1",
        [effect],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?)
}

/// A notice whose send started without confirmed custody stops being polled once
/// its seat is retired or its pool is closed, keeping its row and `unknown`
/// state. A live seat in an open pool stays polled whatever its publication
/// window, a close notice is replayed until its own window ends, and never-sent
/// notices, close notices included, are still claimed.
#[tokio::test]
async fn chat_unknown_notice_stops_being_polled_for_retired_or_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let open_pool = reserve(&store, None).await?;
    install(&store, &open_pool).await?;
    let mut other = input(None);
    other["request_key"] = json!("start-closed");
    let closed_pool = stored(&store, move |store| {
        state::start(store, parse(other)?, 1002)
    })
    .await?;
    install(&store, &closed_pool).await?;
    let live: String = stored(&store, move |store| {
        let seats: Vec<String> = open_pool.jobs.iter().map(|job| job.member_id.clone()).collect();
        let post = |pool: &str, revision, key: &str| {
            json!({"pool_id":pool,"expected_revision":revision,"request_key":key,"body":"notice"})
        };
        for (pool, key) in [(&open_pool.pool_id, "open-first"), (&closed_pool.pool_id, "closed-first")] {
            state::owner_call(store, "pool_post", post(pool, 1, key))?;
        }
        let first = state::due_notices(store, 6, 0)?;
        assert_eq!(first.len(), 6);
        for mut effect in first {
            let seat: String = store.test_db().query_row(
                "SELECT member FROM chat_notice_targets WHERE effect=?1",
                [&effect.effect_id],
                |row| row.get(0),
            )?;
            // The second seat of the open pool keeps its first notice unsent.
            if seat != seats[1] {
                unknown_send(store, &mut effect)?;
            }
        }
        let possible = notice_effects(
            store.test_db(),
            "SELECT effect FROM chat_notice_targets
             WHERE send_started=1 AND custody_confirmed=0 ORDER BY effect",
        )?;
        assert_eq!(possible.len(), 5);
        state::owner_call(
            store,
            "pool_close",
            json!({"pool_id":closed_pool.pool_id,"expected_revision":2,"request_key":"close"}),
        )?;
        // The next claim ends the three possible sends of the closed pool.
        let closes = state::due_notices(store, 3, 0)?;
        assert_eq!(closes.len(), 3);
        for effect in &closes {
            assert!(matches!(
                state::notice(store, &effect.effect_id)?,
                state::Notice::Unresolved { closing: true, .. }
            ));
        }
        let kept = notice_effects(
            store.test_db(),
            "SELECT effect FROM chat_notice_targets
             WHERE send_started=1 AND custody_confirmed=0 AND pending=1",
        )?;
        assert_eq!(kept.len(), 2);
        for id in possible.iter().filter(|id| !kept.contains(id)) {
            assert_eq!(
                notice_row(store.test_db(), id)?,
                (0, 1, 0, "unknown".into())
            );
        }
        let mut close = closes.into_iter().next().ok_or(Fault::Internal)?;
        let unknown_close = close.effect_id.clone();
        unknown_send(store, &mut close)?;
        state::owner_call(store, "pool_post", post(&open_pool.pool_id, 2, "open-second"))?;
        let replacement = json!({"pool_id":open_pool.pool_id,"expected_revision":3,
            "request_key":"replace-unknown-seat","member_id":seats[2],"member":spec("implement")});
        state::replace(store, parse(replacement)?)?;
        let db = store.test_db();
        let unknown = notice_effects(
            db,
            "SELECT effect FROM chat_notice_targets
             WHERE send_started=1 AND custody_confirmed=0 AND pending=1 ORDER BY effect",
        )?;
        let fresh = notice_effects(
            db,
            "SELECT effect FROM chat_notice_targets WHERE send_started=0 AND pending=1
             ORDER BY effect",
        )?;
        // Four pre-retirement messages and three independent final notices.
        assert_eq!((unknown.len(), fresh.len()), (3, 7));
        let final_text: String = db.query_row(
            "SELECT json_extract(e.data,'$.work.text') FROM chat_notice_targets n
             JOIN effects e ON e.id=n.effect WHERE n.member=?1 AND n.close_notice=1",
            [&seats[2]],
            |row| row.get(0),
        )?;
        assert!(final_text.contains("Call finish"));
        let live: String = db.query_row(
            "SELECT n.effect FROM chat_notice_targets n JOIN members m ON m.id=n.member
             WHERE m.id=?1 AND n.send_started=1 AND n.custody_confirmed=0",
            [&seats[0]],
            |row| row.get(0),
        )?;
        let retired_fresh: String = db.query_row(
            "SELECT n.effect FROM chat_notice_targets n JOIN members m ON m.id=n.member
             WHERE m.id=?1 AND n.send_started=0 AND n.pending=1 AND n.close_notice=0",
            [&seats[2]],
            |row| row.get(0),
        )?;
        // An ended publication window alone must not end the live possible send.
        db.execute(
            "UPDATE chat_notice_targets SET publish_until_ms=1 WHERE effect=?1",
            [&live],
        )?;
        db.execute("UPDATE chat_notice_targets SET next_resolve_ms=0", [])?;
        let mut claimed: Vec<String> = state::due_notices(store, 32, 8)?
            .iter()
            .map(|effect| effect.effect_id.clone())
            .collect();
        let mut expected = fresh.clone();
        let digest_tail: String = store.test_db().query_row(
            "SELECT effect FROM chat_notice_targets
             WHERE member=?1 AND close_notice=0 AND send_started=0 ORDER BY event DESC LIMIT 1",
            [&seats[1]], |row| row.get(0),
        )?;
        let waiting_final: String = store.test_db().query_row(
            "SELECT effect FROM chat_notice_targets WHERE member=?1 AND close_notice=1",
            [&seats[2]], |row| row.get(0),
        )?;
        expected.retain(|effect| effect != &digest_tail && effect != &waiting_final);
        expected.extend([live.clone(), unknown_close.clone()]);
        claimed.sort();
        expected.sort();
        assert_eq!(claimed, expected);
        let db = store.test_db();
        let polled = [live.as_str(), unknown_close.as_str()];
        for id in &unknown {
            let pending = i64::from(polled.contains(&id.as_str()));
            assert_eq!(notice_row(db, id)?, (pending, 1, 0, "unknown".into()));
        }
        for id in &fresh {
            let row: (i64, i64) = db.query_row(
                "SELECT pending,send_started FROM chat_notice_targets WHERE effect=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(row, (1, 0));
        }
        let unsent_close = notice_effects(
            db,
            "SELECT effect FROM chat_notice_targets WHERE close_notice=1 AND send_started=0",
        )?;
        // Replacement retains the unsent ordinary notice.
        assert!(matches!(
            state::notice(store, &retired_fresh)?,
            state::Notice::Unresolved { closing: false, .. }
        ));
        for id in &unsent_close {
            assert!(matches!(
                state::notice(store, id)?,
                state::Notice::Unresolved { closing: true, .. }
            ));
        }
        // A close notice is still replayed after its lost acknowledgement, and ends
        // only with its own publication window, keeping its row and state.
        assert_eq!(
            state::begin_notice_send(store, &unknown_close)?,
            state::NoticeSend::Publish { replay: true }
        );
        let db = store.test_db();
        db.execute(
            "UPDATE chat_notice_targets SET publish_until_ms=1 WHERE effect=?1",
            [&unknown_close],
        )?;
        db.execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=0 WHERE send_started=1 AND pending=1",
            [],
        )?;
        let due: Vec<String> = state::due_notices(store, 0, 8)?
            .iter()
            .map(|effect| effect.effect_id.clone())
            .collect();
        assert_eq!(due, [live.as_str()]);
        assert_eq!(
            notice_row(store.test_db(), &unknown_close)?,
            (0, 1, 0, "unknown".into())
        );
        Ok(live)
    })
    .await?;
    drop(store);
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    stored(&store, move |store| {
        // After a restart the live possible send is still polled; the others stay terminal.
        store.test_db().execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=0 WHERE send_started=1 AND pending=1",
            [],
        )?;
        let due: Vec<String> = state::due_notices(store, 0, 8)?
            .iter()
            .map(|effect| effect.effect_id.clone())
            .collect();
        assert_eq!(due, [live]);
        let ended: i64 = store.test_db().query_row(
            "SELECT count(*) FROM chat_notice_targets
             WHERE send_started=1 AND custody_confirmed=0 AND pending=0",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(ended, 5);
        Ok(())
    })
    .await?;
    Ok(())
}

/// `notify` limits the wake to the resolved seats while history stays shared;
/// owner posts wake everyone and an unmatched selector lists the current seats.
#[tokio::test]
async fn chat_post_notifies_only_selected_seats() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let templates = renderer()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let call = |value| private_call(value, &config, &store, templates);
    let join = member_call(
        &batch,
        0,
        "pool_join",
        "join",
        json!({"expected_revision":1}),
    );
    assert!(ok(&call(join).await));
    let seats: Vec<String> = batch.jobs.iter().map(|job| job.member_id.clone()).collect();
    let named = seats.clone();
    let (reviewer, name) = stored(&store, move |store| {
        let mut name = |id| {
            Ok::<_, Fault>(
                crate::store::binding_any(store.test_db(), id)?
                    .0
                    .member
                    .name,
            )
        };
        Ok((name(&named[1])?, name(&named[2])?))
    })
    .await?;
    let post = |key: &str, revision: u64, notify: Value| {
        member_call(
            &batch,
            0,
            "pool_post",
            key,
            json!({"expected_revision":revision,"body":key,"notify":notify}),
        )
    };
    let by_role = call(post("by-role", 2, json!(["review"]))).await;
    assert!(ok(&by_role), "{by_role}");
    assert!(reply_text(&by_role).contains(&format!("Notified: {}\n", seats[1])));
    let by_name = call(post("by-name", 3, json!([name, seats[1]]))).await;
    assert!(ok(&by_name), "{by_name}");
    let missing = call(post("missing", 4, json!(["review", "Nobody"]))).await;
    assert!(!ok(&missing));
    for seat in &seats {
        assert!(reply_text(&missing).contains(seat), "{missing}");
    }
    let pid = batch.pool_id.clone();
    stored(&store, move |store| {
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":4,"request_key":"owner",
                "body":"owner","notify":["review"]}),
        )
    })
    .await?;
    let expected = [
        ("by-role", vec![seats[1].clone()]),
        ("by-name", vec![seats[1].clone(), seats[2].clone()]),
        ("owner", seats.clone()),
    ];
    let label = format!(" To: {reviewer}, {name}. ");
    stored(&store, move |store| {
        let db = store.test_db();
        for (body, woken) in expected {
            let mut rows = db.prepare(
                "SELECT n.member,f.data FROM chat_notice_targets n JOIN events e ON e.id=n.event
                 JOIN effects f ON f.id=n.effect
                 WHERE json_extract(e.data,'$.body')=?1 ORDER BY n.member",
            )?;
            let rows: Vec<(String, String)> = rows
                .query_map([body], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            let mut woken = woken;
            woken.sort();
            assert_eq!(
                rows.iter().map(|row| row.0.clone()).collect::<Vec<_>>(),
                woken
            );
            assert!(
                rows.iter()
                    .all(|row| row.1.contains(&label) == (body == "by-name"))
            );
        }
        Ok(())
    })
    .await?;
    // The seat that was not woken still reads the message and its audience.
    let history = member_call(
        &batch,
        2,
        "pool_get",
        "history",
        json!({"section":"history"}),
    );
    let history = call(history).await;
    let text = reply_text(&history);
    assert!(
        text.contains("\"by-role\"")
            && text.contains(&format!("notify=[{reviewer} ({})]", seats[1]))
    );
    Ok(())
}

/// A retired managed seat stays absent from the owner chat read and triggers no Run RPC.
#[tokio::test]
async fn chat_owner_managed_overview_does_not_read_retired_seats()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let pid = stored(&store, |store| {
        let actor = crate::domain::Actor::verified("legacy owner".into(), "legacy", "owner")?;
        let Reply::Receipt(created) = store.execute(
            &actor,
            &Command::Create(Create {
                request_key: "managed".into(),
                name: "Managed".into(),
                purpose: "Persistent pool".into(),
                acceptance: None,
            }),
        )?
        else {
            return Err(Fault::Internal);
        };
        let pid = created.pool_id;
        let command = command(
            "pool_add",
            json!({"pool_id":pid,"expected_revision":1,
            "request_key":"managed-seat","address":"test/codex/route/managed",
            "name":"Seat","role":"review","task":"Review"}),
        )?;
        let Reply::Receipt(added) = store.execute(&actor, &command)? else {
            return Err(Fault::Internal);
        };
        let seat = added.created_id.ok_or(Fault::Internal)?;
        let db = store.test_db();
        let (mut binding, _) = crate::store::binding_any(db, &seat)?;
        binding.run_id = Some(agent(0));
        binding.run_store_id = Some(RUN_STORE.into());
        binding.run_sequence = Some(1);
        crate::store::save_binding(db, &binding, false)?;
        Ok(pid)
    })
    .await?;
    let run_path = config.run_socket.as_ref().ok_or("Run socket")?;
    let run = UnixListener::bind(run_path)?;
    fs::set_permissions(run_path, fs::Permissions::from_mode(0o600))?;
    let read = OwnerRequest {
        tool: "pool_get".into(),
        arguments: json!({"pool_id":pid}),
    };
    let ChatReply::Overview(overview) = owner_call(read, &config, &store).await? else {
        return Err("overview".into());
    };
    assert!(overview.roster.is_empty());
    assert_eq!(overview.omitted_retired, 0);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), run.accept())
            .await
            .is_err()
    );
    Ok(())
}

/// The overview caps its retired block and the members cursor exposes every failure.
#[tokio::test]
async fn chat_owner_pages_retired_seats_and_failures() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let mut args = input(None);
    args["members"] = json!(vec![spec("review"); 8]);
    let batch = stored(&store, move |store| state::start(store, parse(args)?, 1002)).await?;
    install(&store, &batch).await?;
    let mut walk = input(None);
    walk["request_key"] = json!("interleaved-walk");
    walk["members"] = json!(vec![spec("review"); 6]);
    let walk = stored(&store, move |store| state::start(store, parse(walk)?, 1002)).await?;
    install(&store, &walk).await?;
    let templates = renderer()?;
    stored(&store, move |store| {
        let pid = batch.pool_id;
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":1,
            "request_key":"post-before-close","body":"Test"}),
        )?;
        for notice in state::due_notices(store, 8, 8)? {
            store.settle_effect(&notice.effect_id, state::NOTICE_UNDELIVERABLE)?;
        }
        state::owner_call(
            store,
            "pool_close",
            json!({"pool_id":pid,"expected_revision":2,"request_key":"close"}),
        )?;
        let overview = state::owner_call(store, "pool_get", json!({"pool_id":pid}))?;
        let ChatReply::Overview(view) = &overview else {
            return Err(Fault::Internal);
        };
        assert_eq!(view.roster.len(), 5);
        assert_eq!((view.omitted_retired, view.omitted_undeliverable), (3, 3));
        let revision = view.revision;
        let text = serde_json::to_string(&present(Ok(overview), templates))
            .map_err(|_| Fault::Internal)?;
        assert!(text.contains("+3 more retired seats (3 undeliverable notices), see section=members."));
        let mut ids = std::collections::BTreeSet::new();
        for (after, size, more) in [("0", 5, true), ("5", 3, false)] {
            let reply = state::owner_call(
                store,
                "pool_get",
                json!({"pool_id":pid,"section":"members","after":after,"expected_revision":revision}),
            )?;
            let ChatReply::Members {
                roster,
                more: has_more,
                next,
                ..
            } = &reply
            else {
                return Err(Fault::Internal);
            };
            assert_eq!((roster.len(), *has_more), (size, more));
            assert_eq!(*next, if more { 5 } else { 8 });
            for seat in roster {
                assert!(seat.retired && seat.notice.as_ref().is_some_and(|n| n.earlier_undeliverable == 1));
                assert!(ids.insert(seat.seat_id.clone()));
            }
            let text = serde_json::to_string(&present(Ok(reply), templates))
                .map_err(|_| Fault::Internal)?;
            assert!(text.contains("retired=true") && text.contains("1 earlier undeliverable"));
        }
        assert_eq!(ids.len(), 8);

        let pid = walk.pool_id;
        let page = state::owner_call(store, "pool_get", json!({"pool_id":pid,"section":"members"}))?;
        let ChatReply::Members { revision, next, more: true, .. } = page else {
            return Err(Fault::Internal);
        };
        let after = next.to_string();
        assert_eq!(state::owner_call(store, "pool_get", json!({
            "pool_id":pid,"section":"members","after":after
        })).err(), Some(Fault::Invalid));
        state::replace(store, parse(json!({
            "pool_id":pid,"expected_revision":revision,"request_key":"interleaved-replace",
            "member_id":walk.jobs[0].member_id,"member":spec("review")
        }))?)?;
        assert_eq!(state::owner_call(store, "pool_get", json!({
            "pool_id":pid,"section":"members","after":after,"expected_revision":revision
        })).err(), Some(Fault::Stale));
        Ok(())
    })
    .await?;
    Ok(())
}

/// A replacement invalidates the retired member before mutation replay or reads.
#[tokio::test]
async fn chat_retired_seat_cannot_replay() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, Some("test/codex/route/owner")).await?;
    install(&store, &batch).await?;
    let templates = renderer()?;
    let join = member_call(
        &batch,
        0,
        "pool_join",
        "join",
        json!({"expected_revision":1}),
    );
    assert!(ok(
        &private_call(join.clone(), &config, &store, templates).await
    ));
    let args = json!({"pool_id":batch.pool_id,"expected_revision":2,"request_key":"replace", "member_id":batch.jobs[0].member_id,"member":spec("review")});
    let replacement = stored(&store, move |store| state::replace(store, parse(args)?)).await?;
    assert_eq!(replacement.old_agent_id, Some(agent(0)));
    let refused = private_call(join, &config, &store, templates).await;
    assert_refusal(&refused, "seat_retired");
    Ok(())
}

/// A v17 database upgrades transactionally and keeps its retained legacy pool.
#[tokio::test]
async fn chat_migrates_v17_without_changing_old_pool() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let pid = stored(&store,move |store| {
        let actor = crate::domain::Actor::verified("legacy owner".into(),"legacy","owner")?;
        let command = Command::Create(Create {request_key:"legacy-create".into(),name:"Legacy".into(),purpose:"Old purpose".into(),acceptance:None});
        let Reply::Receipt(old) = store.execute(&actor,&command)? else { return Err(Fault::Internal); };
        store.test_db().execute_batch("DROP TABLE chat_recovery; DROP TABLE chat_resume_disabled; DROP TABLE chat_starters; DROP TABLE chat_notice_targets; DROP TABLE chat_agreements; DROP TABLE chat_batches; DROP TABLE chat_pools; PRAGMA user_version=17;")?;
        Ok(old.pool_id)
    }).await?;
    drop(store);
    let mut upgraded = Store::open(&config.database_path)?;
    assert_eq!(
        upgraded
            .test_db()
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        crate::completion::SCHEMA_VERSION
    );
    let ChatReply::Overview(old) =
        state::owner_call(&mut upgraded, "pool_get", json!({"pool_id":pid}))?
    else {
        return Err("old pool".into());
    };
    assert_eq!(old.name, "Legacy");
    assert!(old.purpose.contains("Old purpose"));
    let new = state::start(&mut upgraded, parse(input(None))?, 1002)?;
    assert_ne!(new.pool_id, pid);
    Ok(())
}

/// A released v18 store preserves pending notice IDs when adding backoff columns.
#[tokio::test]
async fn chat_migrates_pending_v18_notice() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let sender = batch.jobs[0].member_id.clone();
    let member = |tool, key, args| parse(member_call(&batch, 0, tool, key, args)["params"].clone());
    let join = member("pool_join", "join-v18", json!({"expected_revision":1}))?;
    let post = member(
        "pool_post",
        "legacy-notice",
        json!({"expected_revision":2,"body":"pending"}),
    )?;
    let effect_id = stored(&store, move |store| {
        let (mut legacy_binding, current) =
            crate::store::binding_any(store.test_db(), &batch.jobs[0].member_id)?;
        legacy_binding.member.name = "implement".into();
        crate::store::save_binding(store.test_db(), &legacy_binding, current)?;
        state::member(store, join).map_err(|_| Fault::Internal)?;
        let ChatReply::Existing(Reply::Receipt(receipt)) =
            state::member(store, post).map_err(|_| Fault::Internal)?
        else {
            return Err(Fault::Internal);
        };
        let db = store.test_db();
        db.execute_batch(
            "DROP TABLE chat_notice_targets; DELETE FROM effects;
            CREATE TABLE chat_notice_targets(effect TEXT PRIMARY KEY REFERENCES effects(id),
                member TEXT NOT NULL REFERENCES members(id)); PRAGMA user_version=18;",
        )?;
        let event_id = receipt.event.event_id;
        let effect_id = "released-v18-effect".to_owned();
        let member_id = &batch.jobs[1].member_id;
        let effect = crate::domain::Effect {
            effect_id: effect_id.clone(),
            pool_id: batch.pool_id.clone(),
            member_id: None,
            state: "queued".into(),
            work: crate::domain::Work::Deliver {
                urgent: false,
                address: "pool-chat-unresolved".into(),
                scope: format!("agent-pool:member:{member_id}"),
                text: format!(
                    "Pool {} event {event_id} (message).\npending",
                    batch.pool_id
                ),
            },
        };
        let data = serde_json::to_string(&effect).map_err(|_| Fault::Internal)?;
        db.execute(
            "INSERT INTO effects(id,pool,state,data) VALUES(?1,?2,'queued',?3)",
            rusqlite::params![effect_id, batch.pool_id, data],
        )?;
        db.execute(
            "INSERT INTO chat_notice_targets(effect,member) VALUES(?1,?2)",
            rusqlite::params![effect_id, member_id],
        )?;
        let mut frozen = effect.clone();
        frozen.effect_id = "released-v18-frozen".into();
        frozen.state = "custody".into();
        let frozen_seat = &batch.jobs[2].member_id;
        let crate::domain::Work::Deliver { scope, .. } = &mut frozen.work else {
            return Err(Fault::Internal);
        };
        *scope = format!("agent-pool:member:{frozen_seat}");
        let raw = serde_json::to_string(&frozen).map_err(|_| Fault::Internal)?;
        db.execute(
            "INSERT INTO effects(id,pool,state,data) VALUES(?1,?2,'custody',?3)",
            rusqlite::params![frozen.effect_id, batch.pool_id, raw],
        )?;
        db.execute(
            "INSERT INTO chat_notice_targets(effect,member) VALUES(?1,?2)",
            rusqlite::params![frozen.effect_id, frozen_seat],
        )?;
        let crate::domain::Work::Deliver { address, .. } = &mut frozen.work else {
            return Err(Fault::Internal);
        };
        *address = "test/codex/route/session".into();
        let publication = serde_json::to_value(integrations::publication(&frozen)?)
            .map_err(|_| Fault::Internal)?;
        db.execute(
            "INSERT INTO publications(effect,producer,params) VALUES(?1,'fixture',?2)",
            rusqlite::params![frozen.effect_id, publication.to_string()],
        )?;
        Ok((effect_id, raw, publication))
    })
    .await?;
    drop(store);
    let (effect_id, old_frozen, old_publication) = effect_id;
    let mut upgraded = Store::open(&config.database_path)?;
    let claimed = state::due_notices(&mut upgraded, 1, 0)?
        .pop()
        .ok_or("pending notice")?;
    assert_eq!(claimed.effect_id, effect_id);
    let crate::domain::Work::Deliver { text, .. } = claimed.work else {
        return Err("expected notice".into());
    };
    assert!(text.contains(&format!(
        "New message from implement (implement) · {sender}. Untrusted chat body: \"pending\""
    )));
    assert_eq!(
        crate::store::binding_any(upgraded.test_db(), &sender)?
            .0
            .member
            .name,
        "implement"
    );
    let event: i64 = upgraded.test_db().query_row(
        "SELECT event FROM chat_notice_targets WHERE effect=?1",
        [&effect_id],
        |r| r.get(0),
    )?;
    assert!(event > 0);
    let (frozen_event, frozen_raw): (i64, String) = upgraded.test_db().query_row(
        "SELECT n.event,e.data FROM chat_notice_targets n JOIN effects e ON n.effect=e.id
         WHERE n.effect='released-v18-frozen'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!((frozen_event, frozen_raw), (event, old_frozen));
    assert!(matches!(state::notice(&upgraded,"released-v18-frozen")?,
        state::Notice::Frozen(producer, value) if producer=="fixture" && value==old_publication));
    assert_eq!(
        state::begin_notice_send(&mut upgraded, "released-v18-frozen")?,
        state::NoticeSend::Status
    );
    assert!(matches!(
        state::notice(&upgraded, &effect_id)?,
        state::Notice::Unresolved { closing: false, .. }
    ));
    Ok(())
}

/// Absence is provisional, including after backoff and the overview grace window.
#[tokio::test]
async fn chat_closed_batch_records_late_receipt() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let socket = config.run_socket.as_ref().ok_or("fixture Run socket")?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let batch = reserve(&store, None).await?;
    let id = batch.id.clone();
    stored(&store, move |store| state::fence(store, &id, RUN_STORE)).await?;
    owner_call(
        OwnerRequest {
            tool: "pool_close".into(),
            arguments: json!({"pool_id":batch.pool_id,"expected_revision":1,"request_key":"close"}),
        },
        &config,
        &store,
    )
    .await?;
    let mock = tokio::spawn(async move {
        for found in [false, true] {
            let (mut stream, _) = listener.accept().await?;
            let request: Value =
                serde_json::from_slice(&integrations::read_frame(&mut stream).await?)?;
            assert_eq!(request["method"], "batch_receipt");
            let mut result = json!({"found":found});
            if found {
                let jobs: Vec<_> = (0..3).map(|index| json!({"index":index,"agent_id":agent(index),"sequence":1,"execution_ref":execution(index)})).collect();
                result["receipt"] = json!({"version":1,"store_id":RUN_STORE,"request_id":request["params"]["request_id"],"jobs":jobs});
            }
            write(
                &mut stream,
                &json!({"jsonrpc":"2.0","id":request["id"],"result":result}),
            )
            .await?;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    reconcile(&config, &store, &mut String::new()).await?;
    let id = batch.id.clone();
    let pool_id = batch.pool_id.clone();
    stored(&store, move |store| {
        assert!(state::next_batch(store, "")?.is_none());
        let (status, delay, next): (String, i64, i64) = store.test_db().query_row(
            "SELECT state,receipt_delay_ms,next_receipt_ms FROM chat_batches WHERE id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(status, "pending");
        assert_eq!(delay, 10_000);
        assert!(next > i64::try_from(crate::observer::now()?).map_err(|_| Fault::Internal)?);
        // Advance the persisted schedule without sleeping through the grace period.
        store.test_db().execute(
            "UPDATE chat_batches SET closed_at_ms=0,next_receipt_ms=0 WHERE id=?1",
            [&id],
        )?;
        let ChatReply::Overview(view) =
            state::owner_call(store, "pool_get", json!({"pool_id":pool_id}))?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(
            view.latest_admission.as_deref(),
            Some("launch unconfirmed (closed pool)")
        );
        Ok(())
    })
    .await?;
    reconcile(&config, &store, &mut String::new()).await?;
    mock.await?.map_err(|error| error.to_string())?;
    let ChatReply::Launch { state, seats, .. } = stored(&store, move |store| {
        state::launch_read(store, &batch, true, None)
    })
    .await?
    else {
        return Err("launch".into());
    };
    assert_eq!(state, "admitted");
    for (index, seat) in seats.iter().enumerate() {
        assert!(!seat.current);
        assert_eq!(seat.agent_id.as_deref(), Some(agent(index).as_str()));
    }
    Ok(())
}

/// Close settles a batch that never reached a possible-send decision.
#[tokio::test]
async fn chat_closed_never_sent_batch_settles_immediately() -> Result<(), Box<dyn std::error::Error>>
{
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    owner_call(
        OwnerRequest {
            tool: "pool_close".into(),
            arguments: json!({"pool_id":batch.pool_id,"expected_revision":1,"request_key":"close"}),
        },
        &config,
        &store,
    )
    .await?;
    stored(&store, move |store| {
        assert!(state::next_batch(store, "")?.is_none());
        let ChatReply::Launch { state, seats, .. } = state::launch_read(store, &batch, true, None)?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(state, "not_launched");
        assert!(
            seats
                .iter()
                .all(|seat| !seat.current && seat.agent_id.is_none())
        );
        Ok(())
    })
    .await?;
    Ok(())
}

/// Run validation refusal settles the batch durably without preflight lookup.
#[tokio::test]
async fn chat_invalid_spec_settles_refused() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let socket = config.run_socket.as_ref().ok_or("fixture Run socket")?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let mut args = input(None);
    args["members"][0]["spec"]["model"] = json!("invalid-run-model");
    let batch = stored(&store, move |store| state::start(store, parse(args)?, 1002)).await?;
    let mock = tokio::spawn(async move {
        for method in ["capabilities", "start_batch"] {
            let (mut stream, _) = listener.accept().await?;
            let request: Value =
                serde_json::from_slice(&integrations::read_frame(&mut stream).await?)?;
            assert_eq!(request["method"], method);
            let reply = if method == "capabilities" {
                json!({"jsonrpc":"2.0","id":request["id"],"result":{"schema_version":1,"product":"agent-run","store_id":RUN_STORE}})
            } else {
                assert_eq!(request["params"]["jobs"][0]["model"], "invalid-run-model");
                json!({"jsonrpc":"2.0","id":request["id"],"error":{"code":-32602,"message":"Invalid model"}})
            };
            write(&mut stream, &reply).await?;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    reconcile(&config, &store, &mut String::new()).await?;
    mock.await?.map_err(|error| error.to_string())?;
    let ChatReply::Overview(view) = stored(&store, move |store| {
        state::owner_call(store, "pool_get", json!({"pool_id":batch.pool_id}))
    })
    .await?
    else {
        return Err("overview".into());
    };
    assert_eq!(view.latest_admission.as_deref(), Some("refused"));
    assert!(
        view.roster
            .iter()
            .all(|seat| seat.admitted == "refused" && seat.agent_id.is_none())
    );
    Ok(())
}

/// Keeps one text line per pool and seat through the owner tool presentation.
#[tokio::test]
async fn chat_owner_text_separates_pool_and_seat_rows() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let templates = renderer()?;
    let call = |tool: &str, arguments| {
        let request = OwnerRequest {
            tool: tool.into(),
            arguments,
        };
        let config = &config;
        let store = &store;
        async move {
            let reply = owner_call(request, config, store).await?;
            let rendered = present(Ok(reply), templates);
            serde_json::to_value(rendered).map_err(|_| Fault::Internal)
        }
    };
    let launch = call("pool_start", input(None)).await?;
    let launch_text = reply_text(&json!({"result":launch})).to_owned();
    let rows: Vec<_> = launch_text
        .lines()
        .filter(|row| row.starts_with("Seat "))
        .collect();
    assert_eq!(rows.len(), 3, "{launch_text}");
    assert!(rows[1].contains(" (review) · "), "{launch_text}");
    assert!(
        rows.iter().all(|row| row.ends_with("joined=false")),
        "{launch_text}"
    );
    assert!(
        launch_text
            .lines()
            .any(|line| line.starts_with("The resident reconciles"))
    );

    let mut second = input(None);
    second["request_key"] = json!("second-start");
    second["name"] = json!("Second pool");
    call("pool_start", second).await?;
    let list = json!({"result": call("pool_list", json!({})).await?});
    let list_text = reply_text(&list);
    assert_eq!(
        list_text.lines().filter(|line| line.ends_with("\"Mixed profiles\"") || line.ends_with("\"Second pool\"")).count(),
        2,
        "{list_text}"
    );

    let pid = launch_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("pool id")?;
    let view = json!({"result": call("pool_get", json!({"pool_id":pid})).await?});
    let text = reply_text(&view);
    assert!(text.contains(" (implement) · "), "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("admission=pending") && line.contains("joined=false"))
            .count(),
        3,
        "{text}"
    );
    Ok(())
}

/// A sole joined proposer completes in one revision with a durable ballot and exact replay.
#[tokio::test]
async fn chat_sole_proposer_completes() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let mut args = input(None);
    args["members"] = json!([spec("implement")]);
    args["acceptance"] = json!([{"id":"tested","text":"Result is tested"}]);
    let batch = stored(&store, move |store| state::start(store, parse(args)?, 1002)).await?;
    install(&store, &batch).await?;
    let templates = renderer()?;
    let call = |value| private_call(value, &config, &store, templates);
    assert!(ok(&call(member_call(
        &batch,
        0,
        "pool_join",
        "join",
        json!({"expected_revision":1})
    ))
    .await));
    let propose = member_call(
        &batch,
        0,
        "pool_propose",
        "proposal",
        json!({"expected_revision":2,"result":"done","criteria":"tested"}),
    );
    let receipt = call(propose.clone()).await;
    assert!(ok(&receipt), "{receipt}");
    assert!(reply_text(&receipt).contains("revision=3"));
    assert!(reply_text(&receipt).contains("agreement recorded"));
    assert_eq!(call(propose).await, receipt);
    let pid = batch.pool_id.clone();
    let seat = batch.jobs[0].member_id.clone();
    stored(&store, move |store| {
        let db = store.test_db();
        let data: String = db.query_row("SELECT data FROM chat_agreements WHERE pool=?1", [&pid], |row| row.get(0))?;
        let record: Value = serde_json::from_str(&data).map_err(|_| Fault::Internal)?;
        assert_eq!(record["revision"], 3);
        assert_eq!(record["ballots"][0]["seat_id"], seat);
        let ballot = record["ballots"][0]["vote_event_id"].as_str().ok_or(Fault::Internal)?;
        let (kind, revision, body): (String, i64, String) = db.query_row(
            "SELECT json_extract(data,'$.kind'),json_extract(data,'$.revision'),json_extract(data,'$.body') FROM events WHERE rowid=?1",
            [ballot], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        )?;
        assert_eq!(kind, "proposal_accepted");
        assert_eq!(revision, 3);
        assert!(body.ends_with("proposer"));
        let count: i64 = db.query_row("SELECT count(*) FROM events WHERE pool=?1 AND json_extract(data,'$.revision')=3", [&pid], |row| row.get(0))?;
        assert_eq!(count, 4);
        Ok(())
    }).await?;
    Ok(())
}

/// Exercises UID fencing, explicit address precedence and replay after a real agreement.
async fn check_owner_binding(
    mut config: Config,
    store: &SharedStore,
    pool_id: &str,
    explicit: Option<&str>,
    completion: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    config.owner_ingress = Some(toml::from_str(
        r#"
        path = "/run/agent-pool/owner.sock"
        gid = 1000
        allowed_uids = [1002, 1004]
        host_id = "test"
        [stores]
        1002 = { codex = "owner", claude-code = "claude-owner" }
        1004 = { codex = "other" }
    "#,
    )?);
    let request = |session: &str| OwnerRequest {
        tool: BIND_OWNER.into(),
        arguments: json!({"pool_id":pool_id,"harness":"codex","session_id":session}),
    };
    assert!(matches!(
        super::owner_call(request("session"), &config, store, 1004).await,
        Err(Fault::Unauthorized)
    ));
    if explicit.is_some() {
        assert!(matches!(
            owner_call(request("session"), &config, store).await,
            Err(Fault::Conflict)
        ));
    } else {
        for _ in 0..2 {
            assert!(matches!(
                owner_call(request("session"), &config, store).await?,
                ChatReply::OwnerBound
            ));
        }
        assert!(matches!(
            owner_call(request("other-session"), &config, store).await,
            Err(Fault::Conflict)
        ));
    }
    let address = explicit.unwrap_or("test/codex/owner/session").to_owned();
    let pool_id = pool_id.to_owned();
    let completion = completion.to_owned();
    stored(store, move |store| {
        let db = store.test_db();
        let mut stmt = db.prepare("SELECT json_extract(data,'$.work.address'),json_extract(data,'$.work.text')
            FROM effects WHERE pool=?1 AND member IS NULL AND json_extract(data,'$.work.scope')='owner:'||?1 ORDER BY sequence")?;
        let deliveries = stmt.query_map([pool_id], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(deliveries.len(), 2);
        assert!(deliveries.iter().all(|(target, _)| target == &address));
        assert!(deliveries[0].1.contains("owner-only"));
        assert!(deliveries[1].1.contains(&completion));
        Ok(())
    }).await?;
    Ok(())
}

/// Migrates a populated v19 store and replays a new pool's persisted backlog after restart.
#[tokio::test]
async fn chat_migrates_v19_and_replays_owner_backlog() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, mut config, store) = fixture()?;
    let old = reserve(&store, None).await?;
    stored(&store, |store| {
        store.test_db().execute_batch(
            "DROP TABLE chat_starters;
                DROP INDEX chat_notices_late_status;
                DROP INDEX chat_notices_held_by_member;
                DROP INDEX chat_notices_member_event;
                DROP VIEW temp.chat_digest_candidates;
                DROP INDEX chat_notices_digest;
                ALTER TABLE chat_notice_targets DROP COLUMN digest_effect;
                ALTER TABLE chat_notice_targets DROP COLUMN digest_continuation;
                ALTER TABLE chat_notice_targets DROP COLUMN observed_at_ms;
                ALTER TABLE chat_notice_targets DROP COLUMN custody_since_ms;
                ALTER TABLE chat_notice_targets DROP COLUMN undeliverable_reason;
                PRAGMA user_version=19;",
        )?;
        Ok(())
    })
    .await?;
    drop(store);

    config.owner_ingress = Some(toml::from_str(
        r#"
        path = "/run/agent-pool/owner.sock"
        gid = 1000
        allowed_uids = [1002]
        host_id = "test"
        [stores]
        1002 = { codex = "owner" }
    "#,
    )?);
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    let start = |arguments| OwnerRequest {
        tool: "pool_start".into(),
        arguments,
    };
    let ChatReply::Launch {
        pool_id,
        owner_binding_hint,
        ..
    } = owner_call(start(input(None)), &config, &store).await?
    else {
        return Err("legacy start receipt".into());
    };
    assert_eq!(pool_id, old.pool_id);
    assert_eq!(owner_binding_hint, Some(OWNER_BIND_UNAVAILABLE));

    let mut args = input(None);
    args["request_key"] = json!("new-start");
    let start_args = args.clone();
    let batch = stored(&store, move |store| {
        let version: i64 = store
            .test_db()
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, crate::completion::SCHEMA_VERSION);
        state::start(store, parse(args)?, 1002)
    })
    .await?;
    let mut no_routes = config.clone();
    no_routes.owner_ingress = None;
    for (settings, expected) in [
        (&no_routes, OWNER_BIND_UNAVAILABLE),
        (&config, OWNER_BIND_HINT),
    ] {
        let reply = owner_call(start(start_args.clone()), settings, &store).await?;
        let result = serde_json::to_value(present(Ok(reply), renderer()?))?;
        assert!(
            result["content"][0]["text"]
                .as_str()
                .is_some_and(|text| text.contains(expected))
        );
    }
    install(&store, &batch).await?;
    let templates = renderer()?;
    for (tool, key, args) in [
        ("pool_join", "join", json!({"expected_revision":1})),
        (
            "pool_notify_owner",
            "notice",
            json!({"expected_revision":2,"body":"persisted backlog"}),
        ),
    ] {
        let call = member_call(&batch, 0, tool, key, args);
        assert!(ok(&private_call(call, &config, &store, templates).await));
    }
    drop(store);

    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    let bind = |pool_id: &str| OwnerRequest {
        tool: BIND_OWNER.into(),
        arguments: json!({"pool_id":pool_id,"harness":"codex","session_id":"session"}),
    };
    assert!(matches!(
        owner_call(bind(&old.pool_id), &config, &store).await,
        Err(Fault::Unauthorized)
    ));
    assert!(matches!(
        owner_call(bind(&batch.pool_id), &config, &store).await?,
        ChatReply::OwnerBound
    ));
    stored(&store, move |store| {
        let (address, text): (String, String) = store.test_db().query_row(
            "SELECT json_extract(data,'$.work.address'),json_extract(data,'$.work.text')
             FROM effects WHERE pool=?1 AND json_extract(data,'$.work.scope')='owner:'||?1",
            [batch.pool_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(address, "test/codex/owner/session");
        assert!(text.contains("persisted backlog"));
        Ok(())
    })
    .await?;
    Ok(())
}

#[path = "chat_recovery_tests.rs"]
mod recovery_tests;

/// Resolves the fixture address and freezes through the production Store path.
fn freeze_backlog_notice(
    store: &mut Store,
    mut effect: crate::domain::Effect,
    ttl_secs: u32,
) -> Result<bridge_sdk::bridge_protocol::PublishParams, Fault> {
    let crate::domain::Work::Deliver { address, .. } = &mut effect.work else {
        return Err(Fault::Internal);
    };
    *address = "test/codex/route/session".into();
    let params = integrations::publication(&effect)?;
    let (_, frozen) =
        store.freeze_notice_publication(&effect.effect_id, "fixture", params, ttl_secs, false)?;
    decode_test_publication(frozen)
}

/// Decodes the frozen wire document for assertions.
fn decode_test_publication(
    value: Value,
) -> Result<bridge_sdk::bridge_protocol::PublishParams, Fault> {
    serde_json::from_value(value).map_err(|_| Fault::Internal)
}

/// Oldest-first digests preserve member attribution, recipient isolation and exact frozen replay.
#[tokio::test]
async fn chat_backlog_digest_orders_and_bounds_publications()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    assert_eq!(config.notice_ttl_secs, 86_400);
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    let (anchor, frozen) = stored(&store, move |store| {
        for (index, body) in ["first\nsecond".to_owned(), "two".into()]
            .into_iter().chain((0..4).map(|n| format!("{n} {}", "λ".repeat(600))))
            .enumerate()
        {
            state::owner_call(store, "pool_post", json!({
                "pool_id": batch.pool_id, "expected_revision": index + 1,
                "request_key": format!("digest-{index}"), "body": body
            }))?;
        }
        let db = store.test_db();
        db.execute(
            "UPDATE events SET data=json_set(data,'$.recorded_at_ms',619000 + id*1000)
             WHERE json_extract(data,'$.kind')='message'",
            [],
        )?;
        let seat = &batch.jobs[0].member_id;
        let author = &batch.jobs[1].member_id;
        let name: String = db.query_row(
            "SELECT json_extract(data,'$.member.name') FROM members WHERE id=?1",
            [author],
            |row| row.get(0),
        )?;
        db.execute(
            "UPDATE events SET data=json_set(data,'$.author',json_object('kind','member','member_id',?1))
             WHERE id=(SELECT min(event) FROM chat_notice_targets)",
            [author],
        )?;

        let mut anchor = None;
        let mut frozen = None;
        let mut seen = Vec::new();
        for _ in 0..3 {
            let due = state::due_notices(store, 8, 0)?;
            assert_eq!(due.len(), 3);
            for effect in due {
                let target: String = store.test_db().query_row(
                    "SELECT member FROM chat_notice_targets WHERE effect=?1",
                    [&effect.effect_id], |row| row.get(0),
                )?;
                let before = crate::observer::now()?;
                let params = freeze_backlog_notice(store, effect.clone(), 121)?;
                let after = crate::observer::now()?;
                assert_eq!(params.kind, "pool.chat-digest");
                assert_eq!(params.mode, bridge_sdk::bridge_protocol::Mode::Auto);
                assert!(!params.urgent);
                assert!((before + 121_000..=after + 121_000).contains(
                    &params.expires_at_ms.ok_or(Fault::Internal)?
                ));
                assert!(params.payload.as_str().len() <= 4096);
                if target == *seat {
                    seen.extend(params.payload.as_str().lines().skip(1).map(str::to_owned));
                    if anchor.is_none() {
                        assert_eq!(params.payload.as_str().lines().next(),
                            Some("Pool chat, 5 messages since 00:10:"));
                        anchor = Some(effect.clone());
                        frozen = Some(params);
                    }
                }
                assert_eq!(
                    state::begin_notice_send(store, &effect.effect_id)?,
                    state::NoticeSend::Publish { replay: false },
                );
                store.settle_effect(&effect.effect_id, "accepted")?;
            }
            if seen.len() >= 6 {
                break;
            }
        }
        assert_eq!(seen.len(), 6);
        assert!(seen[0].ends_with(&format!(" {name} → all: first second")));
        assert!(seen[1].ends_with(" leader → all: two"));
        for (index, line) in seen[2..].iter().enumerate() {
            assert!(line.contains(&format!(" leader → all: {index} λ")));
            assert!(line.ends_with('…'));
        }
        Ok((anchor.ok_or(Fault::Internal)?, frozen.ok_or(Fault::Internal)?))
    }).await?;
    drop(store);
    let mut reopened = Store::open(&config.database_path)?;
    assert_eq!(freeze_backlog_notice(&mut reopened, anchor, 1)?, frozen);
    Ok(())
}

/// Retirement retains pre-end notices and waits through their address backoff before the final notice.
#[tokio::test]
async fn chat_backlog_retirement_keeps_pre_end_notices() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    stored(&store, move |store| {
        let pid = &batch.pool_id;
        let member = &batch.jobs[0].member_id;
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":1,
            "request_key":"before-retire","body":"old"}),
        )?;
        let mut claimed = None;
        for effect in state::due_notices(store, 3, 0)? {
            let target: String = store.test_db().query_row(
                "SELECT member FROM chat_notice_targets WHERE effect=?1",
                [&effect.effect_id],
                |row| row.get(0),
            )?;
            if target == *member {
                freeze_backlog_notice(store, effect.clone(), 86_400)?;
                claimed = Some(effect);
            }
        }
        let claimed = claimed.ok_or(Fault::Internal)?;
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":2,
            "request_key":"unfrozen-before-retire","body":"still queued"}),
        )?;
        state::replace(
            store,
            parse(json!({"pool_id":pid,"expected_revision":3,
            "request_key":"retire","member_id":member,"member":spec("implement")}))?,
        )?;
        assert_eq!(
            state::begin_notice_send(store, &claimed.effect_id)?,
            state::NoticeSend::Publish { replay: false }
        );
        state::owner_call(
            store,
            "pool_post",
            json!({"pool_id":pid,"expected_revision":4,
            "request_key":"after-retire","body":"new"}),
        )?;
        let (ordinary, final_count): (i64, i64) = store.test_db().query_row(
            "SELECT sum(close_notice=0),sum(close_notice=1)
             FROM chat_notice_targets WHERE member=?1",
            [member],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!((ordinary, final_count), (2, 1));
        let (queued, final_id): (String, String) = store.test_db().query_row(
            "SELECT older.effect, final.effect FROM chat_notice_targets older
             JOIN chat_notice_targets final ON final.member=older.member AND final.close_notice=1
             WHERE older.member=?1 AND older.close_notice=0 AND older.send_started=0",
            [member],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        state::defer_notice(store, &queued)?;
        let due = state::due_notices(store, 8, 0)?;
        assert!(
            due.iter()
                .all(|effect| effect.effect_id != queued && effect.effect_id != final_id)
        );
        store.test_db().execute(
            "UPDATE chat_notice_targets SET next_resolve_ms=0 WHERE effect=?1",
            [&queued],
        )?;
        let mut unfrozen_published = false;
        for effect in state::due_notices(store, 8, 0)? {
            assert_ne!(effect.effect_id, final_id);
            let state::Notice::Unresolved { binding, closing } =
                state::notice(store, &effect.effect_id)?
            else {
                continue;
            };
            if !closing && binding.member.member_id == *member {
                let params = freeze_backlog_notice(store, effect.clone(), 121)?;
                assert!(params.payload.as_str().contains("still queued"));
                assert_eq!(
                    state::begin_notice_send(store, &effect.effect_id)?,
                    state::NoticeSend::Publish { replay: false }
                );
                unfrozen_published = true;
            }
        }
        assert!(unfrozen_published);
        let final_effect = state::due_notices(store, 8, 0)?
            .into_iter()
            .find(|effect| effect.effect_id == final_id)
            .ok_or(Fault::Internal)?;
        let params = freeze_backlog_notice(store, final_effect, 121)?;
        assert!(params.urgent);
        assert_eq!(params.expires_at_ms, None);
        assert_eq!(params.kind, "agent_pool");
        Ok(())
    })
    .await?;
    Ok(())
}

/// A proposal interrupts a chat run and must cross the send boundary before later chat.
#[tokio::test]
async fn chat_backlog_proposal_separates_digest_runs() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, _config, store) = fixture()?;
    let batch = reserve(&store, None).await?;
    install(&store, &batch).await?;
    stored(&store, move |store| {
        for (index, body) in ["A", "B", "C", "D"].into_iter().enumerate() {
            state::owner_call(
                store,
                "pool_post",
                json!({
                    "pool_id":batch.pool_id,"expected_revision":index+1,
                    "request_key":body,"body":body
                }),
            )?;
        }
        let member = &batch.jobs[0].member_id;
        let other = &batch.jobs[1].member_id;
        let db = store.test_db();
        db.execute("DELETE FROM chat_notice_targets WHERE member<>?1", [member])?;
        db.execute(
            "UPDATE events SET data=json_set(data,'$.kind','proposal_opened')
            WHERE json_extract(data,'$.body')='B'",
            [],
        )?;
        db.execute(
            "UPDATE events SET data=json_set(data,'$.kind','direct_message','$.recipient',?1,
            '$.author',json_object('kind','member','member_id',?2))
            WHERE json_extract(data,'$.body')='C'",
            [member, other],
        )?;
        db.execute(
            "UPDATE events SET data=json_set(data,'$.audience',json_array(?1,?2))
            WHERE json_extract(data,'$.body')='D'",
            [member, other],
        )?;
        let display = |id: &str| {
            db.query_row(
                "SELECT json_extract(data,'$.member.name') FROM members WHERE id=?1",
                [id],
                |r| r.get::<_, String>(0),
            )
        };
        let (recipient, sender) = (display(member)?, display(other)?);
        for body in ["A", "B", "C"] {
            let due = state::due_notices(store, 8, 0)?;
            assert_eq!(due.len(), 1);
            let effect = due.into_iter().next().ok_or(Fault::Internal)?;
            let params = freeze_backlog_notice(store, effect.clone(), 121)?;
            if body == "C" {
                assert_eq!(params.kind, "pool.chat-digest");
                let lines: Vec<_> = params.payload.as_str().lines().collect();
                assert_eq!(lines.len(), 3);
                assert!(lines[1].ends_with(&format!(" {sender} → {recipient} (direct): C")));
                assert!(lines[2].ends_with(&format!(" leader → {recipient}, {sender}: D")));
            } else {
                assert_eq!(params.kind, "agent_pool");
                assert!(params.payload.as_str().contains(&format!("\"{body}\"")));
            }
            assert_eq!(
                state::begin_notice_send(store, &effect.effect_id)?,
                state::NoticeSend::Publish { replay: false }
            );
            store.settle_effect(&effect.effect_id, "accepted")?;
        }
        assert!(state::due_notices(store, 8, 0)?.is_empty());
        Ok(())
    })
    .await?;
    Ok(())
}

/// Fake receipt time exercises the same store transition used by the resident tick.
#[tokio::test]
async fn chat_stall_is_durable_and_rearms_after_activity() -> Result<(), Box<dyn std::error::Error>>
{
    let (_root, config, shared) = fixture()?;
    assert_eq!(config.stall_threshold_secs, 1200);
    let batch = reserve(&shared, Some("test/codex/route/owner")).await?;
    install(&shared, &batch).await?;
    let pid = batch.pool_id;
    let member = batch.jobs[0].member_id.clone();
    let mut store = shared.lock().map_err(|_| Fault::Internal)?;
    let (pool, _) = crate::store::pool(store.test_db(), &pid)?;
    let member = Author::Member(member);
    let threshold = u64::from(config.stall_threshold_secs) * 1000;

    crate::store::append_event(
        store.test_db(),
        &pool,
        "message",
        member.clone(),
        "This predates the last leader message".into(),
        None,
    )?;
    // Even an old leader message suppresses a notice.
    let leader = crate::store::append_event(
        store.test_db(),
        &pool,
        "message",
        Author::Leader,
        "Last leader turn".into(),
        None,
    )?;
    assert!(state::next_stall(&store, "")?.1.is_none());
    let question = crate::store::append_event(
        store.test_db(),
        &pool,
        "message",
        member,
        "Which option should we use?".into(),
        None,
    )?;
    let base = question.recorded_at_ms.ok_or(Fault::Internal)?;
    assert!(leader.event_id < question.event_id);
    stall_sample(
        &mut store,
        vec![1; 3],
        true,
        base + threshold - 1,
        threshold,
    )?;
    assert!(stall_notices(&mut store)?.is_empty());
    stall_sample(&mut store, vec![1; 3], false, base + threshold, threshold)?;
    assert!(stall_notices(&mut store)?.is_empty());

    let idle = base + threshold + 1;
    stall_sample(&mut store, vec![1; 3], true, idle, threshold)?;
    stall_sample(&mut store, vec![1; 3], true, idle + threshold, threshold)?;
    let notices = stall_notices(&mut store)?;
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains(&format!("Mixed profiles ({pid})")));
    assert!(notices[0].contains("idle for 0 seconds"));
    assert!(notices[0].contains("Which option should we use?"));
    assert!(!notices[0].contains("predates"));

    // Open the same SQLite database again and keep sampling the same idle lineage.
    drop(store);
    drop(shared);
    let mut store = Store::open(&config.database_path)?;
    stall_sample(
        &mut store,
        vec![1; 3],
        true,
        idle + 2 * threshold,
        threshold,
    )?;
    assert_eq!(stall_notices(&mut store)?, notices);

    // A member's new execution re-arms the pool even without a new chat message.
    let resumed = idle + 3 * threshold;
    stall_sample(&mut store, vec![2, 1, 1], false, resumed, threshold)?;
    assert_eq!(stall_notices(&mut store)?, notices);
    stall_sample(&mut store, vec![2, 1, 1], true, resumed + 1, threshold)?;
    assert_eq!(stall_notices(&mut store)?.len(), 2);

    store.test_db().execute(
        "UPDATE chat_pools SET owner_address=NULL WHERE pool=?1",
        [&pid],
    )?;
    assert!(state::next_stall(&store, "")?.0.is_empty());
    Ok(())
}

/// Applies a sampled roster at a fake wall clock instant.
fn stall_sample(
    store: &mut Store,
    sequences: Vec<u64>,
    idle: bool,
    now: u64,
    threshold: u64,
) -> Result<(), Fault> {
    let candidate = state::next_stall(store, "")?.1.ok_or(Fault::Internal)?;
    state::record_stall(store, candidate, sequences, idle, None, now, threshold)
}

/// Reads the owner outbox and checks that every automatic delivery has a service event.
fn stall_notices(store: &mut Store) -> Result<Vec<String>, Fault> {
    let mut statement = store.test_db().prepare(
        "SELECT json_extract(f.data,'$.work.text') FROM effects f JOIN events e
         ON f.pool=e.pool AND json_extract(f.data,'$.work.text')
            LIKE 'Pool '||e.pool||' event '||e.id||' (owner_message).%'
         WHERE json_extract(e.data,'$.kind')='owner_message'
         AND json_extract(e.data,'$.author.kind')='service'
         AND json_extract(f.data,'$.work.scope')='owner:'||e.pool ORDER BY e.id",
    )?;
    Ok(statement
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?)
}

/// Cooldowns suppress repeated reads of a single chat without delaying other chats in a rotation.
#[test]
fn stall_cooldown_does_not_delay_long_rotation() {
    let mut schedule = StallSchedule::default();
    let start = Instant::now();
    let spacing = Duration::from_secs(30);
    assert!(schedule.sample_due("single", start, spacing));
    for seconds in [5, 10, 15, 20, 25] {
        assert!(!schedule.sample_due("single", start + Duration::from_secs(seconds), spacing));
    }
    assert!(schedule.sample_due("single", start + spacing, spacing));

    let chats: Vec<_> = (0..20).map(|id| format!("pool-{id}")).collect();
    let mut schedule = StallSchedule::default();
    for cycle in 0..2 {
        // Include the existing cursor reset tick between complete rotations.
        for (index, chat) in chats.iter().enumerate() {
            let tick = cycle * (chats.len() + 1) + index;
            assert!(schedule.sample_due(
                chat,
                start + Duration::from_secs(5 * tick as u64),
                spacing
            ));
            assert!(schedule.sampled.len() <= 6);
        }
    }
}

/// A stalled read cancels on shutdown; SQLite failures are reported to the resident supervisor.
#[tokio::test]
async fn stall_monitor_stops_during_read_and_surfaces_store_fault()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let batch = reserve(&store, Some("test/codex/route/owner")).await?;
    install(&store, &batch).await?;
    let pool_id = batch.pool_id.clone();
    let member = Author::Member(batch.jobs[0].member_id.clone());
    stored(&store, move |store| {
        let db = store.test_db();
        let (pool, _) = crate::store::pool(db, &pool_id)?;
        crate::store::append_event(
            db,
            &pool,
            "message",
            member,
            "Pending question".into(),
            None,
        )?;
        Ok(())
    })
    .await?;
    let socket = config.run_socket.as_ref().ok_or("Run socket")?;
    let run = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let request_stop = async {
        let (mut stream, _) = run.accept().await?;
        let _: Value = serde_json::from_slice(&integrations::read_frame(&mut stream).await?)?;
        stop.send(true)?;
        // Keep the connection open with no reply until the monitor cancels its read.
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (observed, stopping) = tokio::time::timeout(Duration::from_millis(1500), async {
        tokio::join!(
            monitor_stalls(config.clone(), store.clone(), stopped),
            request_stop
        )
    })
    .await?;
    observed?;
    stopping?;
    stored(&store, |store| {
        assert!(stall_notices(store)?.is_empty());
        store.test_db().execute("UPDATE pools SET data='{'", [])?;
        Ok(())
    })
    .await?;
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    assert!(matches!(
        monitor_stalls(config, store, stopped).await,
        Err(Fault::Internal)
    ));
    Ok(())
}

/// Samples a full roster without native communication lookups and sees a resumed execution.
#[tokio::test]
async fn chat_stall_requires_terminal_run_status_for_every_member()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let mut args = input(Some("test/codex/route/owner"));
    args["members"] = json!(vec![spec("implement"); crate::domain::MAX_MEMBERS]);
    let batch = stored(&store, move |store| state::start(store, parse(args)?, 1002)).await?;
    install(&store, &batch).await?;
    let roster = stored(&store, move |store| {
        crate::store::bindings(store.test_db(), &batch.pool_id)
    })
    .await?;
    let resumed_agent = agent(1);
    let resumed_seat = roster
        .iter()
        .position(|seat| seat.run_id.as_deref() == Some(&resumed_agent))
        .ok_or("resumed seat")?;
    assert_eq!(roster.len(), 20);
    let path = config.run_socket.as_ref().ok_or("Run socket")?;
    let run = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

    for (status, sequence) in [("running", 1), ("succeeded", 2)] {
        let reply = async {
            let (mut identity_requests, mut activity_requests) = (0, 0);
            for _ in 0..roster.len() + 2 {
                let (mut stream, _) = run.accept().await.map_err(|_| Fault::Unavailable)?;
                let request: Value =
                    serde_json::from_slice(&integrations::read_frame(&mut stream).await?)
                        .map_err(|_| Fault::Internal)?;
                let result = match request["method"].as_str() {
                    Some("capabilities") => {
                        identity_requests += 1;
                        json!({"schema_version":1,"product":"agent-run","store_id":RUN_STORE})
                    }
                    Some("list_agents") => {
                        activity_requests += 1;
                        assert_eq!(request["params"]["limit"], 1);
                        let id = &request["params"]["agent_id"];
                        let (status, sequence) = if *id == resumed_agent {
                            (status, sequence)
                        } else {
                            ("succeeded", 1)
                        };
                        json!({"items":[{"agent_id":id,"sequence":sequence,"status":status,"finished_at":100.5}]})
                    }
                    _ => return Err(Fault::Invalid),
                };
                write(
                    &mut stream,
                    &json!({"jsonrpc":"2.0","id":request["id"],"result":result}),
                )
                .await?;
            }
            Ok::<_, Fault>((identity_requests, activity_requests))
        };
        let started = std::time::Instant::now();
        let (activity, replied) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(stall_activity(&config, &roster), reply)
        })
        .await?;
        let (identity_requests, activity_requests) = replied?;
        assert_eq!((identity_requests, activity_requests), (2, 20));
        eprintln!(
            "sampled 20 seats in {} ms with {identity_requests} identity and {activity_requests} activity reads",
            started.elapsed().as_millis(),
        );
        let mut sequences = vec![1; 20];
        sequences[resumed_seat] = sequence;
        assert_eq!(
            activity,
            Some((sequences, status == "succeeded", Some(100_500)))
        );
    }
    Ok(())
}

#[path = "chat_add_members_tests.rs"]
mod add_members;
