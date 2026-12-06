//! Exercises add-members through the owner dispatcher, Run socket and member relay.
use super::*;

fn add_args(pool_id: &str, key: &str, revision: u64, members: Value) -> Value {
    json!({"pool_id":pool_id,"request_key":key,"expected_revision":revision,"members":members})
}

fn add_request(arguments: Value) -> OwnerRequest {
    OwnerRequest {
        tool: "pool_add_members".into(),
        arguments,
    }
}

/// Confirms local validation, atomic rollback, retirement on refusal and historical reopen.
#[tokio::test]
async fn add_members_first_execution_and_replay() -> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let owner = "fixture/codex/thread/leader";
    let original = reserve(&store, Some(owner)).await?;
    let add = |args| owner_call(add_request(args), &config, &store);
    let args = |key, rev, members| add_args(&original.pool_id, key, rev, members);
    assert_eq!(
        add(args("busy", 1, json!([spec("review")]))).await.err(),
        Some(Fault::Conflict)
    );
    install(&store, &original).await?;
    for (members, rev, fault) in [
        (json!([spec("review")]), 2, Fault::Stale),
        (json!([spec("review")]), 0, Fault::Invalid),
        (json!([]), 1, Fault::Invalid),
        (json!(vec![spec("review"); 21]), 1, Fault::Invalid),
        (json!(vec![spec("review"); 18]), 1, Fault::Conflict),
        (
            json!([spec("review"), {"assignment":"bad","spec":{"provider":"fixture"}}]),
            1,
            Fault::Invalid,
        ),
        (
            json!([spec("review"), spec("research")]),
            1,
            Fault::ChatResearchProfile,
        ),
    ] {
        assert_eq!(add(args("invalid", rev, members)).await.err(), Some(fault));
    }
    let intent = args("add", 1, json!(vec![spec("review"); 17]));
    let ChatReply::Launch {
        revision, seats, ..
    } = add(intent.clone()).await?
    else {
        return Err("launch".into());
    };
    assert_eq!(revision, 2);
    assert_eq!(seats.len(), 17);
    let ids = seats.iter().map(|seat| seat.id.clone()).collect::<Vec<_>>();
    let batch_id = stored(&store, move |store| {
        let batch = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        state::settle_batch(store, &batch.id, "refused")?;
        let notices: i64 = store.test_db().query_row(
            "SELECT count(*) FROM effects WHERE pool=?1 AND instr(data,?2)>0
             AND instr(data,'seats_add_refused')>0",
            rusqlite::params![batch.pool_id, owner],
            |r| r.get(0),
        )?;
        assert_eq!(notices, 1);
        Ok(batch.id)
    })
    .await?;
    assert_eq!(
        add(args("add", 3, json!([spec("implement")]))).await.err(),
        Some(Fault::Conflict)
    );
    let replace = OwnerRequest {
        tool: "pool_replace".into(),
        arguments: json!({"pool_id":original.pool_id,"request_key":"add","expected_revision":3,
            "member_id":original.jobs[0].member_id,"member":spec("review")}),
    };
    assert_eq!(
        owner_call(replace, &config, &store).await.err(),
        Some(Fault::Conflict)
    );
    drop(store);
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    let ChatReply::Launch {
        state,
        seats,
        revision,
        ..
    } = owner_call(add_request(intent), &config, &store).await?
    else {
        return Err("replay".into());
    };
    assert_eq!(state, "refused");
    assert_eq!(revision, 3);
    assert_eq!(
        seats.iter().map(|seat| &seat.id).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
    assert!(seats.iter().all(|seat| !seat.current));
    stored(&store, move |store| {
        state::settle_batch(store, &batch_id, "refused")
    })
    .await?;
    let corrected = args("corrected", 3, json!(vec![spec("implement"); 17]));
    let ChatReply::Launch {
        revision, seats, ..
    } = owner_call(add_request(corrected.clone()), &config, &store).await?
    else {
        return Err("corrected launch".into());
    };
    assert_eq!(revision, 4);
    assert_eq!(seats.len(), 17);
    owner_call(
        OwnerRequest { tool: "pool_close".into(), arguments: json!({"pool_id":original.pool_id,"request_key":"close","expected_revision":4}) },
        &config,
        &store,
    ).await?;
    assert_eq!(
        owner_call(
            add_request(args("late", 5, json!([spec("review")]))),
            &config,
            &store
        )
        .await
        .err(),
        Some(Fault::Closed)
    );
    let ChatReply::Launch { state, seats, .. } =
        owner_call(add_request(corrected), &config, &store).await?
    else {
        return Err("closed replay".into());
    };
    assert_eq!(state, "not_launched");
    assert!(seats.iter().all(|seat| !seat.current));
    Ok(())
}

/// Drives a lost Run acknowledgement and checks exact replay, onboarding, history and voting.
#[tokio::test]
async fn add_members_onboards_without_changing_open_vote() -> Result<(), Box<dyn std::error::Error>>
{
    let (_root, config, store) = fixture()?;
    let owner = "fixture/codex/thread/leader";
    let original = reserve(&store, None).await?;
    install(&store, &original).await?;
    let templates = renderer()?;
    let call = |value| private_call(value, &config, &store, templates);
    for index in 0..3 {
        assert!(ok(&call(member_call(
            &original,
            index,
            "pool_join",
            "join",
            json!({"expected_revision":index+1})
        ))
        .await));
    }
    let proposal = call(member_call(
        &original,
        0,
        "pool_propose",
        "propose",
        json!({"expected_revision":4,"result":"agreed result","criteria":"verified"}),
    ))
    .await;
    assert!(ok(&proposal), "{proposal}");
    let pool_id = original.pool_id.clone();
    let overview = || OwnerRequest {
        tool: "pool_get".into(),
        arguments: json!({"pool_id":pool_id}),
    };
    let ChatReply::Overview(before) = owner_call(overview(), &config, &store).await? else {
        return Err("overview".into());
    };
    let frozen = before.proposal.ok_or("open proposal")?;
    let mut newcomer = spec("review");
    newcomer["spec"]["task"] = json!("review the result");
    newcomer["spec"]["effort"] = json!("high");
    let request = add_args(
        &pool_id,
        "new-seats",
        5,
        json!([newcomer, spec("implement")]),
    );
    let member_denied = call(member_call(
        &original,
        0,
        "pool_add_members",
        "forbidden",
        request.clone(),
    ))
    .await;
    assert_eq!(member_denied["error"]["code"], -32602);
    // Exercise the same owner connection dispatcher and render path used by stdio.
    let (server, mut client) = UnixStream::pair()?;
    let owner_side = tokio::spawn(owner_connection(
        server,
        config.clone(),
        store.clone(),
        templates,
    ));
    write(&mut client, &add_request(request.clone())).await?;
    let result: Value = serde_json::from_slice(&integrations::read_frame(&mut client).await?)?;
    assert_eq!(result["isError"], false);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .ok_or("text")?
            .contains("admission=pending")
    );
    owner_side.await??;

    let added = stored(&store, |store| {
        state::next_batch(store, "")?.ok_or(Fault::Internal)
    })
    .await?;
    assert_eq!(added.jobs[0].spec["effort"], "high");
    let socket = config.run_socket.as_ref().ok_or("fixture Run socket")?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let expected_key = added.id.clone();
    let expected_seats = added
        .jobs
        .iter()
        .map(|job| job.member_id.clone())
        .collect::<Vec<_>>();
    let mock = tokio::spawn(async move {
        let mut frozen = Value::Null;
        for method in ["capabilities", "start_batch", "start_batch"] {
            let (mut stream, _) = listener.accept().await?;
            let request: Value =
                serde_json::from_slice(&integrations::read_frame(&mut stream).await?)?;
            assert_eq!(request["method"], method);
            let result = if method == "capabilities" {
                json!({"schema_version":1,"product":"agent-run","store_id":RUN_STORE})
            } else if frozen.is_null() {
                frozen = request["params"].clone();
                assert_eq!(frozen["request_id"], expected_key);
                for (index, seat) in expected_seats.iter().enumerate() {
                    let spec = &frozen["jobs"][index];
                    assert_eq!(spec["pool_chat"]["seat_id"], *seat);
                    assert!(
                        spec["task"]
                            .as_str()
                            .ok_or("task")?
                            .contains("then pool_join")
                    );
                }
                assert!(
                    frozen["jobs"][0]["task"]
                        .as_str()
                        .ok_or("task")?
                        .starts_with("review the result")
                );
                continue;
            } else {
                assert_eq!(request["params"], frozen);
                let jobs = (0..2).map(|index| json!({"index":index,"agent_id":agent(3+index),"sequence":1,"execution_ref":execution(3+index)})).collect::<Vec<_>>();
                json!({"replayed":true,"receipt":{"version":1,"store_id":RUN_STORE,
                    "request_id":expected_key,"jobs":jobs}})
            };
            write(
                &mut stream,
                &json!({"jsonrpc":"2.0","id":request["id"],"result":result}),
            )
            .await?;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    let mut cursor = String::new();
    reconcile(&config, &store, &mut cursor).await?;
    let ChatReply::Launch { state, .. } =
        owner_call(add_request(request.clone()), &config, &store).await?
    else {
        return Err("pending replay".into());
    };
    assert_eq!(state, "pending");
    reconcile(&config, &store, &mut cursor).await?;
    mock.await?.map_err(|error| error.to_string())?;
    let ChatReply::Launch {
        state,
        seats,
        revision,
        ..
    } = owner_call(add_request(request), &config, &store).await?
    else {
        return Err("admitted replay".into());
    };
    assert_eq!(revision, 6);
    assert_eq!(state, "admitted");
    assert_eq!(seats[0].agent_id.as_deref(), Some(agent(3).as_str()));
    assert_eq!(seats[0].name, agent_mcp_names::name(&agent(3)));

    let bound_pool = pool_id.clone();
    stored(&store, move |store| {
        state::bind_owner(store, &bound_pool, 1002, owner)
    })
    .await?;
    let new_call = |index, tool, key, args| {
        let mut value = member_call(&added, index, tool, key, args);
        value["params"]["agent_id"] = json!(agent(3 + index));
        value
    };
    assert!(ok(&call(new_call(
        0,
        "pool_join",
        "joined",
        json!({"expected_revision":6})
    ))
    .await));
    assert!(ok(&call(new_call(
        1,
        "pool_join",
        "joined",
        json!({"expected_revision":7})
    ))
    .await));
    let vote = |rev| json!({"expected_revision":rev,"proposal_id":frozen.id,"roster_key":frozen.roster_key,"choice":"ready","evidence":"verified"});
    for rev in [5, 8] {
        let refused_vote = call(new_call(0, "pool_vote", "ineligible", vote(rev))).await;
        assert!(!ok(&refused_vote));
        assert!(reply_text(&refused_vote).contains("ERROR not_in_electorate"));
    }
    let view = call(new_call(
        0,
        "pool_get",
        "proposal-view",
        json!({"section":"proposal"}),
    ))
    .await;
    assert!(ok(&view), "{view}");
    assert!(reply_text(&view).contains("outside this proposal's frozen electorate"));
    assert!(reply_text(&view).contains("agreed result"));
    let ChatReply::Overview(after) = owner_call(overview(), &config, &store).await? else {
        return Err("overview after joins".into());
    };
    assert_eq!(after.seat_count, 5);
    assert_eq!(after.roster[3].seat_id, added.jobs[0].member_id);
    assert!(after.roster[3].joined);
    assert_eq!(after.ready, 1);
    let updated = after.proposal.ok_or("proposal after joins")?;
    assert_eq!(updated.id, frozen.id);
    assert_eq!(updated.roster_key, frozen.roster_key);
    assert_eq!(updated.state, crate::domain::ProposalState::Open);
    let (pid, seat, display_name) = (
        pool_id.clone(),
        added.jobs[0].member_id.clone(),
        seats[0].name.clone(),
    );
    let after_event = stored(&store, move |store| {
        let id = store.test_db().query_row(
            "SELECT id FROM events WHERE pool=?1 AND json_extract(data,'$.kind')='seats_add_requested'", [&pid], |row| row.get::<_, i64>(0),
        )?;
        let ChatReply::History { events, .. } = state::get(store.test_db(),
            parse(json!({"pool_id":pid,"section":"history","after":id.to_string()}))?, Some(&seat))? else {
            return Err(Fault::Internal);
        };
        assert_eq!(events.iter().filter(|event| event.kind == "seat_joined").count(), 2);
        assert!(events[0].body.contains(&format!("{display_name}\" joined as \"review")));
        let queued: i64 = store.test_db().query_row(
            "SELECT COUNT(*) FROM effects WHERE pool=?1 AND instr(data,'seat_joined')>0 AND instr(data,?2)>0",
            rusqlite::params![pid,owner], |row| row.get(0),
        )?;
        assert_eq!(queued, 2);
        let peers: i64 = store.test_db().query_row(
            "SELECT count(*) FROM chat_notice_targets n JOIN events e ON e.id=n.event
             JOIN effects f ON f.id=n.effect WHERE e.pool=?1
             AND json_extract(e.data,'$.kind')='seat_joined' AND instr(f.data,'assignment')>0",
            [&pid], |row| row.get(0),
        )?;
        assert_eq!(peers, 7);
        Ok(id.to_string())
    }).await?;
    let old_history = call(member_call(
        &original,
        0,
        "pool_get",
        "new-history",
        json!({"section":"history","after":after_event}),
    ))
    .await;
    assert!(
        reply_text(&old_history).contains("seat_joined"),
        "{old_history}"
    );
    let late = add_args(&pool_id, "late-batch", 8, json!([spec("review")]));
    owner_call(add_request(late.clone()), &config, &store).await?;
    let late_batch = stored(&store, |store| {
        let batch = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        state::fence(store, &batch.id, RUN_STORE)
    })
    .await?;
    assert!(!late_batch.closed);
    for (index, rev) in [(1, 9), (2, 10)] {
        let response = call(member_call(
            &original,
            index,
            "pool_vote",
            "ready",
            vote(rev),
        ))
        .await;
        assert!(ok(&response), "{response}");
    }
    let ChatReply::Agreement(record) = owner_call(
        OwnerRequest {
            tool: "pool_completion_get".into(),
            arguments: json!({"pool_id":pool_id}),
        },
        &config,
        &store,
    )
    .await?
    else {
        return Err("agreement".into());
    };
    assert_eq!(record.ballots.len(), 3);
    assert_eq!(record.roster_key, frozen.roster_key);
    assert_eq!(
        owner_call(
            add_request(add_args(
                &pool_id,
                "after-completion",
                11,
                json!([spec("review")])
            )),
            &config,
            &store
        )
        .await
        .err(),
        Some(Fault::Completed)
    );
    stored(&store, move |store| {
        let batch = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        assert!(batch.closed);
        assert_eq!(batch.id, late_batch.id);
        state::admitted(
            store,
            &batch,
            vec![integrations::BatchAdmission {
                agent_id: agent(5),
                sequence: 1,
                execution_ref: execution(5),
                pin_id: None,
                release_token: None,
            }],
        )?;
        let notices: i64 = store.test_db().query_row(
            "SELECT count(*) FROM chat_notice_targets WHERE member=?1 AND event=?2",
            rusqlite::params![batch.jobs[0].member_id, record.event_id],
            |row| row.get(0),
        )?;
        assert_eq!(notices, 1);
        Ok(())
    })
    .await?;
    let ChatReply::Launch { state, seats, .. } =
        owner_call(add_request(late), &config, &store).await?
    else {
        return Err("late replay".into());
    };
    assert_eq!(state, "admitted");
    assert_eq!(seats[0].agent_id, Some(agent(5)));
    assert!(!seats[0].joined);
    Ok(())
}

/// Deadline retirement frees the batch and proposal fences, including through a v24 reopen.
#[tokio::test]
async fn add_members_expires_admission_and_unjoined_seats() -> Result<(), Box<dyn std::error::Error>>
{
    let (_root, mut config, store) = fixture()?;
    let owner = "fixture/codex/thread/leader";
    let original = reserve(&store, Some(owner)).await?;
    install(&store, &original).await?;
    config.run_socket = None;
    for index in 0..3 {
        let reply = private_call(
            member_call(
                &original,
                index,
                "pool_join",
                "join",
                json!({"expected_revision":index+1}),
            ),
            &config,
            &store,
            renderer()?,
        )
        .await;
        assert!(ok(&reply), "{reply}");
    }
    let pool_id = original.pool_id.clone();
    let pending = add_args(&pool_id, "stuck", 4, json!([spec("review")]));
    owner_call(add_request(pending.clone()), &config, &store).await?;
    let pid = pool_id.clone();
    stored(&store, move |store| {
        let ChatReply::Overview(view) =
            state::owner_call(store, "pool_get", json!({"pool_id":pid}))?
        else {
            return Err(Fault::Internal);
        };
        assert_eq!(
            view.latest_admission.as_deref(),
            Some("pending add-members admission")
        );
        let batch = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        state::fence(store, &batch.id, RUN_STORE)?;
        store
            .test_db()
            .execute_batch("DROP TABLE chat_add_deadlines; PRAGMA user_version=24;")?;
        Ok(())
    })
    .await?;
    drop(store);
    let store = Arc::new(Mutex::new(Store::open(&config.database_path)?));
    stored(&store, |store| {
        let batch = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        assert!(batch.admission_deadline_ms.ok_or(Fault::Internal)? > state::receipt_clock()?);
        assert_eq!(
            store
                .test_db()
                .execute("UPDATE chat_add_deadlines SET expires_ms=0", [])?,
            1
        );
        Ok(())
    })
    .await?;
    reconcile(&config, &store, &mut String::new()).await?;
    let ChatReply::Launch {
        revision,
        state,
        seats,
        ..
    } = owner_call(add_request(pending), &config, &store).await?
    else {
        return Err("expired launch".into());
    };
    assert_eq!(revision, 6);
    assert_eq!(state, "admission_expired");
    assert!(!seats[0].current);
    let admitted = add_args(
        &pool_id,
        "some-join",
        6,
        json!([spec("review"), spec("implement")]),
    );
    owner_call(add_request(admitted), &config, &store).await?;
    let batch = stored(&store, |store| {
        state::next_batch(store, "")?.ok_or(Fault::Internal)
    })
    .await?;
    install(&store, &batch).await?;
    let join = |index, key, revision| {
        member_call(
            &batch,
            index,
            "pool_join",
            key,
            json!({"expected_revision":revision}),
        )
    };
    assert!(ok(&private_call(
        join(1, "join-second", 7),
        &config,
        &store,
        renderer()?
    )
    .await));
    stored(&store, |store| {
        assert_eq!(
            store
                .test_db()
                .execute("UPDATE chat_add_deadlines SET expires_ms=0", [])?,
            1
        );
        Ok(())
    })
    .await?;
    let too_late = private_call(join(0, "late", 8), &config, &store, renderer()?).await;
    assert!(reply_text(&too_late).contains("ERROR join_deadline_elapsed"));
    reconcile(&config, &store, &mut String::new()).await?;
    let pid = pool_id.clone();
    let retired_id = batch.jobs[0].member_id.clone();
    stored(&store, move |store| {
        let db = store.test_db();
        let owners: i64 = db.query_row(
            "SELECT count(*) FROM effects WHERE pool=?1 AND instr(data,?2)>0
             AND (instr(data,'seats_join_expired')>0 OR instr(data,'seats_add_expired')>0)",
            rusqlite::params![pid, owner],
            |r| r.get(0),
        )?;
        assert_eq!(owners, 2);
        let final_notices: i64 = db.query_row(
            "SELECT count(*) FROM chat_notice_targets WHERE member=?1 AND close_notice=1",
            [&retired_id],
            |r| r.get(0),
        )?;
        assert_eq!(final_notices, 1);
        Ok(())
    })
    .await?;
    let proposal = private_call(
        member_call(
            &original,
            0,
            "pool_propose",
            "unblocked",
            json!({"expected_revision":9,"result":"ready","criteria":"verified"}),
        ),
        &config,
        &store,
        renderer()?,
    )
    .await;
    assert!(ok(&proposal), "{proposal}");

    let after_gap = add_args(&pool_id, "append-after-gap", 10, json!([spec("review")]));
    let ChatReply::Launch { seats, .. } =
        owner_call(add_request(after_gap), &config, &store).await?
    else {
        return Err("append after gap".into());
    };
    let ChatReply::Overview(view) = owner_call(
        OwnerRequest {
            tool: "pool_get".into(),
            arguments: json!({"pool_id":pool_id}),
        },
        &config,
        &store,
    )
    .await?
    else {
        return Err("overview after gap".into());
    };
    assert_eq!(view.seat_count, 5);
    assert_eq!(view.roster[3].seat_id, batch.jobs[1].member_id);
    assert_eq!(view.roster[4].seat_id, seats[0].id);
    Ok(())
}

/// Late owner binding replays all membership events alongside the bounded ordinary backlog.
#[tokio::test]
async fn add_members_owner_backlog_keeps_all_membership_notices()
-> Result<(), Box<dyn std::error::Error>> {
    let (_root, config, store) = fixture()?;
    let original = reserve(&store, None).await?;
    install(&store, &original).await?;
    let owner = "fixture/codex/thread/leader";
    let pid = original.pool_id.clone();
    let request = add_args(&pid, "bad-run-model", 1, json!([spec("review")]));
    owner_call(add_request(request), &config, &store).await?;
    stored(&store, move |store| {
        let batch = state::next_batch(store, "")?.ok_or(Fault::Internal)?;
        state::settle_batch(store, &batch.id, "refused")?;
        for kind in ["seat_joined", "owner_message"] {
            for _ in 0..22 {
                store.test_db().execute(
                    "INSERT INTO events(pool,data) SELECT pool,json_set(data,'$.kind',?2) FROM events
                     WHERE pool=?1 AND json_extract(data,'$.kind')='seats_add_refused' LIMIT 1",
                    rusqlite::params![pid,kind],
                )?;
            }
        }
        state::bind_owner(store, &pid, 1002, owner)?;
        state::bind_owner(store, &pid, 1002, owner)?;
        for (kind, expected) in [("seat_joined",22),("seats_add_refused",1),("owner_message",20)] {
            let count: i64 = store.test_db().query_row(
                "SELECT count(*) FROM effects WHERE pool=?1 AND instr(data,?2)>0 AND instr(data,?3)>0",
                rusqlite::params![pid,kind,owner], |r| r.get(0),
            )?;
            assert_eq!(count, expected, "{kind}");
        }
        Ok(())
    }).await?;
    Ok(())
}
