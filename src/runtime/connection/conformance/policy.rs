//! Actual local descriptors and parser queues establish safety scheduling.
use super::*;

#[test]
fn queued_owner_policy_runs_before_an_earlier_agent_read_without_retiring_the_agent() {
    let s = Scratch::new();
    let profile = crate::contextual::Profile::Chipnet;
    let mut rt = fixture_runtime(&s, profile, true);
    unlock(&mut rt, &s, profile);
    let mut agent = authenticated(&mut rt, &s, AuthRole::Integration, true);
    let mut owner = authenticated(&mut rt, &s, AuthRole::Owner, true);
    let (wallet, _) = scope();
    let before = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    agent.request("list_accounts", &format!("{{\"wallet_id\":\"{wallet}\"}}"));
    owner.request("set_payment_policy", &format!("{{\"wallet_id\":\"{wallet}\",\"request_key\":\"{}\",\"expected_policy_revision\":\"1\",\"policy\":\"approvalRequired\"}}", "ed".repeat(32)));
    let deadline = Instant::now() + Duration::from_secs(3);
    for slot in [2, 0] {
        while !rt.connections[slot].as_ref().unwrap().has_command() {
            rt.connections[slot]
                .as_mut()
                .unwrap()
                .poll_input(&mut rt.authority)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "owned parsed policy did not queue"
            );
        }
    }
    assert_eq!(sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()), before);
    assert!(rt.connections[0].as_ref().unwrap().is_safety());
    assert!(!rt.connections[2].as_ref().unwrap().is_safety());
    assert_eq!(owner.receive(&mut rt), b"{\"version\":1,\"id\":\"r\",\"result\":{\"target_id\":null,\"resulting_revision\":\"2\"}}");
    let observed = operation(&agent.receive(&mut rt));
    let accounts = array(field(&observed, "accounts"));
    assert_eq!(accounts.len(), 1);
    assert_eq!(text(&accounts[0], "policy"), "approvalRequired");
    assert!(rt.connections[2].is_some());
    let committed = sha256(&fs::read(s.path("w/wallet.oliv")).unwrap());
    // A well-formed intention queues independently of the endpoint role;
    // dispatch must deny the integration without safety priority or an effect.
    agent.request("set_payment_policy", &format!("{{\"wallet_id\":\"{wallet}\",\"request_key\":\"{}\",\"expected_policy_revision\":\"2\",\"policy\":\"autonomous\"}}", "ee".repeat(32)));
    let deadline = Instant::now() + Duration::from_secs(3);
    while !rt.connections[2].as_ref().unwrap().has_command() {
        rt.connections[2]
            .as_mut()
            .unwrap()
            .poll_input(&mut rt.authority)
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "owned integration policy did not queue"
        );
    }
    assert!(!rt.connections[2].as_ref().unwrap().is_safety());
    let denied = agent.receive(&mut rt);
    assert_eq!(
        text(field(&reply_value(&denied), "error"), "code"),
        "unavailable"
    );
    assert_eq!(
        sha256(&fs::read(s.path("w/wallet.oliv")).unwrap()),
        committed
    );
    owner.request("shutdown", "{}");
    assert_eq!(owner.receive(&mut rt), expected_status(profile, "stopping"));
    owner.expect_closed(&mut rt);
}
