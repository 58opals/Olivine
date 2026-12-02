use super::{B, B2, FLOOR, FORK_SCRIPT, LOSING_TIP, WINNING_TIP, support};
use olivine::{
    contextual::{Profile, checkpoint_context},
    watch_only::{Monitor, MonitorStatus},
};
use std::{net::SocketAddr, thread};
use support::{Block, Fixture, Plan, scripted_peer};

#[test]
fn monitor_reopens_last_verified_activity_during_an_interrupted_reorganization() {
    let fixture = Fixture::new();
    let store = fixture.create_store_directory();
    let spool = store.with_file_name("spool");
    let profile = Profile::Chipnet;
    let context = checkpoint_context(profile).unwrap();
    let watched = hex_bytes(FORK_SCRIPT);
    let scripts: Vec<_> = (0..131_071u32)
        .map(|index| {
            let mut script = [0; 25];
            script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
            script[19..23].copy_from_slice(&index.to_be_bytes());
            script[23..].copy_from_slice(&[0x88, 0xac]);
            script
        })
        .chain([watched])
        .collect();
    let checkpoint = Block::new(FLOOR, include_str!("../fixtures/chipnet-325627.block.hex"));
    let shared = Block::new(
        FLOOR + 1,
        include_str!("../fixtures/chipnet-325628.block.hex"),
    );
    let losing = Block::new(
        FLOOR + 2,
        include_str!("../fixtures/chipnet-325629-a.block.hex"),
    );
    let winning = Block::new(
        FLOOR + 2,
        include_str!("../fixtures/chipnet-325629-b.block.hex"),
    );
    let extension = Block::new(
        FLOOR + 3,
        include_str!("../fixtures/chipnet-325630-b2.block.hex"),
    );
    let earlier = [&checkpoint, &shared, &losing];
    let later = [&checkpoint, &shared, &winning, &extension];
    let plans = [
        Plan::complete(&earlier),
        Plan::interrupted(&later, FLOOR + 3),
        Plan::complete(&later),
    ];
    let open = |peer: SocketAddr, create, scripts| {
        Monitor::open(
            profile,
            peer,
            &context,
            spool.clone(),
            store.clone(),
            create,
            scripts,
        )
    };

    thread::scope(|scope| {
        let (peer, server) = scripted_peer(scope, &plans);
        let mut monitor = open(peer, true, scripts.clone()).unwrap();
        assert!(monitor.last_verified().is_none());

        let result = monitor.refresh();
        assert_eq!(result.status, MonitorStatus::Stale);
        let observation = result.last_verified.unwrap();
        assert_eq!(observation.first.height, FLOOR);
        assert_eq!(observation.selected_tip.hash, displayed_hash(LOSING_TIP));
        assert_eq!(observation.totals.confirmed_sat, 1_001);
        assert_eq!(observation.history.len(), 1);
        assert!(observation.checked_utc > 0);

        let interrupted = monitor.refresh();
        assert_eq!(interrupted.status, MonitorStatus::Disconnected);
        let retained = interrupted.last_verified.unwrap();
        assert_eq!(retained.selected_tip, observation.selected_tip);
        assert_eq!(retained.checked_utc, observation.checked_utc);
        drop(monitor);

        // The durable scope belongs to all registered scripts, and pending
        // fork bodies have not replaced the previously verified observation.
        let mut other_scope = scripts.clone();
        other_scope[0][18] = 1;
        assert!(open(peer, false, other_scope).is_err());
        let mut reopened = open(peer, false, scripts.clone()).unwrap();
        let cached = reopened.last_verified().unwrap();
        assert_eq!(cached.selected_tip, observation.selected_tip);
        assert_eq!(cached.totals, observation.totals);
        assert_eq!(cached.checked_utc, observation.checked_utc);

        let replacement = reopened.refresh();
        assert_eq!(replacement.status, MonitorStatus::Stale);
        let replacement = replacement.last_verified.unwrap();
        assert_eq!(replacement.selected_tip.hash, displayed_hash(WINNING_TIP));
        assert_eq!(replacement.totals.confirmed_sat, 5_005);
        assert_eq!(replacement.history.len(), 2);
        assert_eq!(replacement.history[0].txid, displayed_hash(B2.txid));
        assert_eq!(replacement.history[1].txid, displayed_hash(B.txid));
        assert!(replacement.checked_utc >= observation.checked_utc);
        assert_eq!(
            server.join().unwrap(),
            [
                vec![FLOOR, FLOOR + 1, FLOOR + 2],
                vec![FLOOR + 2, FLOOR + 3],
                vec![FLOOR + 3]
            ]
        );

        assert_eq!(reopened.refresh().status, MonitorStatus::Disconnected);
        drop(reopened);
        let offline = open(peer, false, scripts).unwrap();
        assert_eq!(
            offline.last_verified().unwrap().selected_tip,
            replacement.selected_tip
        );
        assert_eq!(
            offline.last_verified().unwrap().history,
            replacement.history
        );
        fixture.assert_spool_empty();
    });
}

fn hex_bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap())
}

fn displayed_hash(text: &str) -> [u8; 32] {
    let mut hash = hex_bytes(text);
    hash.reverse();
    hash
}
