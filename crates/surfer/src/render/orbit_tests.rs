use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use flux::{spine::SpineAdapter, tile::Tile, timing::Nanos};
use ratatui::{Terminal, backend::TestBackend};
use silver_common::{
    PeerId, PeerScores, PeerStats, PqEvent, SilverSpine, VcSpine,
    vc_spine::{BeaconCall, SignKind, SigningReport, SlotReport, VcStat, VoteOutcome},
};
use silver_stages::SlotClock;

use super::{
    attestations::AttestationsPane,
    events::{EventsPane, Theme},
    peers_pane,
};
use crate::{
    app::{App, Pane},
    flamegraph::Flamegraph,
    handle_key,
    sources::{peers::Peers, vc::Vc},
};

struct Reporter;

impl Tile<SilverSpine> for Reporter {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

impl Tile<VcSpine> for Reporter {
    fn loop_body(&mut self, _: &mut SpineAdapter<VcSpine>) {}
}

fn screen(app: &mut App, width: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, 36)).unwrap();
    terminal.draw(|frame| super::draw(frame, app)).unwrap();
    let screen = terminal
        .backend()
        .buffer()
        .content
        .chunks(width as usize)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>().trim_end().to_owned())
        .collect::<Vec<_>>()
        .join("\n");
    println!("--- {} {width}x36 ---\n{screen}", app.pane.label());
    screen
}

#[test]
fn orbit_panes_read_broadcast_reports_at_multiple_widths() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let slot = 412;
    let now = Nanos::now();
    let clock = SlotClock::new(now.0 / 1_000_000_000 - slot * 12 - 3, 12_000);
    let mut node = SilverSpine::new_with_base_dir(base, None);
    let mut node = SpineAdapter::connect_tile(&Reporter, &mut node);
    let mut vc = VcSpine::new_with_base_dir(base, None);
    let mut vc = SpineAdapter::connect_tile(&Reporter, &mut vc);
    let mut app = App::new(
        vec![],
        vec![],
        vec![],
        vec![],
        Peers::open(base),
        Vc::open(base),
        EventsPane::open(base, clock, 0, Theme::default()),
        AttestationsPane::open(base, &clock, 0),
        Flamegraph::attach("surfer-orbit-test"),
    );
    app.sample();
    let mut report = SlotReport {
        slot: slot - 1,
        keys: 8,
        indices_known: 8,
        head_slot: slot - 1,
        node_healthy: true,
        ..Default::default()
    };
    report.duties.attesters = 3;
    report.attestation.outcome = VoteOutcome::Voted;
    report.attestation.block_root = [0xba; 32];
    report.signed[SignKind::Attestation as usize].signed = 2;
    report.signed[SignKind::Attestation as usize].refused = 1;
    let published = &mut report.calls[BeaconCall::PublishAttestations as usize];
    published.ok = 1;
    published.items = 2;
    vc.produce(VcStat::Slot(report));
    let mut signing =
        SigningReport { slot: slot - 1, keys: 8, queued_max: 3, ..Default::default() };
    for i in 0..3 {
        signing.kinds[SignKind::Attestation as usize].record(i != 2, 1000, 12000, 3000 + i * 10);
    }
    signing.done_bins[6] = 3;
    vc.produce(VcStat::Signing(signing));
    for i in 0..3 {
        node.produce(PqEvent::Vote {
            slot,
            committee: i / 2,
            position: i % 2,
            committee_len: 128,
            validator: 100 + u32::from(i),
            data: u32::from_le_bytes([0xab, 0xcd, 0x12, 0x34]),
        });
    }
    node.produce(PeerStats::Scores(PeerScores {
        id: PeerId::from_secp256k1_pubkey(&[0xad; 33]),
        user_agent: Default::default(),
        mesh_count: 2,
        p1_time_in_mesh: 1.,
        p2_first_deliveries: 2.,
        p3_mesh_deficit: 0.,
        p3b_mesh_failure: 0.,
        p4_invalid: 0.,
        p5_application: 0.,
        p6_ip_colocation: 0.,
        p7_behaviour: 0.,
        total: 3.,
        late_attestations: 17,
    }));
    app.vc.sample();
    app.peers.sample();
    app.attestations.sample(now);
    let key = |app: &mut App, code| {
        handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), "surfer-orbit-test")
    };
    for width in [200, 120, 40] {
        app.pane = Pane::Peers;
        app.peers_sort_col = peers_pane::COLUMNS.len() - 1;
        let peers = screen(&mut app, width);
        assert!(peers.contains("late▼") && peers.contains("17") && peers.contains("adadadad"));
        app.pane = Pane::Attestations;
        assert!(screen(&mut app, width).contains("3 votes"));
        key(&mut app, KeyCode::Enter);
        let filtered = screen(&mut app, width);
        assert!(filtered.contains("2 votes") && filtered.contains("abcd1234"));
        key(&mut app, KeyCode::Left);
        key(&mut app, KeyCode::Home);
        assert!(screen(&mut app, width).contains("First ms"));
        key(&mut app, KeyCode::Tab);
        app.vc_selected = None;
        assert!(screen(&mut app, width).contains("refused"));
        key(&mut app, KeyCode::Down);
        key(&mut app, KeyCode::Enter);
        let details = screen(&mut app, width);
        assert!(details.contains("2/3") && details.contains("pub attestations"));
        key(&mut app, KeyCode::Esc);
    }

    // A busy slot can have more than four types of signing work.
    let mut busy = SigningReport { slot, keys: 8, ..Default::default() };
    for kind in SignKind::ALL {
        if kind != SignKind::Aggregate {
            busy.kinds[kind as usize].record(true, 1000, 12000, 3100);
            busy.done_bins[6] += 1;
        }
    }
    vc.produce(VcStat::Signing(busy));
    app.vc.sample();
    app.vc_selected = Some(slot);
    app.drilled_in = true;
    let expanded = screen(&mut app, 40);
    assert!(expanded.contains("envelope") && expanded.contains("PTC vote"));
}
