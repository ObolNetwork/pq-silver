use std::iter;

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Wrap},
};
use silver_common::vc_spine::{
    BeaconCall, CallStats, DONE_BIN_MS, ProposalOutcome, ProposalStage, SignCount, SignKind,
    SignStats, SlotDuties, SlotReport, Vote, VoteOutcome,
};

use crate::{
    app::App,
    render::fmt::root_prefix,
    sources::vc::{Outcomes, Signing, Tally},
};

const DIM: Style = Style::new().fg(Color::DarkGray);
const BAD: Style = Style::new().fg(Color::Red);
const GOOD: Style = Style::new().fg(Color::Green);
const PENDING: Style = Style::new().fg(Color::Yellow);

/// One table row: a slot, or every slot surfer has seen (`None`).
struct RowStats<'a> {
    duties: SlotDuties,
    calls: &'a [CallStats; BeaconCall::COUNT],
    signing: &'a Signing,
    report: Option<&'a SlotReport>,
    /// The row of every slot.
    outcomes: Option<&'a Outcomes>,
}

fn row_stats(app: &App, row: Option<u64>) -> Option<RowStats<'_>> {
    const NO_CALLS: [CallStats; BeaconCall::COUNT] =
        [CallStats { ok: 0, failed: 0, unsent: 0, items: 0, rtt_max_us: 0, rtt_total_us: 0 }; _];
    match row {
        None => {
            let totals = app.vc.totals();
            Some(RowStats {
                duties: totals.duties,
                calls: &totals.calls,
                signing: &totals.signing,
                report: None,
                outcomes: Some(&totals.outcomes),
            })
        }
        Some(slot) => {
            let held = app.vc.slot(slot)?;
            let report = held.report.as_ref();
            Some(RowStats {
                duties: report.map(|report| report.duties).unwrap_or_default(),
                calls: report.map_or(&NO_CALLS, |report| &report.calls),
                signing: &held.signing,
                report,
                outcomes: None,
            })
        }
    }
}

pub fn draw(f: &mut Frame, area: Rect, app: &mut App) {
    if app.vc.is_empty() {
        let block = Block::default().borders(Borders::ALL).title(" validator client ");
        let inner = block.inner(area);
        f.render_widget(block, area);
        let waiting = "Waiting for silver-vc to report a completed slot.";
        f.render_widget(Paragraph::new(waiting).style(DIM).wrap(Wrap { trim: true }), inner);
        return;
    }
    app.vc_display_order =
        iter::once(None).chain(app.vc.slots().iter().rev().map(|held| Some(held.slot))).collect();
    if !app.vc_display_order.contains(&app.vc_selected) {
        app.vc_selected = None;
    }

    let [status, body] = Layout::vertical([Constraint::Length(4), Constraint::Min(0)]).areas(area);
    draw_status(f, status, app);
    if app.drilled_in {
        draw_detail(f, body, app);
        return;
    }
    let [table, detail] = Layout::vertical([
        Constraint::Percentage(app.split_pct),
        Constraint::Percentage(100 - app.split_pct),
    ])
    .areas(body);
    draw_slots(f, table, app);
    draw_detail(f, detail, app);
}

fn draw_status(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default().borders(Borders::ALL).title(" validator client ");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let Some(latest) = app.vc.latest() else {
        f.render_widget(Paragraph::new("waiting for the duty tile's first slot").style(DIM), inner);
        return;
    };
    let signers = app.vc.slots().iter().rev().find(|held| held.signers > 0);
    let (signer_tiles, signer_keys) =
        signers.map_or((0, 0), |held| (held.signers, held.signer_keys));
    let lag = latest.slot.saturating_sub(latest.head_slot);
    let node = if latest.node_healthy {
        Span::styled("healthy", GOOD)
    } else {
        Span::styled("unhealthy", BAD)
    };
    let indices_style = if latest.indices_known == latest.keys { GOOD } else { BAD };
    if inner.width < 100 {
        let first = Line::from(vec![
            Span::raw(format!("Slot {} · ", latest.slot)),
            node,
            Span::raw(format!(" · lag {lag}")),
        ]);
        let second = Line::from(vec![
            Span::styled(
                format!("{}/{} indices", latest.indices_known, latest.keys),
                indices_style,
            ),
            Span::raw(format!(" · signers {signer_tiles}")),
        ]);
        f.render_widget(Paragraph::new(vec![first, second]), inner);
        return;
    }
    let first = Line::from(vec![
        Span::raw(format!("slot {}  ·  keys {}  ·  indices ", latest.slot, latest.keys)),
        Span::styled(format!("{}/{}", latest.indices_known, latest.keys), indices_style),
        Span::raw(format!("  ·  signer tiles {signer_tiles} ({signer_keys} keys)  ·  node ")),
        node,
        Span::raw(format!("  ·  head {} ", latest.head_slot)),
        Span::styled(format!("(lag {lag})"), if lag > 1 { BAD } else { DIM }),
    ]);
    let proposals = latest.next_proposals.as_slice();
    let second = if proposals.is_empty() {
        Line::styled("future proposals: none known", DIM)
    } else {
        let listed =
            proposals.iter().map(|duty| format!("{} - v{}", duty.slot, duty.validator_index));
        Line::from(format!("future proposals: {}", listed.collect::<Vec<_>>().join(", ")))
    };
    f.render_widget(Paragraph::new(vec![first, second]), inner);
}

fn secs(ms: u32) -> String {
    format!("{:.1}", f64::from(ms) / 1_000.0)
}

/// When the first and last finished, in seconds into the slot.
fn done_window(stats: &SignStats) -> Cell<'static> {
    if stats.count == 0 {
        return Cell::from("·").style(DIM);
    }
    Cell::from(format!("{}–{}", secs(stats.done_first_ms), secs(stats.done_last_ms)))
}

/// `·` for a slot nothing was signed in.
fn timing(stats: &SignStats, us: u64) -> Cell<'static> {
    if stats.count == 0 { Cell::from("·").style(DIM) } else { Cell::from(ms(us)) }
}

fn ms(us: u64) -> String {
    format!("{:.1}", us as f64 / 1_000.0)
}

/// Objects published, and failed calls if any.
fn published(calls: &[CallStats; BeaconCall::COUNT], call: BeaconCall) -> Cell<'static> {
    let stats = calls[call as usize];
    match (stats.items, stats.failures()) {
        (0, 0) => Cell::from("·").style(DIM),
        (items, 0) => Cell::from(items.to_string()),
        (items, failed) => Cell::from(format!("{items} ✗{failed}")).style(BAD),
    }
}

fn vote_text(vote: &Vote) -> (String, Style) {
    match vote.outcome {
        VoteOutcome::NoDuty => ("·".to_string(), DIM),
        VoteOutcome::NotFetched => ("not fetched".to_string(), BAD),
        VoteOutcome::NoData => ("no data".to_string(), PENDING),
        VoteOutcome::Missed => ("missed".to_string(), BAD),
        VoteOutcome::Voted => (format!("0x{}", root_prefix(&vote.block_root)), GOOD),
    }
}

fn stage_name(stage: ProposalStage) -> &'static str {
    match stage {
        ProposalStage::None => "·",
        ProposalStage::Due => "awaiting RANDAO",
        ProposalStage::Producing => "producing",
        ProposalStage::SigningBlock => "signing block",
        ProposalStage::PublishingBlock => "publishing block",
        ProposalStage::SigningEnvelope => "signing envelope",
        ProposalStage::PublishingEnvelope => "publishing envelope",
        ProposalStage::Published => "published",
    }
}

/// The stage a proposal reached by its slot's end; any short of published
/// missed.
fn proposal_text(proposal: &ProposalOutcome) -> (String, Style) {
    match proposal.stage {
        ProposalStage::None => ("·".to_string(), DIM),
        ProposalStage::Published => ("✓ published".to_string(), GOOD),
        // The block went out; only its envelope did not.
        ProposalStage::SigningEnvelope | ProposalStage::PublishingEnvelope => {
            ("✓ block, ✗ envelope".to_string(), PENDING)
        }
        stage => (format!("✗ {}", stage_name(stage)), BAD),
    }
}

fn tally(tally: Tally) -> Cell<'static> {
    let style = if tally.done == tally.due { GOOD } else { BAD };
    if tally.due == 0 {
        count(0)
    } else {
        Cell::from(format!("{}/{}", tally.done, tally.due)).style(style)
    }
}

fn styled((text, style): (String, Style)) -> Cell<'static> {
    Cell::from(text).style(style)
}

fn count(value: u32) -> Cell<'static> {
    if value == 0 { Cell::from("·").style(DIM) } else { Cell::from(value.to_string()) }
}

fn draw_slots(f: &mut Frame, area: Rect, app: &mut App) {
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let compact = area.width < 150;
    let labels = if compact {
        &["slot", "att", "ptc", "jobs", "refused"][..]
    } else {
        &[
            "slot",
            "att",
            "ptc",
            "prop",
            "head voted",
            "att sent",
            "ptc sent",
            "proposal",
            "jobs",
            "refused",
            "avg ms",
            "max ms",
            "wait ms",
            "done s",
            "queue",
            "node",
        ][..]
    };
    let header = Row::new(labels.iter().copied()).style(bold);
    let rows: Vec<Row> = app
        .vc_display_order
        .iter()
        .filter_map(|&row| Some((row, row_stats(app, row)?)))
        .map(|(row, stats)| {
            let signatures = stats.signing.signatures();
            let node = match stats.report {
                None => Cell::from(""),
                Some(report) if !report.node_healthy => Cell::from("unhealthy").style(BAD),
                Some(report) => {
                    let lag = report.slot.saturating_sub(report.head_slot);
                    Cell::from(format!("lag {lag}")).style(if lag > 1 { BAD } else { DIM })
                }
            };
            let refused = signatures.refused;
            let slot = Cell::from(row.map_or_else(|| "all".to_string(), |slot| slot.to_string()));
            let refused =
                if refused == 0 { count(0) } else { Cell::from(refused.to_string()).style(BAD) };
            if compact {
                return Row::new(vec![
                    slot,
                    count(stats.duties.attesters),
                    count(stats.duties.ptc),
                    count(signatures.count),
                    refused,
                ]);
            }
            Row::new(vec![
                slot,
                count(stats.duties.attesters),
                count(stats.duties.ptc),
                count(stats.duties.proposers),
                match (stats.report, stats.outcomes) {
                    (Some(report), _) => styled(vote_text(&report.attestation)),
                    (None, Some(outcomes)) => tally(outcomes.attestations),
                    (None, None) => Cell::from(""),
                },
                published(stats.calls, BeaconCall::PublishAttestations),
                published(stats.calls, BeaconCall::PublishPayloadAttestations),
                match (stats.report, stats.outcomes) {
                    (Some(report), _) => styled(proposal_text(&report.proposal)),
                    (None, Some(outcomes)) => tally(outcomes.proposals),
                    (None, None) => Cell::from(""),
                },
                count(signatures.count),
                refused,
                timing(&signatures, signatures.took_avg_us()),
                timing(&signatures, u64::from(signatures.took_max_us)),
                timing(&signatures, u64::from(signatures.waited_max_us)),
                done_window(&signatures),
                count(stats.signing.queued_max),
                node,
            ])
        })
        .collect();
    let lengths: &[u16] = if compact {
        &[9, 5, 4, 6, 8]
    } else {
        &[9, 5, 4, 5, 11, 9, 9, 20, 7, 8, 7, 7, 8, 10, 6, 9]
    };
    let widths = lengths.iter().copied().map(Constraint::Length);
    let title = if compact {
        " Slots · Enter for details "
    } else {
        " Slots · duties by slot · calls and signing by completion time "
    };
    let table = Table::new(rows, widths)
        .header(header)
        .row_highlight_style(
            Style::new().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD),
        )
        .block(Block::default().borders(Borders::ALL).title(title));
    let position = app.vc_display_order.iter().position(|&row| row == app.vc_selected).unwrap_or(0);
    app.vc_table_state.select(Some(position));
    f.render_stateful_widget(table, area, &mut app.vc_table_state);
}

fn draw_detail(f: &mut Frame, area: Rect, app: &App) {
    let Some(stats) = row_stats(app, app.vc_selected) else { return };
    let label =
        app.vc_selected.map_or_else(|| "all slots".to_string(), |slot| format!("slot {slot}"));
    if area.width < 142 {
        let kinds = stats.signing.kinds.iter().filter(|stats| stats.count > 0).count();
        let [outcomes, signing, calls] = Layout::vertical([
            Constraint::Length(5),
            Constraint::Length(3 + kinds as u16),
            Constraint::Min(0),
        ])
        .areas(area);
        draw_outcomes(f, outcomes, &stats, &label);
        draw_signing(f, signing, stats.signing, &label);
        draw_calls(f, calls, stats.calls, &label);
        return;
    }
    let [signing, calls] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(area);
    draw_signing(f, signing, stats.signing, &label);
    let [outcomes, calls] =
        Layout::vertical([Constraint::Length(5), Constraint::Min(0)]).areas(calls);
    draw_outcomes(f, outcomes, &stats, &label);
    draw_calls(f, calls, stats.calls, &label);
}

fn signed_text(duties: u32, signed: &SignCount) -> String {
    let refused =
        if signed.refused > 0 { format!(", {} refused", signed.refused) } else { String::new() };
    format!("signed {}/{duties} by slot end{refused}", signed.signed)
}

/// How each kind of duty ended: the head voted for, the proposal's stage.
fn draw_outcomes(f: &mut Frame, area: Rect, stats: &RowStats<'_>, label: &str) {
    let block = Block::default().borders(Borders::ALL).title(format!(" outcomes — {label} "));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let name = |text: &str| {
        Span::styled(format!("{text:<13}"), Style::default().add_modifier(Modifier::BOLD))
    };
    let lines = match (stats.report, stats.outcomes) {
        (Some(report), _) => {
            let kind = |kind: SignKind| &report.signed[kind as usize];
            let (vote, vote_style) = vote_text(&report.attestation);
            let (ptc, ptc_style) = vote_text(&report.payload_attestation);
            let payload = match report.payload_attestation.outcome {
                VoteOutcome::Voted if report.payload_attestation.payload_present => {
                    ", payload present"
                }
                VoteOutcome::Voted => ", payload absent",
                _ => "",
            };
            let (proposal, proposal_style) = proposal_text(&report.proposal);
            if inner.width < 70 {
                let summary = |title: &str, text, style, duties, signed: &SignCount| {
                    let count = if duties == 0 {
                        String::new()
                    } else {
                        format!("  {}/{} signed", signed.signed, duties)
                    };
                    Line::from(vec![
                        Span::raw(format!("{title:<6}")),
                        Span::styled(text, style),
                        Span::raw(count),
                    ])
                };
                return f.render_widget(
                    Paragraph::new(vec![
                        summary(
                            "Att",
                            vote,
                            vote_style,
                            report.duties.attesters,
                            kind(SignKind::Attestation),
                        ),
                        summary(
                            "PTC",
                            ptc,
                            ptc_style,
                            report.duties.ptc,
                            kind(SignKind::PayloadAttestation),
                        ),
                        Line::from(vec![
                            Span::raw("Block "),
                            Span::styled(proposal, proposal_style),
                        ]),
                    ]),
                    inner,
                );
            }
            let proposed = if report.proposal.stage == ProposalStage::None {
                String::new()
            } else {
                let root = report.proposal.block_root;
                let root = if root == [0; 32] {
                    "no block".to_string()
                } else {
                    format!("0x{}", root_prefix(&root))
                };
                format!("  v{} {root}", report.proposal.validator_index)
            };
            vec![
                Line::from(vec![
                    name("attestation"),
                    Span::styled(vote, vote_style),
                    Span::raw(format!(
                        "  {}",
                        signed_text(report.duties.attesters, kind(SignKind::Attestation))
                    )),
                ]),
                Line::from(vec![
                    name("PTC vote"),
                    Span::styled(ptc, ptc_style),
                    Span::raw(format!(
                        "{payload}  {}",
                        signed_text(report.duties.ptc, kind(SignKind::PayloadAttestation))
                    )),
                ]),
                Line::from(vec![
                    name("proposal"),
                    Span::styled(proposal, proposal_style),
                    Span::raw(proposed),
                ]),
            ]
        }
        (None, Some(outcomes)) => {
            let line = |text: &str, done: Tally, verb: &str| {
                Line::from(vec![
                    name(text),
                    Span::raw(format!("{}/{} slots {verb}", done.done, done.due)),
                ])
            };
            vec![
                line("attestation", outcomes.attestations, "voted"),
                line("PTC vote", outcomes.payload_attestations, "voted"),
                line("proposal", outcomes.proposals, "published"),
            ]
        }
        (None, None) => vec![Line::styled("no duty report for this slot", DIM)],
    };
    f.render_widget(Paragraph::new(lines), inner);
}

fn sign_row(name: &str, stats: &SignStats) -> Row<'static> {
    Row::new(vec![
        Cell::from(name.to_string()),
        Cell::from(stats.count.to_string()),
        if stats.refused == 0 {
            Cell::from("·").style(DIM)
        } else {
            Cell::from(stats.refused.to_string()).style(BAD)
        },
        Cell::from(ms(stats.took_avg_us())),
        Cell::from(ms(u64::from(stats.took_max_us))),
        Cell::from(ms(u64::from(stats.waited_max_us))),
        done_window(stats),
    ])
}

fn draw_signing(f: &mut Frame, area: Rect, signing: &Signing, label: &str) {
    if area.width < 80 {
        let rows =
            SignKind::ALL.iter().zip(&signing.kinds).filter(|(_, stats)| stats.count > 0).map(
                |(kind, stats)| {
                    let name = match kind {
                        SignKind::PayloadAttestation => "PTC vote",
                        SignKind::ProposerPreferences => "preferences",
                        _ => kind.name(),
                    };
                    Row::new([
                        Cell::from(name),
                        count(stats.count),
                        if stats.refused == 0 { count(0) } else { count(stats.refused).style(BAD) },
                        Cell::from(ms(stats.took_avg_us())),
                    ])
                },
            );
        let table = Table::new(rows, [
            Constraint::Min(10),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(7),
        ])
        .header(Row::new(["kind", "jobs", "refused", "avg ms"]))
        .block(Block::bordered().title(format!(" Signing · {label} ")));
        f.render_widget(table, area);
        return;
    }
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let header = Row::new(
        ["kind", "jobs", "refused", "avg ms", "max ms", "wait ms", "done s"]
            .map(|title| Cell::from(title).style(bold)),
    );
    let kinds = SignKind::ALL.iter().zip(&signing.kinds);
    let rows: Vec<Row> = kinds
        .filter(|(_, stats)| stats.count > 0)
        .map(|(kind, stats)| sign_row(kind.name(), stats))
        .collect();
    let widths = [
        Constraint::Min(20),
        Constraint::Length(6),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(10),
    ];
    let [table_area, done_area] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(if area.height >= 12 { 6 } else { 0 }),
    ])
    .areas(area);
    let title = format!(" Signing · {label} ");
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title));
    f.render_widget(table, table_area);
    if done_area.height > 0 {
        draw_done(f, done_area, signing);
    }
}

/// Signatures finished by time into the slot, one bar per `DONE_BIN_MS`.
fn draw_done(f: &mut Frame, area: Rect, signing: &Signing) {
    let title = format!(" Signing and VRF jobs finished per {DONE_BIN_MS} ms ");
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [bars, axis] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
    let repeat = (inner.width as usize / signing.done_bins.len()).max(1);
    let columns: Vec<u64> =
        signing.done_bins.iter().flat_map(|&count| iter::repeat_n(count, repeat)).collect();
    f.render_widget(
        Sparkline::default().data(&columns).style(Style::default().fg(Color::Cyan)),
        bars,
    );
    f.render_widget(Paragraph::new(seconds_axis(repeat, columns.len())).style(DIM), axis);
}

/// A label at each whole second that fits, `repeat` columns per bin.
fn seconds_axis(repeat: usize, columns: usize) -> String {
    let bins_per_sec = (1_000 / DONE_BIN_MS) as usize;
    let mut axis = vec![' '; columns];
    let mut free_from = 0;
    for second in 0.. {
        let column = second * bins_per_sec * repeat;
        let label = format!("{second}s");
        if column + label.len() > columns {
            break;
        }
        if column >= free_from {
            label.chars().enumerate().for_each(|(i, c)| axis[column + i] = c);
            free_from = column + label.len() + 1;
        }
    }
    axis.into_iter().collect()
}

fn draw_calls(f: &mut Frame, area: Rect, calls: &[CallStats; BeaconCall::COUNT], label: &str) {
    if area.width < 68 {
        let rows = BeaconCall::ALL.iter().zip(calls).filter(|(_, stats)| stats.calls() > 0).map(
            |(call, stats)| {
                Row::new([
                    call.name().to_string(),
                    stats.ok.to_string(),
                    stats.failures().to_string(),
                ])
            },
        );
        let table =
            Table::new(rows, [Constraint::Min(15), Constraint::Length(6), Constraint::Length(6)])
                .header(Row::new(["call", "ok", "failed"]))
                .block(Block::bordered().title(format!(" Beacon node · {label} ")));
        f.render_widget(table, area);
        return;
    }
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let header = Row::new(
        ["beacon node call", "ok", "failed", "objects", "avg ms", "max ms"]
            .map(|title| Cell::from(title).style(bold)),
    );
    let rows: Vec<Row> = BeaconCall::ALL
        .iter()
        .zip(calls)
        .filter(|(_, stats)| stats.calls() > 0)
        .map(|(call, stats)| {
            Row::new(vec![
                Cell::from(call.name()),
                Cell::from(stats.ok.to_string()),
                if stats.failures() == 0 {
                    Cell::from("·").style(DIM)
                } else {
                    Cell::from(stats.failures().to_string()).style(BAD)
                },
                Cell::from(stats.items.to_string()),
                Cell::from(ms(stats.rtt_avg_us())),
                Cell::from(ms(u64::from(stats.rtt_max_us))),
            ])
        })
        .collect();
    let widths = [
        Constraint::Min(18),
        Constraint::Length(6),
        Constraint::Length(7),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
    ];
    let title = format!(" Beacon node · {label} ");
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title));
    f.render_widget(table, area);
}
