//! Orbit has committee votes but no aggregate-proof jobs.
use std::{collections::BTreeMap, path::Path};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use flux::timing::Nanos;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Paragraph, Row, Sparkline, Table, TableState},
};
use silver_beacon_state_data::SLOTS_PER_EPOCH;
use silver_common::ticker::{attestation_due_bps, slot_component_ms};
use silver_stages::SlotClock;

use crate::sources::pq::{PqSource, Vote};

pub struct AttestationsPane {
    source: PqSource,
    slot: Option<u64>,
    slot_ms: u64,
    gloas_fork_epoch: u64,
    committee: Option<u16>,
    show_votes: bool,
    table: TableState,
}

impl AttestationsPane {
    pub fn open(base_dir: &Path, clock: &SlotClock, gloas_fork_epoch: u64) -> Self {
        let slot_ms = clock.slot_duration().as_millis_u64();
        Self {
            source: PqSource::open(base_dir, *clock),
            slot: None,
            slot_ms,
            gloas_fork_epoch,
            committee: None,
            show_votes: false,
            table: TableState::default(),
        }
    }

    pub fn sample(&mut self, now: Nanos) {
        let previous = self.selected_slot();
        self.source.sample(now);
        if self.selected_slot() != previous {
            self.reset();
        }
    }

    fn selected_slot(&self) -> u64 {
        self.slot.unwrap_or(self.source.current).clamp(self.source.oldest(), self.source.current)
    }

    fn reset(&mut self) {
        self.table = TableState::default();
        // A committee selection is local to one slot. Only an explicit
        // request for all votes follows the user across slots.
        if self.committee.take().is_some() {
            self.show_votes = false;
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        let step = if key.modifiers.contains(KeyModifiers::SHIFT) { 10 } else { 1 };
        let slot = self.selected_slot();
        match key.code {
            KeyCode::Left | KeyCode::Right | KeyCode::Home => {
                let next = match key.code {
                    KeyCode::Left => slot.saturating_sub(1).max(self.source.oldest()),
                    KeyCode::Right => slot.saturating_add(1),
                    _ => self.source.current,
                };
                self.slot = (next < self.source.current).then_some(next);
                self.reset();
            }
            KeyCode::Down | KeyCode::Up => {
                let delta = if key.code == KeyCode::Down { step } else { -step };
                self.table.select(Some(
                    self.table.selected().unwrap_or_default().saturating_add_signed(delta),
                ));
            }
            KeyCode::Enter if !self.show_votes => {
                let ids = committees(self.source.votes(slot));
                self.committee = ids.keys().nth(self.table.selected().unwrap_or_default()).copied();
                if self.committee.is_some() {
                    self.show_votes = true;
                    self.table = TableState::default();
                }
            }
            KeyCode::Char('v' | 'c') | KeyCode::Esc | KeyCode::Enter => {
                self.reset();
                self.show_votes = key.code == KeyCode::Char('v');
            }
            _ => {}
        }
    }

    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        let slot = self.selected_slot();
        let votes = self.source.votes(slot);
        let position = if self.slot.is_none() { "live" } else { "history" };
        let filter = self.committee.map_or(String::new(), |id| format!(" · c{id}"));
        let included =
            || votes.iter().filter(|v| self.committee.is_none_or(|id| id == v.committee));
        let count = included().count();
        let noun = if count == 1 { "vote" } else { "votes" };
        let block =
            Block::bordered().title(format!(" {position} {slot}{filter} · {count} {noun} "));
        let inner = block.inner(area);
        f.render_widget(block, area);
        if count == 0 {
            f.render_widget(Paragraph::new("No accepted PQ votes observed."), inner);
            return;
        }
        let [chart, scale, body] =
            Layout::vertical([Constraint::Length(4), Constraint::Length(1), Constraint::Min(3)])
                .areas(inner);
        // Keep early and post-slot accepts in the first and last bins.
        let mut bins = vec![0u64; usize::from(chart.width.max(1))];
        for vote in included() {
            let index = vote.offset_ms.clamp(0, self.slot_ms as i64) as usize * bins.len() /
                self.slot_ms as usize;
            let index = index.min(bins.len() - 1);
            bins[index] += 1;
        }
        let chart_block =
            Block::default().borders(Borders::BOTTOM).title(" Accepted votes by time into slot ");
        f.render_widget(
            Sparkline::default().block(chart_block).data(&bins).style(Style::new().fg(Color::Cyan)),
            chart,
        );
        let gloas = slot / SLOTS_PER_EPOCH >= self.gloas_fork_epoch;
        let due_ms = slot_component_ms(self.slot_ms, attestation_due_bps(gloas));
        f.render_widget(
            Paragraph::new(format!("≤0 – ≥{} ms · vote due {due_ms} ms", self.slot_ms)),
            scale,
        );

        let (header, rows, widths) = if self.show_votes {
            let rows = included()
                .map(|v| {
                    Row::new([
                        v.validator.to_string(),
                        v.committee.to_string(),
                        v.position.to_string(),
                        v.offset_ms.to_string(),
                        format!("{:08x}", v.data.swap_bytes()),
                    ])
                })
                .collect::<Vec<_>>();
            (Row::new(["Validator", "C", "Pos", "At ms", "Data"]), rows, [9, 3, 4, 7, 8])
        } else {
            let rows = committees(votes)
                .into_iter()
                .map(|(id, group)| {
                    Row::new([
                        id.to_string(),
                        group.count.to_string(),
                        group.size.to_string(),
                        group.first.to_string(),
                        group.last.to_string(),
                    ])
                })
                .collect::<Vec<_>>();
            (Row::new(["Comm", "Votes", "Size", "First ms", "Last ms"]), rows, [5, 5, 5, 8, 8])
        };
        let index = self.table.selected().unwrap_or_default().min(rows.len() - 1);
        self.table.select(Some(index));
        let table = Table::new(rows, widths.map(Constraint::Length))
            .header(header.style(Style::new().add_modifier(Modifier::BOLD)))
            .row_highlight_style(Style::new().fg(Color::Black).bg(Color::Cyan));
        f.render_stateful_widget(table, body, &mut self.table);
    }
}

struct Committee {
    size: u16,
    count: usize,
    first: i64,
    last: i64,
}

fn committees(votes: &[Vote]) -> BTreeMap<u16, Committee> {
    let mut groups = BTreeMap::new();
    for vote in votes {
        let group = groups.entry(vote.committee).or_insert(Committee {
            size: vote.committee_len,
            count: 0,
            first: vote.offset_ms,
            last: vote.offset_ms,
        });
        group.count += 1;
        group.first = group.first.min(vote.offset_ms);
        group.last = group.last.max(vote.offset_ms);
    }
    groups
}
