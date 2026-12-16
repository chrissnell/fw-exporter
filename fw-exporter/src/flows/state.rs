//! Flow accounting. The periodic dump is the source of truth for live flows;
//! destroy events add each flow's remaining bytes. Pure: the collector feeds
//! it decoded entries, so it runs on any platform.
//!
//! A dump is `begin_dump`, `dumped` per entry, then every queued destroy
//! (`destroyed`), then `finish_dump`, which sweeps entries the dump missed.
//! Destroys between dumps go straight to `destroyed`.

use super::aggregate::{HostIdx, Hosts, Snapshot, TagIdx, Tags, Totals};
use super::{End, Record, Sink};
use crate::config::Nets;
use crate::ct::{Conn, Counter, Tuple};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Everything the accounting needs from the command line and config files.
pub struct Config {
    pub tags: Vec<(u8, String)>,
    pub hosts: Vec<(Ipv4Addr, String)>,
    pub nets: Nets,
    pub host_metrics: bool,
    pub interval: Duration,
}

/// The kernel reuses `CTA_ID`s, so the original tuple is part of the key.
/// Even both together recur (the id hashes the entry's address and tuple),
/// so `Seen::same` also compares the start time.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    id: u32,
    orig: Tuple,
}

impl Key {
    fn of(c: &Conn) -> Key {
        Key {
            id: c.id,
            orig: c.orig,
        }
    }
}

#[derive(Clone, Copy)]
struct Seen {
    /// Counters when last accounted.
    ctr: [Counter; 2],
    start_ns: u64,
    /// Start of the next sink record: the flow's start, then each record's end.
    next_ms: u64,
    /// The last dump that returned this entry.
    epoch: u64,
    missed: u8,
    tag: TagIdx,
    host: HostIdx,
}

impl Seen {
    /// Whether `c` is this conntrack entry, not a later one under the same
    /// key. Entries without timestamps (`start_ns` 0) are told apart only by
    /// their counters going backwards.
    fn same(&self, c: &Conn) -> bool {
        self.start_ns == c.start_ns
            && self
                .ctr
                .iter()
                .zip(&c.counters)
                .all(|(s, c)| c.bytes >= s.bytes && c.packets >= s.packets)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// Settled by its destroy event. Kept briefly so a second report of the
    /// same entry adds only what grew, and a dump racing the deletion can't
    /// bring it back.
    Destroyed,
    /// Missing from two dumps. Kept so a late destroy (conntrack reaps
    /// expired entries lazily) or a reappearance settles from `seen` instead
    /// of counting the flow again in full.
    Vanished,
}

struct Retired {
    seen: Seen,
    fate: Fate,
    /// Removed by the first `finish_dump` with `epoch >= expires`.
    expires: u64,
}

const DESTROYED_TTL: u64 = 2;
const VANISHED_RETENTION: Duration = Duration::from_secs(300);
/// Caps memory under a destroy storm; past it, duplicates are no longer
/// recognised, which over-counts rather than grows without bound.
const MAX_RETIRED: usize = 1 << 16;

/// Counters that aren't per flow.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Stats {
    pub events_lost: u64,
    pub vanished: u64,
    pub ipv6_skipped: u64,
    pub decode_errors: u64,
}

pub struct State {
    pub(super) tags: Tags,
    pub(super) hosts: Hosts,
    pub(super) totals: Totals,
    pub(super) snap: Snapshot,
    pub(super) stats: Stats,
    pub(super) sink: Option<Box<dyn Sink>>,
    next: Snapshot,
    live: HashMap<Key, Seen>,
    retired: HashMap<Key, Retired>,
    epoch: u64,
    vanished_ttl: u64,
}

impl State {
    pub fn new(cfg: Config) -> State {
        let ticks = VANISHED_RETENTION
            .as_secs()
            .div_ceil(cfg.interval.as_secs().max(1));
        State {
            tags: Tags::new(&cfg.tags),
            hosts: Hosts::new(&cfg.hosts, cfg.nets),
            totals: Totals::new(cfg.host_metrics),
            snap: Snapshot::default(),
            stats: Stats::default(),
            sink: None,
            next: Snapshot::default(),
            live: HashMap::new(),
            retired: HashMap::new(),
            epoch: 0,
            vanished_ttl: ticks.max(DESTROYED_TTL),
        }
    }

    /// Receives every accounted delta; see [`Sink`].
    pub fn with_sink(mut self, sink: Box<dyn Sink>) -> State {
        self.sink = Some(sink);
        self
    }

    pub fn nets(&self) -> &Nets {
        self.hosts.nets()
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Flows currently tracked from dumps.
    pub fn live(&self) -> usize {
        self.live.len()
    }

    pub fn begin_dump(&mut self) {
        self.epoch += 1;
        self.next = Snapshot::default();
    }

    /// One entry of the current dump, taken at `now_ms` (Unix milliseconds).
    pub fn dumped(&mut self, c: &Conn, now_ms: u64) {
        let key = Key::of(c);
        let seen = match self.live.entry(key) {
            Entry::Occupied(e) => {
                let s = e.into_mut();
                if !s.same(c) {
                    // A new entry under the key: the old one's destroy was lost.
                    self.stats.vanished += 1;
                    *s = fresh(&mut self.tags, &mut self.hosts, c, now_ms);
                }
                s
            }
            Entry::Vacant(e) => {
                let s = match self.retired.get(&key) {
                    Some(r) if r.seen.same(c) => match r.fate {
                        // Still in the table while its deletion completes.
                        Fate::Destroyed => return,
                        Fate::Vanished => self.retired.remove(&key).map(|r| r.seen),
                    },
                    _ => None,
                };
                e.insert(s.unwrap_or_else(|| fresh(&mut self.tags, &mut self.hosts, c, now_ms)))
            }
        };
        // A dump is not a snapshot and may return an entry twice.
        if seen.epoch != self.epoch {
            self.next.count(seen.tag, c);
        }
        seen.epoch = self.epoch;
        seen.missed = 0;
        let delta = diff(&c.counters, &seen.ctr);
        seen.ctr = c.counters;
        if is_zero(&delta) {
            return;
        }
        self.totals.add(seen.tag, seen.host, &delta);
        let start_ms = seen.next_ms;
        let end_ms = now_ms.max(start_ms);
        seen.next_ms = end_ms;
        if let Some(sink) = &mut self.sink {
            sink.record(&Record {
                conn: c,
                delta,
                start_ms,
                end_ms,
                end: End::Interim,
            });
        }
    }

    /// A destroy event, received at `now_ms`.
    pub fn destroyed(&mut self, c: &Conn, now_ms: u64) {
        let key = Key::of(c);
        let (mut seen, closes) = match self.live.remove(&key) {
            Some(s) if s.same(c) => (s, true),
            Some(_) => {
                self.stats.vanished += 1;
                (fresh(&mut self.tags, &mut self.hosts, c, now_ms), true)
            }
            None => match self.retired.remove(&key) {
                // A repeat report adds only growth; a vanished flow closes now.
                Some(r) if r.seen.same(c) => (r.seen, r.fate == Fate::Vanished),
                // Never dumped, or an earlier entry under the same key.
                _ => (fresh(&mut self.tags, &mut self.hosts, c, now_ms), true),
            },
        };
        let delta = diff(&c.counters, &seen.ctr);
        seen.ctr = c.counters;
        self.totals.add(seen.tag, seen.host, &delta);
        if closes {
            let t = self.totals.tag(seen.tag);
            t.closed += 1;
            if c.start_ns > 0 {
                let stop = if c.stop_ns >= c.start_ns {
                    c.stop_ns
                } else {
                    now_ms * 1_000_000
                };
                t.duration
                    .observe(stop.saturating_sub(c.start_ns) as f64 / 1e9);
            }
        }
        if closes || !is_zero(&delta) {
            let start_ms = seen.next_ms;
            let stop_ms = if c.stop_ns > 0 {
                c.stop_ns / 1_000_000
            } else {
                now_ms
            };
            let end_ms = stop_ms.max(start_ms);
            seen.next_ms = end_ms;
            if let Some(sink) = &mut self.sink {
                sink.record(&Record {
                    conn: c,
                    delta,
                    start_ms,
                    end_ms,
                    end: End::Final,
                });
            }
        }
        self.retire(key, seen, Fate::Destroyed, self.epoch + DESTROYED_TTL);
    }

    /// After the dump and the drain: entries missing from two dumps in a row
    /// are dropped (their bytes since the last dump are lost), the dump's
    /// view replaces the published one, and the sink flushes.
    pub fn finish_dump(&mut self, now_ms: u64) {
        let (epoch, ttl) = (self.epoch, self.vanished_ttl);
        let (retired, stats) = (&mut self.retired, &mut self.stats);
        retired.retain(|_, r| r.expires > epoch);
        self.live.retain(|k, s| {
            if s.epoch == epoch {
                return true;
            }
            s.missed += 1;
            if s.missed < 2 {
                return true;
            }
            stats.vanished += 1;
            if retired.len() < MAX_RETIRED {
                retired.insert(
                    *k,
                    Retired {
                        seen: *s,
                        fate: Fate::Vanished,
                        expires: epoch + ttl,
                    },
                );
            }
            false
        });
        self.snap = std::mem::take(&mut self.next);
        if let Some(sink) = &mut self.sink {
            sink.flush(now_ms);
        }
    }

    /// A dump that failed partway: no sweep, and the last complete
    /// dump's view stays published. Deltas already accounted stand.
    pub fn abort_dump(&mut self, now_ms: u64) {
        self.next = Snapshot::default();
        if let Some(sink) = &mut self.sink {
            sink.flush(now_ms);
        }
    }

    pub fn events_lost(&mut self) {
        self.stats.events_lost += 1;
    }

    pub fn ipv6_skipped(&mut self) {
        self.stats.ipv6_skipped += 1;
    }

    pub fn decode_error(&mut self) {
        self.stats.decode_errors += 1;
    }

    fn retire(&mut self, key: Key, seen: Seen, fate: Fate, expires: u64) {
        if self.retired.len() < MAX_RETIRED || self.retired.contains_key(&key) {
            self.retired.insert(
                key,
                Retired {
                    seen,
                    fate,
                    expires,
                },
            );
        }
    }
}

/// A flow seen for the first time: nothing accounted yet.
fn fresh(tags: &mut Tags, hosts: &mut Hosts, c: &Conn, now_ms: u64) -> Seen {
    Seen {
        ctr: [Counter::default(); 2],
        start_ns: c.start_ns,
        next_ms: if c.start_ns > 0 {
            c.start_ns / 1_000_000
        } else {
            now_ms
        },
        epoch: 0,
        missed: 0,
        tag: tags.index(c.mark),
        host: hosts.attribute(c),
    }
}

fn diff(now: &[Counter; 2], then: &[Counter; 2]) -> [Counter; 2] {
    std::array::from_fn(|i| Counter {
        bytes: now[i].bytes.saturating_sub(then[i].bytes),
        packets: now[i].packets.saturating_sub(then[i].packets),
    })
}

fn is_zero(d: &[Counter; 2]) -> bool {
    d.iter().all(|c| c.bytes == 0 && c.packets == 0)
}
