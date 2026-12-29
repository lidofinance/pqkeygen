//! N builds of every cached node of one tree, interleaved by chunk, with a vote on a mismatch and a CPU check per
//! chunk.
//!
//! Schedule. The tree is cut into chunks of [`CHUNK_UNITS`] checkpoint units. Step `t` builds chunk `t` in pass 1,
//! then chunk `t - 1` in pass 2, ..., chunk `t - (N - 1)` in pass N (a pipelined diagonal, [`schedule`]). A wrong
//! kernel or a bad device shows in the first chunks, and no chunk is built twice in a row.
//!
//! Layout. Every pass asks the backend for the same nodes, but with its call boundaries moved by its own rotation
//! ([`rotation`]): pass 1 calls start at multiples of the call size, pass 2 at 52 nodes past them, then 40, 28, 16.
//! A backend puts node `start + i` of a call in slot `i` (output offset, buffer region, the threads that compute
//! it), so each pass puts every node in another slot, and a stuck memory cell or a weak core hits a different node
//! in each pass, where the other passes outvote it. No backend changes: the core only picks the ranges. The first
//! 64 nodes of a tree ([`HEAD_NODES`]) cannot move (a call cannot start before node 0); with N >= 2 the CPU
//! recomputes all of them.
//!
//! Agreement. A unit is accepted when all N builds agree byte for byte. On a mismatch it is built again, one extra
//! build after each later chunk build, until every node has one value in a strict majority of all builds of the
//! unit, with at least one build after the mismatch and at most N + 2 extra builds; otherwise the key fails.
//!
//! Resume. The first build of a unit is its checkpoint file. With N >= 2 a marker per unit records SHA-256 of the
//! body, how many builds agreed with it and how many were made, so a killed run goes on mid-schedule and never
//! counts a build it did not see.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::Instant;

use pqkeygen_backend::cpu::par_fill;
use sha2::{Digest, Sha256};

use crate::ckpt::{MARKER_LEN, UnitStore};
use crate::hex;
use crate::keygen::{Error, Log, Mismatch, Outvoted, UNIT_NODES, random_indices};

/// The most passes `--passes` takes.
pub const MAX_PASSES: u32 = 5;
/// Checkpoint units per chunk: 4,096 nodes, one leanVRF call of 16 units on a GPU, 16 leanXMSS calls.
pub const CHUNK_UNITS: u64 = 16;
/// Nodes at the start of a tree where passes may share slots; checked on the CPU when N >= 2.
pub const HEAD_NODES: u64 = 64;
/// Call-boundary offsets per build: passes 1 to 5, then the extra builds. The passes' offsets decrease after the
/// first, which keeps two consecutive chunk builds off each other's nodes ([`Plan`]). All are below
/// [`HEAD_NODES`] and distinct.
const ROTATIONS: [u64; 12] = [0, 52, 40, 28, 16, 58, 46, 34, 22, 10, 4, 62];

/// Where build `k` (0 for pass 1) puts its call boundaries: this many nodes past each multiple of the call size.
pub fn rotation(k: u32) -> u64 {
    ROTATIONS[k as usize]
}

/// The order of chunk builds, as (pass from 0, chunk): step `t` is pass 0 of chunk `t`, pass 1 of chunk `t - 1`,
/// and so on.
pub fn schedule(chunks: u64, passes: u32) -> Vec<(u32, u64)> {
    let mut order = Vec::new();
    for t in 0..chunks + u64::from(passes) - 1 {
        for p in 0..passes {
            if let Some(c) = t.checked_sub(p.into())
                && c < chunks
            {
                order.push((p, c));
            }
        }
    }
    order
}

/// One chunk build: the backend calls of one pass that belong to one chunk.
#[derive(Clone, Debug)]
pub struct Step {
    pub pass: u32,
    pub chunk: u64,
    pub calls: Vec<Range<u64>>,
}

/// Every call of every pass over a tree of `total` nodes, grouped into chunk builds. Pass `p` cuts the tree at
/// `rotation(p) + k * call` (and at 0 and `total`); a call belongs to the chunk of its last node. With the first
/// pass unrotated and the others' rotations decreasing, the chunk build that follows another never touches its
/// nodes: pass `p` of chunk `c` ends at `(c + 1) * chunk - call + rotation(p)`, before pass `p - 1` of chunk `c + 1`
/// starts.
pub struct Plan {
    chunks: u64,
    passes: u32,
    by_pass: Vec<Vec<Vec<Range<u64>>>>,
}

impl Plan {
    /// `chunk` must be a multiple of `call`, and `call` at least [`HEAD_NODES`].
    pub fn new(total: u64, call: u64, chunk: u64, passes: u32) -> Self {
        assert!(chunk.is_multiple_of(call) && call >= HEAD_NODES && total > 0, "chunk {chunk}, call {call}");
        let chunks = total.div_ceil(chunk);
        let by_pass = (0..passes)
            .map(|p| {
                let mut by_chunk = vec![Vec::new(); chunks as usize];
                for r in pass_calls(total, call, rotation(p)) {
                    by_chunk[((r.end - 1) / chunk) as usize].push(r);
                }
                by_chunk
            })
            .collect();
        Self { chunks, passes, by_pass }
    }

    pub fn chunks(&self) -> u64 {
        self.chunks
    }

    /// The chunk builds in [`schedule`] order.
    pub fn steps(&self) -> Vec<Step> {
        schedule(self.chunks, self.passes)
            .into_iter()
            .map(|(pass, chunk)| Step { pass, chunk, calls: self.by_pass[pass as usize][chunk as usize].clone() })
            .collect()
    }
}

/// The calls of one pass over `0..total`: cut at 0, at `rot + k * call`, and at `total`.
fn pass_calls(total: u64, call: u64, rot: u64) -> Vec<Range<u64>> {
    let mut cuts = vec![0];
    let mut x = if rot == 0 { call } else { rot };
    while x < total {
        cuts.push(x);
        x += call;
    }
    cuts.push(total);
    cuts.windows(2).map(|w| w[0]..w[1]).collect()
}

/// The first cut after `s` for rotation `rot`.
fn next_cut(s: u64, call: u64, rot: u64) -> u64 {
    if s < rot { rot } else { rot + ((s - rot) / call + 1) * call }
}

/// The last cut at or before `s` for rotation `rot`.
fn cut_before(s: u64, call: u64, rot: u64) -> u64 {
    if s < rot { 0 } else { rot + (s - rot) / call * call }
}

/// `compute(j0, n, out)`: the `n` cached nodes from `j0` (absolute) into `out`.
pub type Compute<'a, const L: usize> = dyn FnMut(u64, u64, &mut [[u8; L]]) -> Result<(), Error> + 'a;

/// How far one tree is, in nodes of all passes. A display reads it while the build runs; the build only writes it.
#[derive(Debug, Default)]
pub struct TreeProgress {
    total: AtomicU64,
    done: AtomicU64,
    reused: AtomicU64,
}

impl TreeProgress {
    /// A tree of `total` nodes starts, and `reused` of them come from checkpoints.
    pub fn start(&self, total: u64, reused: u64) {
        self.reused.store(reused, SeqCst);
        self.done.store(reused, SeqCst);
        // Last: a total says that the other two are set.
        self.total.store(total, SeqCst);
    }

    /// The backend returned `nodes` more.
    pub fn add(&self, nodes: u64) {
        self.done.fetch_add(nodes, SeqCst);
    }

    /// The nodes to build, those done, and how many of these came from checkpoints. All 0 before the tree starts.
    pub fn read(&self) -> (u64, u64, u64) {
        match self.total.load(SeqCst) {
            0 => (0, 0, 0),
            total => (total, self.done.load(SeqCst), self.reused.load(SeqCst)),
        }
    }
}

/// How far both trees of the current key are.
#[derive(Debug, Default)]
pub struct Progress {
    pub xmss: TreeProgress,
    pub vrf: TreeProgress,
}

impl Progress {
    /// Forgets the last key. The build does not do this itself.
    pub fn reset(&self) {
        self.xmss.total.store(0, SeqCst);
        self.vrf.total.store(0, SeqCst);
    }
}

/// One tree's build.
pub struct TreeJob<'a> {
    /// `xmss` or `vrf`, for logs and mismatch records.
    pub what: &'static str,
    /// How the CPU check names a node: `leanXMSS level-10` or `leanVRF cached`.
    pub label: &'static str,
    pub store: &'a UnitStore,
    /// The pass markers; `None` with one pass.
    pub marks: Option<&'a UnitStore>,
    /// The tree's first cached node and how many there are.
    pub first: u64,
    pub count: u64,
    /// Units per backend call.
    pub call_units: u64,
    pub chunk_units: u64,
    pub passes: u32,
    /// Random nodes the CPU recomputes over the whole tree, besides the fixed ones.
    pub samples: usize,
    pub threads: usize,
    pub progress: &'a TreeProgress,
}

/// What one tree's build did.
#[derive(Default, Debug)]
pub struct TreeCounts {
    pub units: u64,
    /// Units whose checkpoint file was valid.
    pub reused: u64,
    /// Units whose first build ran in this run.
    pub built: u64,
    pub rejected: Vec<String>,
    /// Units with a valid marker from an earlier run.
    pub resumed: u64,
    /// Nodes accepted on N >= 2 agreeing builds, resumed ones included.
    pub nodes_compared: u64,
    pub mismatches: Vec<Mismatch>,
    /// Builds beyond N, over all units settled by a vote.
    pub extra_builds: u64,
    /// Nodes the CPU recomputed.
    pub sampled_nodes: usize,
    /// SHA-256 of each unit as it was accepted. What is used in the end has to be the same.
    pub digests: Vec<[u8; 32]>,
    /// CPU checks that gave a wrong value once and were outvoted by two recomputes.
    pub cpu_faults: u64,
    pub secs: f64,
}

struct Vote<const L: usize> {
    /// Every build of the unit, in order (the first `matches` are the agreeing ones before the mismatch).
    builds: Vec<Vec<[u8; L]>>,
    /// The number of builds when the mismatch showed.
    mismatch_at: u32,
    extras: u32,
    /// The chunk-build count when this unit was last built.
    last_seq: u64,
}

#[derive(Default)]
struct Unit<const L: usize> {
    /// The first build, or the value a vote kept. Loaded from its file when needed.
    stored: Option<Vec<[u8; L]>>,
    /// Builds equal to `stored`, `stored` included; 0 before the first build.
    matches: u32,
    made: u32,
    /// Passes received (bit p), in this run or an earlier one.
    got: u32,
    /// Passes in progress: the nodes so far and how many.
    parts: BTreeMap<u32, (Vec<[u8; L]>, u64)>,
    vote: Option<Vote<L>>,
    done: bool,
}

/// Builds, compares and checks every unit of one tree. `recompute(j)` is the CPU's value of node `j` (absolute).
pub fn run_tree<const L: usize>(
    job: &TreeJob,
    compute: &mut Compute<'_, L>,
    recompute: &(dyn Fn(u64) -> [u8; L] + Sync),
    log: Log,
) -> Result<TreeCounts, Error> {
    Tree::new(job, log)?.run(compute, recompute)
}

struct Tree<'a, const L: usize> {
    job: &'a TreeJob<'a>,
    log: Log<'a>,
    call: u64,
    chunk: u64,
    units: Vec<Unit<L>>,
    chunk_left: Vec<u64>,
    checked: Vec<bool>,
    c: TreeCounts,
    seq: u64,
}

impl<'a, const L: usize> Tree<'a, L> {
    /// Reads every unit and marker: what is done, what has how many builds.
    fn new(job: &'a TreeJob<'a>, log: Log<'a>) -> Result<Self, Error> {
        if !(1..=MAX_PASSES).contains(&job.passes) {
            return Err(Error::Invalid(format!("passes must be 1 to {MAX_PASSES}, not {}", job.passes)));
        }
        let call = job.call_units.max(1) * UNIT_NODES;
        let chunk = job.chunk_units.max(1).div_ceil(job.call_units.max(1)) * call;
        let nunits = job.count.div_ceil(UNIT_NODES);
        let nchunks = job.count.div_ceil(chunk);
        let mut t = Tree {
            job,
            log,
            call,
            chunk,
            units: (0..nunits).map(|_| Unit::default()).collect(),
            chunk_left: (0..nchunks)
                .map(|c| ((c + 1) * chunk).min(job.count).div_ceil(UNIT_NODES) - c * chunk / UNIT_NODES)
                .collect(),
            checked: vec![false; nchunks as usize],
            c: TreeCounts { units: nunits, digests: vec![[0; 32]; nunits as usize], ..TreeCounts::default() },
            seq: 0,
        };
        let what = job.what;
        for u in 0..nunits {
            let (j0, n) = t.span(u);
            let body = match job.store.load(j0, n as u32) {
                None => continue,
                Some(Err(why)) => {
                    t.c.rejected.push(why);
                    continue;
                }
                Some(Ok(body)) => body,
            };
            t.c.reused += 1;
            let unit = &mut t.units[u as usize];
            (unit.matches, unit.made, unit.got) = (1, 1, 1);
            if let Some(marks) = job.marks {
                match marks.load(j0, n as u32) {
                    Some(Ok(m)) if m.len() == MARKER_LEN && m[..32] == Sha256::digest(&body)[..] => {
                        let (agree, made) = (u32::from(m[32]), u32::from(m[33]));
                        t.c.resumed += 1;
                        if agree >= 1 && agree == made {
                            (unit.matches, unit.made) = (agree, made);
                            unit.got = if agree >= 32 { u32::MAX } else { (1 << agree) - 1 };
                        } else if agree * 2 > made && agree >= job.passes {
                            (unit.matches, unit.made, unit.got) = (agree, made, u32::MAX);
                        }
                        // Otherwise an unsettled vote from an earlier run: start again from the stored build.
                    }
                    Some(Ok(_)) | None => {}
                    Some(Err(why)) => log(&format!("{what}: rejected marker: {why}")),
                }
            }
            if unit.matches >= job.passes {
                t.accept_quiet(u, &body);
            }
        }
        if t.c.reused > 0 || !t.c.rejected.is_empty() {
            log(&format!("{what}: {} of {nunits} units reused, {} rejected", t.c.reused, t.c.rejected.len()));
            for why in &t.c.rejected {
                log(&format!("{what}: rejected checkpoint: {why}"));
            }
        }
        if t.c.resumed > 0 && job.passes >= 2 {
            log(&format!("{what}: {} units have builds from an earlier run", t.c.resumed));
        }
        Ok(t)
    }

    /// Unit `u`'s first node (absolute) and node count.
    fn span(&self, u: u64) -> (u64, u64) {
        let j = u * UNIT_NODES;
        (self.job.first + j, UNIT_NODES.min(self.job.count - j))
    }

    fn needs(&self, u: u64, p: u32) -> bool {
        let unit = &self.units[u as usize];
        !unit.done && p < self.job.passes && unit.got & (1 << p) == 0
    }

    /// Whether a call of pass `p` (relative range `r`) has nodes that a unit still needs.
    fn wanted(&self, p: u32, r: &Range<u64>) -> bool {
        (r.start / UNIT_NODES..=(r.end - 1) / UNIT_NODES).any(|u| self.needs(u, p))
    }

    fn run(
        mut self,
        compute: &mut Compute<'_, L>,
        recompute: &(dyn Fn(u64) -> [u8; L] + Sync),
    ) -> Result<TreeCounts, Error> {
        let t0 = Instant::now();
        let job = self.job;
        let plan = Plan::new(job.count, self.call, self.chunk, job.passes);
        let mut buf = vec![[0u8; L]; self.call as usize];
        let mut last_log = Instant::now();
        self.check_chunks(recompute)?;
        let steps = plan.steps();
        let calls = steps.iter().flat_map(|s| s.calls.iter().map(|r| (s.pass, r)));
        let todo: u64 = calls.filter(|(p, r)| self.wanted(*p, r)).map(|(_, r)| r.end - r.start).sum();
        let total = job.count * u64::from(job.passes);
        job.progress.start(total, total - todo);
        for (i, step) in steps.iter().enumerate() {
            let mut built = false;
            for r in &step.calls {
                if !self.wanted(step.pass, r) {
                    continue;
                }
                if !built {
                    // Before the build, so that a unit that differs now gets its extra build after the next chunk.
                    self.seq += 1;
                    built = true;
                }
                let out = &mut buf[..(r.end - r.start) as usize];
                compute(job.first + r.start, r.end - r.start, out)?;
                self.scatter(step.pass, r.clone(), out)?;
                job.progress.add(r.end - r.start);
            }
            if built {
                self.extras(compute, false)?;
            }
            self.check_chunks(recompute)?;
            if last_log.elapsed().as_secs() >= 30 {
                last_log = Instant::now();
                self.progress(t0, i + 1, steps.len());
            }
        }
        // Units still in a vote: one extra build each per round.
        while self.units.iter().any(|u| u.vote.is_some()) {
            self.other_work(compute, &mut buf)?;
            self.seq += 1;
            if self.extras(compute, true)? == 0 {
                return Err(Error::Invalid(format!("{}: a vote cannot go on", job.what)));
            }
            self.check_chunks(recompute)?;
        }
        assert!(self.units.iter().all(|u| u.done) && self.checked.iter().all(|&c| c), "every unit settled");
        if job.passes >= 2 {
            self.c.nodes_compared = job.count;
        }
        self.progress(t0, steps.len(), steps.len());
        self.c.secs = t0.elapsed().as_secs_f64();
        Ok(self.c)
    }

    fn progress(&self, t0: Instant, step: usize, steps: usize) {
        let done = self.units.iter().filter(|u| u.done).count();
        let secs = t0.elapsed().as_secs_f64();
        let eta = if step == 0 { 0.0 } else { secs / step as f64 * (steps - step) as f64 };
        (self.log)(&format!(
            "{}: {done}/{} units accepted, chunk build {step}/{steps}, {} pass{}, {secs:.0} s, eta {eta:.0} s",
            self.job.what,
            self.units.len(),
            self.job.passes,
            if self.job.passes == 1 { "" } else { "es" }
        ));
    }

    /// Puts the nodes of one call of pass `p` (relative range `r`) into the units that need them.
    fn scatter(&mut self, p: u32, r: Range<u64>, out: &[[u8; L]]) -> Result<(), Error> {
        for u in r.start / UNIT_NODES..=(r.end - 1) / UNIT_NODES {
            if !self.needs(u, p) {
                continue;
            }
            let (j0, n) = self.span(u);
            let lo = (j0 - self.job.first).max(r.start);
            let hi = (j0 - self.job.first + n).min(r.end);
            let base = j0 - self.job.first;
            let unit = &mut self.units[u as usize];
            let (nodes, filled) = unit.parts.entry(p).or_insert_with(|| (vec![[0u8; L]; n as usize], 0));
            nodes[(lo - base) as usize..(hi - base) as usize]
                .copy_from_slice(&out[(lo - r.start) as usize..(hi - r.start) as usize]);
            *filled += hi - lo;
            if *filled == n {
                let (nodes, _) = unit.parts.remove(&p).expect("just filled");
                unit.got |= 1 << p;
                self.add_build(u, nodes)?;
            }
        }
        Ok(())
    }

    /// One extra build for every unit in a vote whose scheduled passes are all in and that was not built in the
    /// last chunk build (`all`: every unit in a vote).
    fn extras(&mut self, compute: &mut Compute<'_, L>, all: bool) -> Result<usize, Error> {
        let full = if self.job.passes >= 32 { u32::MAX } else { (1 << self.job.passes) - 1 };
        let due: Vec<u64> = (0..self.units.len() as u64)
            .filter(|&u| {
                let unit = &self.units[u as usize];
                unit.vote.as_ref().is_some_and(|v| (all || v.last_seq < self.seq) && unit.got & full == full)
            })
            .collect();
        let count = due.len();
        for u in due {
            let k = self.units[u as usize].vote.as_ref().expect("in a vote").extras;
            let rot = rotation(5 + k);
            let (j0, n) = self.span(u);
            let base = j0 - self.job.first;
            let mut nodes = vec![[0u8; L]; n as usize];
            // Calls cut at this build's own offset: the unit plus the nodes before it back to the cut.
            let mut s = cut_before(base, self.call, rot);
            while s < base + n {
                let e = next_cut(s, self.call, rot).min(base + n);
                let mut out = vec![[0u8; L]; (e - s) as usize];
                compute(self.job.first + s, e - s, &mut out)?;
                let lo = s.max(base);
                nodes[(lo - base) as usize..(e - base) as usize].copy_from_slice(&out[(lo - s) as usize..]);
                s = e;
            }
            self.units[u as usize].vote.as_mut().expect("in a vote").extras += 1;
            self.add_build(u, nodes)?;
        }
        Ok(count)
    }

    /// Builds nodes of another place and drops them, if a unit in a vote was in the last build. A fault that lasts a moment
    /// must not reach two builds of one node, and at the end of a tree there is no other chunk to build in between. A tree
    /// of one call has no other place.
    fn other_work(&self, compute: &mut Compute<'_, L>, buf: &mut [[u8; L]]) -> Result<(), Error> {
        let last = |u: &Unit<L>| u.vote.as_ref().is_some_and(|v| v.last_seq == self.seq);
        let Some(u) = self.units.iter().position(last) else { return Ok(()) };
        let calls = self.job.count.div_ceil(self.call);
        if calls < 2 {
            return Ok(());
        }
        // Two calls on, or the only other one: an extra build can start in the call before its unit.
        let c = (u as u64 * UNIT_NODES / self.call + calls.min(3) - 1) % calls * self.call;
        let n = self.call.min(self.job.count - c);
        compute(self.job.first + c, n, &mut buf[..n as usize])
    }

    /// The stored build of `u`, from memory or its file (MAC checked).
    fn stored(&mut self, u: u64) -> Result<Vec<[u8; L]>, Error> {
        if let Some(s) = &self.units[u as usize].stored {
            return Ok(s.clone());
        }
        let (j0, n) = self.span(u);
        let body = self
            .job
            .store
            .load(j0, n as u32)
            .ok_or_else(|| Error::Invalid(format!("unit {j0} vanished")))?
            .map_err(|why| Error::Invalid(format!("unit changed after it was checked: {why}")))?;
        let nodes = body.as_chunks::<L>().0.to_vec();
        self.units[u as usize].stored = Some(nodes.clone());
        Ok(nodes)
    }

    fn mark(&self, u: u64, body: &[[u8; L]], agree: u32, made: u32) -> Result<(), Error> {
        if let Some(marks) = self.job.marks {
            let (j0, n) = self.span(u);
            let mut m = [0u8; MARKER_LEN];
            m[..32].copy_from_slice(&Sha256::digest(body.as_flattened()));
            m[32] = agree.min(255) as u8;
            m[33] = made.min(255) as u8;
            marks.store(j0, n as u32, &m)?;
        }
        Ok(())
    }

    /// One more build of unit `u`.
    fn add_build(&mut self, u: u64, nodes: Vec<[u8; L]>) -> Result<(), Error> {
        let (j0, n) = self.span(u);
        let passes = self.job.passes;
        let what = self.job.what;
        if self.units[u as usize].matches == 0 {
            self.job.store.store(j0, n as u32, nodes.as_flattened())?;
            self.c.built += 1;
            let unit = &mut self.units[u as usize];
            (unit.stored, unit.matches, unit.made) = (Some(nodes), 1, 1);
            if passes == 1 {
                self.accept(u);
            }
            return Ok(());
        }
        let stored = self.stored(u)?;
        let seq = self.seq;
        let unit = &mut self.units[u as usize];
        unit.made += 1;
        let (made, matches) = (unit.made, unit.matches);
        if let Some(v) = &mut unit.vote {
            v.builds.push(nodes);
            v.last_seq = seq;
        } else if nodes == stored {
            unit.matches += 1;
            self.mark(u, &stored, matches + 1, made)?;
            if matches + 1 >= passes {
                self.accept(u);
            }
            return Ok(());
        } else {
            for (i, (a, b)) in stored.iter().zip(&nodes).enumerate().filter(|(_, (a, b))| a != b) {
                (self.log)(&format!(
                    "{what}: mismatch at node {} (unit {j0}): build {made} gave {}, the earlier {matches} build{} {}. \
                     The device or its memory may be faulty",
                    j0 + i as u64,
                    hex::encode(b),
                    if matches == 1 { "" } else { "s" },
                    hex::encode(a)
                ));
            }
            let mut builds = vec![stored.clone(); matches as usize];
            builds.push(nodes);
            self.units[u as usize].vote = Some(Vote { builds, mismatch_at: made, extras: 0, last_seq: seq });
            self.mark(u, &stored, matches, made)?;
        }
        self.settle(u, &stored)
    }

    /// Ends the vote of unit `u` if every node has a strict majority, fails the key if the extra builds are used
    /// up, or waits for more builds.
    fn settle(&mut self, u: u64, stored: &[[u8; L]]) -> Result<(), Error> {
        let (j0, n) = self.span(u);
        let passes = self.job.passes;
        let (what, label) = (self.job.what, self.job.label);
        let v = self.units[u as usize].vote.as_ref().expect("in a vote");
        let made = v.builds.len() as u32;
        if made < passes || made <= v.mismatch_at {
            return Ok(());
        }
        let bits = |x: &[u8; L], y: &[u8; L]| x.iter().zip(y).map(|(p, q)| (p ^ q).count_ones()).sum::<u32>();
        let mut kept = Vec::with_capacity(n as usize);
        let mut agree_min = made;
        let mut records = Vec::new();
        for i in 0..n as usize {
            let values: Vec<&[u8; L]> = v.builds.iter().map(|b| &b[i]).collect();
            let winner = values.iter().copied().find(|x| values.iter().filter(|y| **y == *x).count() as u32 * 2 > made);
            let Some(w) = winner else {
                if made < 2 * passes + 2 {
                    return Ok(());
                }
                let j = j0 + i as u64;
                let all: Vec<String> = values.iter().map(|x| hex::encode(*x)).collect();
                (self.log)(&format!(
                    "{what}: mismatch at node {j} (unit {j0}): no majority in {made} builds: {}",
                    all.join(" ")
                ));
                return Err(Error::Verify(format!(
                    "{label} node {j} (unit {j0}): no value has a majority of {made} builds; the device or its memory is faulty"
                )));
            };
            let agree = values.iter().filter(|x| ***x == *w).count() as u32;
            agree_min = agree_min.min(agree);
            if agree < made {
                let outvoted: Vec<Outvoted> = values
                    .iter()
                    .enumerate()
                    .filter(|(_, x)| ***x != *w)
                    .map(|(k, x)| Outvoted { build: k as u32 + 1, value: hex::encode(*x), bits: bits(x, w) })
                    .collect();
                records.push(Mismatch {
                    tree: what.into(),
                    unit: j0,
                    node: j0 + i as u64,
                    builds: made,
                    kept: hex::encode(w),
                    outvoted,
                });
            }
            kept.push(*w);
        }
        for m in &records {
            let builds: Vec<String> = m.outvoted.iter().map(|o| o.build.to_string()).collect();
            (self.log)(&format!(
                "{what}: mismatch at node {} (unit {j0}): kept {}, the value of {} of {made} builds; outvoted build {}",
                m.node,
                m.kept,
                made as usize - m.outvoted.len(),
                builds.join(", ")
            ));
        }
        if kept != stored {
            self.job.store.store(j0, n as u32, kept.as_flattened())?;
        }
        self.mark(u, &kept, agree_min, made)?;
        self.c.mismatches.extend(records);
        self.c.extra_builds += u64::from(made.saturating_sub(passes));
        let unit = &mut self.units[u as usize];
        (unit.stored, unit.matches, unit.vote) = (Some(kept), agree_min, None);
        self.accept(u);
        Ok(())
    }

    fn accept(&mut self, u: u64) {
        let unit = &mut self.units[u as usize];
        unit.parts.clear();
        let nodes = unit.stored.take().expect("compared just now");
        self.accept_quiet(u, nodes.as_flattened());
    }

    fn accept_quiet(&mut self, u: u64, body: &[u8]) {
        self.c.digests[u as usize] = Sha256::digest(body).into();
        let unit = &mut self.units[u as usize];
        if !unit.done {
            unit.done = true;
            self.chunk_left[(u * UNIT_NODES / self.chunk) as usize] -= 1;
        }
    }

    /// The CPU check of every chunk whose units are all accepted and that is not checked yet: a share of the
    /// random sample, plus the tree's first and last node and, with N >= 2, its first [`HEAD_NODES`] nodes. The
    /// random positions are drawn now, after the backend returned the chunk. A node the CPU disagrees with is
    /// recomputed twice more; it fails the key unless both recomputes give the backend's value.
    fn check_chunks(&mut self, recompute: &(dyn Fn(u64) -> [u8; L] + Sync)) -> Result<(), Error> {
        let job = self.job;
        let k = self.checked.len() as u64;
        for c in 0..k {
            if self.checked[c as usize] || self.chunk_left[c as usize] > 0 {
                continue;
            }
            let (lo, hi) = (c * self.chunk, ((c + 1) * self.chunk).min(job.count));
            let share = (job.samples as u64 * (c + 1) / k - job.samples as u64 * c / k) as usize;
            let head = if job.passes >= 2 { HEAD_NODES } else { 0 };
            let fixed: Vec<u64> =
                (0..head).chain([0, job.count - 1]).filter(|j| (lo..hi).contains(j)).map(|j| j - lo).collect();
            let js = random_indices(hi - lo, share, &fixed)?;
            let mut values = Vec::with_capacity((hi - lo) as usize);
            let mut j = lo;
            while j < hi {
                let n = UNIT_NODES.min(job.count - j);
                let body = job
                    .store
                    .load(job.first + j, n as u32)
                    .ok_or_else(|| Error::Invalid(format!("unit {} vanished", job.first + j)))?
                    .map_err(|why| Error::Invalid(format!("unit changed after it was checked: {why}")))?;
                values.extend_from_slice(body.as_chunks::<L>().0);
                j += n;
            }
            let mut cpu = vec![[0u8; L]; js.len()];
            par_fill(job.threads, &mut cpu, |i| recompute(job.first + lo + js[i]));
            for (&j, want) in js.iter().zip(&cpu) {
                let (node, got) = (job.first + lo + j, &values[j as usize]);
                if got == want {
                    continue;
                }
                // The CPU can fault too (an unstable core under load). Two more recomputes settle it: the node stands
                // only if both give the backend's value, 2 of the CPU's 3. A wrong kernel, which every recompute
                // contradicts, still fails the key.
                let again = [recompute(node), recompute(node)];
                if again.iter().any(|v| v != got) {
                    return Err(Error::Verify(format!(
                        "{} node {node}: backend {} CPU {}, {}, {}",
                        job.label,
                        hex::encode(got),
                        hex::encode(want),
                        hex::encode(&again[0]),
                        hex::encode(&again[1])
                    )));
                }
                self.c.cpu_faults += 1;
                (self.log)(&format!(
                    "{}: CPU check of node {node} gave {}, two recomputes gave {}, the backend's value",
                    job.what,
                    hex::encode(want),
                    hex::encode(got)
                ));
            }
            self.c.sampled_nodes += js.len();
            self.checked[c as usize] = true;
        }
        Ok(())
    }
}
