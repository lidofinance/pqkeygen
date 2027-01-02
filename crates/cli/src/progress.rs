//! The live view of a build: one block of text that stays in place, for the station and for `generate` on a terminal.
//!
//! It only shows. The numbers come from the core's counters ([`keygen::Progress`]) and the warnings from its log lines.
//! A thread draws the block once a second, so the clock moves while the backend is busy.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use pqkeygen_core::keygen::{self, TreeProgress};

/// The block's lines never wrap on a terminal of 80 columns.
const WIDTH: usize = 79;
const BAR: usize = 26;
/// The last warnings that stay on the screen.
const WARNINGS: usize = 3;
/// The lines of the block without its head.
const LINES: usize = 9 + WARNINGS;
/// The speed of a tree comes from its steps in this many seconds, and from at least [`MIN_STEPS`] of them.
const WINDOW: f64 = 300.0;
const MIN_STEPS: usize = 8;
/// No time left is shown from less than this many seconds of steps.
const MIN_SECS: f64 = 10.0;
/// The time of the leanVRF tree over that of the leanXMSS tree, until it is measured. On an RTX 5060 Ti it is 0.009, on
/// a CPU 0.011.
const VRF_SHARE: f64 = 0.01;
/// How much of the bar the leanXMSS and the leanVRF tree get. The rest is for the last checks and storing the key.
const BAR_SHARES: (f64, f64) = (0.98, 0.01);
/// Seconds without a finished part before the view says so.
const STALLED: f64 = 300.0;

pub fn hms(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// A rounded time: `11 minutes`, `52 hours`.
pub fn amount(secs: f64) -> String {
    let count = |n: f64, unit: &str| format!("{n} {unit}{}", if n == 1.0 { "" } else { "s" });
    let (minutes, hours) = ((secs / 60.0).round(), (secs / 3600.0).round());
    if secs < 60.0 {
        "less than a minute".into()
    } else if minutes < 120.0 {
        count(minutes, "minute")
    } else if hours < 96.0 {
        count(hours, "hour")
    } else {
        count((secs / 86400.0).round(), "day")
    }
}

/// The time left as shown.
fn left_text(secs: Option<f64>) -> String {
    match secs {
        None => "estimating...".into(),
        Some(s) if s < 60.0 => amount(s),
        Some(s) => format!("about {}", amount(s)),
    }
}

/// What the view saw of one tree of the current key.
#[derive(Default)]
struct Tree {
    total: u64,
    done: u64,
    /// Nodes taken over from checkpoints.
    reused: u64,
    /// The last changes: when, and `done` after it.
    steps: VecDeque<(f64, u64)>,
}

impl Tree {
    fn observe(&mut self, now: f64, counters: &TreeProgress) {
        let (total, done, reused) = counters.read();
        if total == 0 || (total, done) == (self.total, self.done) {
            return;
        }
        (self.total, self.done, self.reused) = (total, done, reused);
        self.steps.push_back((now, done));
        while self.steps.len() > MIN_STEPS && now - self.steps[1].0 > WINDOW {
            self.steps.pop_front();
        }
    }

    fn running(&self) -> bool {
        self.done < self.total
    }

    fn finished(&self) -> bool {
        self.total > 0 && !self.running()
    }

    fn part(&self) -> f64 {
        if self.total == 0 { 0.0 } else { self.done as f64 / self.total as f64 }
    }

    /// Seconds and nodes of the last steps. The nodes from checkpoints are in the first entry, so they do not count.
    fn measured(&self) -> Option<(f64, f64)> {
        let (first, last) = (self.steps.front()?, self.steps.back()?);
        Some((last.0 - first.0, (last.1 - first.1) as f64))
    }

    /// Seconds for the whole tree at the speed of its last steps.
    fn full_secs(&self) -> Option<f64> {
        let (secs, nodes) = self.measured()?;
        (self.steps.len() >= 3 && secs >= MIN_SECS).then(|| secs / nodes * self.total as f64)
    }

    /// If the tree is building: how long no step has ended, and how long is too long.
    fn quiet(&self, now: f64) -> Option<(f64, f64)> {
        let secs = self.measured().filter(|_| self.running())?.0;
        let step = secs / (self.steps.len() - 1).max(1) as f64;
        Some((now - self.steps.back()?.0, STALLED.max(4.0 * step)))
    }
}

/// The time of the last checks and of storing the key, guessed from the time of both trees.
fn check_secs(trees: f64) -> f64 {
    (0.05 * trees).min(30.0)
}

struct State {
    passes: u32,
    /// The keys are only checked, not built: a line for this case in place of those about the build.
    checks: Option<&'static str>,
    /// Seconds per key from the station's speed test.
    estimate: Option<f64>,
    /// Which keys are stored.
    done: Vec<bool>,
    key: usize,
    key_start: f64,
    /// When a step of this key last ended.
    changed: f64,
    xmss: Tree,
    vrf: Tree,
    /// The trees build at the same time.
    parallel: bool,
    /// Seconds of each key built in this run.
    key_secs: Vec<f64>,
    /// The last key built: its index, the result and when.
    last: Option<(u32, &'static str, f64)>,
    warnings: usize,
    last_warnings: VecDeque<String>,
    mismatches: usize,
    key_percent: u32,
    all_percent: u32,
    ticks: usize,
    /// The lines on the screen.
    shown: Vec<String>,
}

impl State {
    fn new(passes: u32, estimate: Option<f64>, done: Vec<bool>) -> Self {
        Self {
            passes,
            checks: None,
            estimate,
            done,
            key: 0,
            key_start: 0.0,
            changed: 0.0,
            xmss: Tree::default(),
            vrf: Tree::default(),
            parallel: false,
            key_secs: vec![],
            last: None,
            warnings: 0,
            last_warnings: VecDeque::new(),
            mismatches: 0,
            key_percent: 0,
            all_percent: 0,
            ticks: 0,
            shown: vec![],
        }
    }

    fn start_key(&mut self, now: f64, key: usize) {
        (self.key, self.key_start, self.changed, self.key_percent) = (key, now, now, 0);
        (self.xmss, self.vrf) = (Tree::default(), Tree::default());
    }

    fn observe(&mut self, now: f64, counters: &keygen::Progress) {
        let before = (self.xmss.done, self.vrf.done);
        self.xmss.observe(now, &counters.xmss);
        self.vrf.observe(now, &counters.vrf);
        if before != (self.xmss.done, self.vrf.done) {
            self.changed = now;
        }
        self.parallel |= self.xmss.running() && self.vrf.running();
    }

    fn key_done(&mut self, now: f64, index: u32, result: &'static str) {
        // A key with nodes from checkpoints took less time than the next ones will.
        let secs = if self.xmss.reused + self.vrf.reused == 0 { Some(now - self.key_start) } else { self.projection() };
        self.key_secs.extend(secs);
        self.done[self.key] = true;
        self.last = Some((index, result, now));
    }

    /// Seconds for each tree at the measured speed.
    fn tree_secs(&self) -> (Option<f64>, Option<f64>) {
        let xmss = self.xmss.full_secs();
        (xmss, self.vrf.full_secs().or(xmss.map(|s| s * VRF_SHARE)))
    }

    /// Seconds for a whole key like this one, without checkpoints.
    fn projection(&self) -> Option<f64> {
        let (Some(x), Some(v)) = self.tree_secs() else { return None };
        let trees = if self.parallel { x.max(v) } else { x + v };
        Some(trees + check_secs(trees))
    }

    fn average(&self) -> Option<f64> {
        (!self.key_secs.is_empty()).then(|| self.key_secs.iter().sum::<f64>() / self.key_secs.len() as f64)
    }

    /// Seconds left for this key.
    fn key_left(&self, now: f64) -> Option<f64> {
        if self.done[self.key] {
            return Some(0.0);
        }
        let (x, v) = self.tree_secs();
        let checks = self.projection().map_or(30.0, check_secs);
        if self.xmss.finished() && self.vrf.finished() {
            return Some((checks - (now - self.changed)).max(0.0));
        }
        let left = |tree: &Tree, secs: Option<f64>| {
            if tree.finished() { Some(0.0) } else { secs.map(|s| s * (1.0 - tree.part())) }
        };
        match (left(&self.xmss, x), left(&self.vrf, v)) {
            (Some(x), Some(v)) if self.xmss.running() && self.vrf.running() => Some(x.max(v) + checks),
            (Some(x), Some(v)) => Some(x + v + checks),
            // Too few steps yet.
            _ => self.average().map(|s| s * (1.0 - self.key_part())),
        }
    }

    /// Seconds left for the run: this key at its measured speed, and the others at the average of the keys built, else
    /// at the speed test's estimate, else at this key's own projection.
    fn left(&self, now: f64) -> Option<f64> {
        let this = self.key_left(now)?;
        let others = self.done.iter().skip(self.key + 1).filter(|done| !**done).count();
        if others == 0 {
            return Some(this);
        }
        let per_key = self.average().or(self.estimate).or_else(|| self.projection())?;
        Some(this + per_key * others as f64)
    }

    /// How much of this key is done, 0 to 1.
    fn key_part(&self) -> f64 {
        if self.done[self.key] {
            return 1.0;
        }
        BAR_SHARES.0 * self.xmss.part() + BAR_SHARES.1 * self.vrf.part()
    }

    fn stage(&self) -> String {
        let trees = match (self.xmss.running(), self.vrf.running()) {
            _ if self.done[self.key] => return "stored".into(),
            _ if self.xmss.total + self.vrf.total == 0 => return "starting".into(),
            (true, true) => "both trees",
            (true, false) => "the tree",
            (false, _) if !self.vrf.finished() => "the VRF tree",
            _ => return "checking and storing".into(),
        };
        format!("building {trees}, {} pass{}", self.passes, if self.passes == 1 { "" } else { "es" })
    }

    /// For how long no part of the key was finished, if that is too long.
    fn stalled(&self, now: f64) -> Option<f64> {
        let trees = [self.xmss.quiet(now), self.vrf.quiet(now)];
        // Between the trees and during the last checks no tree is building.
        let other = (trees == [None, None]).then_some((now - self.changed, STALLED));
        trees
            .into_iter()
            .flatten()
            .chain(other)
            .filter(|(secs, limit)| secs >= limit)
            .map(|(secs, _)| secs)
            .reduce(f64::max)
    }

    /// The block, always [`LINES`] lines.
    fn frame(&mut self, now: f64, temp: Option<String>) -> Vec<String> {
        let keys = self.done.len();
        let stored = self.done.iter().filter(|d| **d).count();
        let part = self.key_part();
        // The small term covers sums such as 0.98 + 0.01, which can end just below 0.99.
        let percent = |x: f64, all: bool| if all { 100 } else { ((x * 100.0 + 1e-6) as u32).min(99) };
        let this = if self.done[self.key] { 0.0 } else { part };
        self.key_percent = self.key_percent.max(percent(part, self.done[self.key]));
        self.all_percent = self.all_percent.max(percent((stored as f64 + this) / keys as f64, stored == keys));
        let bar = |name: &str, percent: u32, text: &str| {
            let full = BAR * percent as usize / 100;
            format!("{name:<11}[{}{}] {percent:>3}%   {text}", "#".repeat(full), "-".repeat(BAR - full))
        };
        let last = match self.last {
            Some((index, result, at)) => format!("index {index}   {result}   finished {} ago", amount(now - at)),
            None => "none yet".into(),
        };
        let wheel = ['/', '-', '\\', '|'][self.ticks % 4];
        let doing = match self.stalled(now) {
            Some(secs) => format!("no part finished for {}", amount(secs)),
            None => "working".into(),
        };
        let all = bar("All keys", self.all_percent, &format!("key {} of {keys}", self.key + 1));
        let elapsed = match stored == keys {
            true => format!("{:<11}{}", "Elapsed", hms(now)),
            false => format!("{:<11}{:<18}Left  {}", "Elapsed", hms(now), left_text(self.left(now))),
        };
        let last = format!("{:<11}{last}", "Last key");
        let doing = format!("{wheel}  {doing}");
        let mut lines = match self.checks {
            Some(note) => vec![all, elapsed, last, String::new(), note.into(), String::new(), doing, String::new()],
            None => vec![
                all,
                bar("This key", self.key_percent, &self.stage()),
                String::new(),
                elapsed,
                format!("{:<11}{:<18}Mismatches fixed  {}", "GPU", temp.as_deref().unwrap_or("-"), self.mismatches),
                last,
                doing,
                String::new(),
            ],
        };
        lines.push(match self.warnings {
            0 => String::new(),
            n if n <= WARNINGS => format!("Warnings   {n}"),
            n => format!("Warnings   {n}, the last {WARNINGS}:"),
        });
        lines.extend(self.last_warnings.iter().cloned());
        lines.resize(LINES, String::new());
        lines
    }

    fn warn(&mut self, line: &str) {
        self.warnings += 1;
        self.last_warnings.push_back(format!("  {line}"));
        if self.last_warnings.len() > WARNINGS {
            self.last_warnings.pop_front();
        }
    }
}

/// Where the block goes.
pub struct Screen<'a> {
    pub out: Box<dyn Fn(&str) + Sync + 'a>,
    /// Rows and columns, 0 if the terminal does not say (a serial line).
    pub size: Box<dyn Fn() -> (u16, u16) + Sync + 'a>,
    pub gpu_temp: Box<dyn Fn() -> Option<String> + Sync + 'a>,
    /// The first lines of the screen, which the view then has for itself: it draws from the top left corner. Without
    /// them the block goes where the cursor is, and the lines for the terminal's history go above it.
    pub head: Vec<String>,
}

pub struct View<'a> {
    screen: Screen<'a>,
    counters: Arc<keygen::Progress>,
    t0: Instant,
    state: Mutex<State>,
}

/// Held for every write to the screen.
static DRAWING: Mutex<()> = Mutex::new(());
/// Set by the hook of [`quiet_on_panic`]: the screen belongs to the panic message.
static PANICKED: AtomicBool = AtomicBool::new(false);

/// Stops the view before a panic prints its message. For the whole process, so tests do not call it.
pub fn quiet_on_panic() {
    let print = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICKED.store(true, Ordering::SeqCst);
        // The draw in progress ends first. The wait is short in case this thread is the one that draws.
        for _ in 0..100 {
            if !matches!(DRAWING.try_lock(), Err(TryLockError::WouldBlock)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        print(info);
    }));
}

/// Whether stderr is a terminal that can show the view.
pub fn stderr_can_show() -> bool {
    let term = std::env::var("TERM").unwrap_or_default();
    let (rows, _) = crate::sys::terminal_size(2);
    crate::sys::is_tty(2) && !["", "dumb"].contains(&term.as_str()) && (rows == 0 || usize::from(rows) > LINES)
}

impl<'a> View<'a> {
    /// `done` says for each key of the run whether it is stored already. `counters` are those of the build's options.
    pub fn new(
        screen: Screen<'a>,
        counters: Arc<keygen::Progress>,
        passes: u32,
        estimate: Option<f64>,
        done: Vec<bool>,
    ) -> Self {
        Self { screen, counters, t0: Instant::now(), state: Mutex::new(State::new(passes, estimate, done)) }
    }

    /// For keys that are only checked. `note` is a line for the screen.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn checks(self, note: &'static str) -> Self {
        self.state().checks = Some(note);
        self
    }

    /// Runs `build` while a thread draws the view once a second. The thread has ended when this returns, also on an
    /// error or a panic in `build`, and the last block stays on the screen with the cursor below it.
    pub fn watch<R>(&self, build: impl FnOnce() -> R) -> R {
        std::thread::scope(|s| {
            let (stop, stopped) = channel::<()>();
            s.spawn(move || {
                while stopped.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
                    self.tick();
                }
                self.draw(&mut self.state(), "", true);
            });
            // Dropped at the end of `build` and when it panics.
            let _stop = stop;
            build()
        })
    }

    /// A panic elsewhere must not make the view fail the build.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn tick(&self) {
        let mut st = self.state();
        st.ticks += 1;
        self.draw(&mut st, "", false);
    }

    pub fn start_key(&self, key: usize) {
        let mut st = self.state();
        self.counters.reset();
        st.start_key(self.elapsed(), key);
        self.draw(&mut st, "", false);
    }

    /// The current key is stored.
    pub fn key_done(&self, index: u32, result: &'static str) {
        let mut st = self.state();
        let now = self.elapsed();
        st.observe(now, &self.counters);
        st.key_done(now, index, result);
    }

    /// Another run finished this key.
    pub fn key_skipped(&self, key: usize) {
        self.state().done[key] = true;
    }

    /// One log line of the core, and the same line as the plain output has it.
    pub fn line(&self, line: &str, full: &str) {
        let warnings =
            ["mismatch at node", "rejected checkpoint", "rejected marker", "EDAC:", "WARNING", "CPU check of node"];
        let warning = warnings.iter().any(|w| line.contains(w));
        let mut st = self.state();
        if warning {
            st.warn(line);
            st.mismatches += usize::from(line.contains("mismatch at node") && line.contains(" kept "));
        }
        if self.screen.head.is_empty() && (warning || line.contains("pubkey ")) {
            self.draw(&mut st, full, false);
        }
    }

    /// Draws the lines that changed, or all of them once a minute, in case something else wrote to the terminal. `above`
    /// goes above the block for good.
    fn draw(&self, st: &mut State, above: &str, last: bool) {
        let now = self.elapsed();
        st.observe(now, &self.counters);
        let (rows, cols) = (self.screen.size)();
        let width = if cols == 0 { WIDTH } else { WIDTH.min(usize::from(cols) - 1) };
        let mut lines = self.screen.head.clone();
        lines.extend(st.frame(now, (self.screen.gpu_temp)()));
        for l in &mut lines {
            *l = l.chars().take(width).map(|c| if (' '..='~').contains(&c) { c } else { '?' }).collect();
        }
        if last {
            let wheel = lines.len() - LINES + 6;
            lines[wheel].clear();
            let used = lines.iter().rposition(|l| !l.is_empty()).map_or(0, |i| i + 1);
            lines.truncate(used);
        }
        if rows != 0 && usize::from(rows) <= lines.len() {
            // The window became too small. The block comes back below when there is room again.
            st.shown.clear();
            if !above.is_empty() {
                self.put(&format!("{above}\n"));
            }
            return;
        }
        let mut s = match (self.screen.head.is_empty(), st.shown.len()) {
            (false, _) => "\x1b[H".to_string(),
            (true, 0) => String::new(),
            (true, n) => format!("\r\x1b[{n}A"),
        };
        if !above.is_empty() {
            s += &format!("\x1b[J{above}\n");
        }
        let all = last || !above.is_empty() || st.shown.is_empty() || st.ticks.is_multiple_of(60);
        for (i, l) in lines.iter().enumerate() {
            if all || st.shown[i] != *l {
                s += &format!("{l}\x1b[K");
            }
            s.push('\n');
        }
        if all {
            s += "\x1b[J";
        }
        self.put(&s);
        st.shown = lines;
    }

    fn put(&self, text: &str) {
        let _drawing = DRAWING.lock().unwrap_or_else(|e| e.into_inner());
        if !PANICKED.load(Ordering::SeqCst) {
            (self.screen.out)(text);
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn mismatches(&self) -> usize {
        self.state().mismatches
    }

    /// How many warnings came, and the last ones in full, for the screen after the block.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn warnings(&self) -> (usize, Vec<String>) {
        let st = self.state();
        (st.warnings, st.last_warnings.iter().map(|l| l.trim_start().to_string()).collect())
    }

    pub fn elapsed(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: f64 = 3600.0;

    fn state(keys: usize, estimate: Option<f64>) -> (State, keygen::Progress) {
        (State::new(2, estimate, vec![false; keys]), keygen::Progress::default())
    }

    /// Builds `tree` to its end, `nodes` every `secs`; returns the time after it.
    fn build(st: &mut State, c: &keygen::Progress, vrf: bool, mut now: f64, nodes: u64, secs: f64) -> f64 {
        let tree = if vrf { &c.vrf } else { &c.xmss };
        while tree.read().1 < tree.read().0 {
            tree.add(nodes);
            now += secs;
            st.observe(now, c);
        }
        now
    }

    fn number(line: &str) -> u32 {
        line.split('%').next().unwrap().rsplit(' ').next().unwrap().parse().unwrap()
    }

    #[test]
    fn times_are_rounded() {
        assert_eq!(hms(3725.0), "1:02:05");
        for (secs, text) in [
            (0.0, "less than a minute"),
            (59.9, "less than a minute"),
            (60.0, "about 1 minute"),
            (14.4 * 60.0, "about 14 minutes"),
            (119.4 * 60.0, "about 119 minutes"),
            (119.6 * 60.0, "about 2 hours"),
            (52.3 * HOUR, "about 52 hours"),
            (120.0 * HOUR, "about 5 days"),
        ] {
            assert_eq!(left_text(Some(secs)), text);
        }
        assert_eq!(left_text(None), "estimating...");
    }

    #[test]
    fn the_bars_never_go_back_and_are_full_only_when_stored() {
        let (mut st, c) = state(2, None);
        let (mut now, mut all) = (0.0, 0);
        for key in 0..2 {
            c.reset();
            st.start_key(now, key);
            let mut this = 0;
            c.xmss.start(1000, 0);
            for step in 0..220 {
                if step == 100 {
                    c.vrf.start(1000, 0);
                }
                if step < 200 {
                    if step < 100 { &c.xmss } else { &c.vrf }.add(10);
                }
                now += 1.0;
                st.observe(now, &c);
                let f = st.frame(now, None);
                assert_eq!(f.len(), LINES);
                assert!(f.iter().all(|l| l.len() <= WIDTH && l.is_ascii()), "{f:?}");
                assert!(number(&f[0]) >= all && number(&f[1]) >= this, "{f:?}");
                (all, this) = (number(&f[0]), number(&f[1]));
                assert!(all < 100 && this < 100, "{f:?}");
            }
            assert_eq!(this, 99, "both trees are done, the key is not stored");
            assert!(st.frame(now, None)[1].contains("checking and storing"));
            st.key_done(now, 7, "OK");
            assert_eq!(number(&st.frame(now, None)[1]), 100);
        }
        let f = st.frame(now, Some("71 C".into()));
        assert_eq!(number(&f[0]), 100);
        assert!(
            !f[3].contains("Left")
                && f[4].contains("71 C")
                && f[5].contains("index 7   OK   finished less than a minute ago"),
            "{f:?}"
        );
    }

    #[test]
    fn checks_show_no_build() {
        let (mut st, _) = state(3, None);
        st.checks = Some("A note.");
        for key in 0..2 {
            st.start_key(key as f64 * 10.0, key);
            st.key_done(key as f64 * 10.0 + 10.0, key as u32, "OK");
        }
        st.start_key(20.0, 2);
        let f = st.frame(20.0, None);
        assert_eq!(f.len(), LINES);
        assert!(f[0].contains(" 66%   key 3 of 3") && f[1].contains("Left  less than a minute"), "{f:?}");
        assert!(f[2].contains("index 1   OK") && f[4] == "A note." && f[6].ends_with("  working"), "{f:?}");
        assert!(!f.iter().any(|l| l.contains("GPU") || l.contains("This key")), "{f:?}");
    }

    #[test]
    fn the_time_left_covers_both_trees_the_checks_and_the_other_keys() {
        let (mut st, c) = state(3, None);
        st.start_key(0.0, 0);
        c.xmss.start(1000, 0);
        st.observe(0.0, &c);
        assert_eq!(st.left(0.0), None);
        for i in 1..=100 {
            c.xmss.add(5);
            st.observe(f64::from(i) * 10.0, &c);
        }
        // 2 s a node: 1000 s for the rest of the tree, 20 s for the VRF tree, 30 s for the checks.
        let close = |got: Option<f64>, want: f64| assert!((got.unwrap() - want).abs() < 1.0, "{got:?}, not {want}");
        close(st.key_left(1000.0), 1050.0);
        close(st.left(1000.0), 1050.0 + 2.0 * 2050.0);
        // The speed test's estimate comes before this key's projection, and the average of the built keys before both.
        st.estimate = Some(4000.0);
        close(st.left(1000.0), 1050.0 + 2.0 * 4000.0);
        let now = build(&mut st, &c, false, 1000.0, 5, 10.0);
        c.vrf.start(100, 0);
        st.observe(now, &c);
        let now = build(&mut st, &c, true, now, 10, 30.0);
        close(st.key_left(now), 30.0);
        close(st.key_left(now + 100.0), 0.0);
        st.key_done(2400.0, 0, "OK");
        c.reset();
        st.start_key(2400.0, 1);
        close(st.left(2400.0), 2.0 * 2400.0);
        // Another run finished the last key.
        st.done[2] = true;
        close(st.left(2400.0), 2400.0);
    }

    #[test]
    fn trees_that_build_together_do_not_add_up() {
        let (mut st, c) = state(1, None);
        st.start_key(0.0, 0);
        c.xmss.start(1000, 0);
        c.vrf.start(1000, 0);
        for i in 0..100 {
            c.xmss.add(2);
            c.vrf.add(5);
            st.observe(f64::from(i) * 2.0, &c);
        }
        assert!((st.key_left(198.0).unwrap() - 830.0).abs() < 1.0);
        assert!(st.stage().contains("both trees"));
    }

    #[test]
    fn nodes_from_checkpoints_do_not_skew_the_time_left() {
        let (mut st, c) = state(2, None);
        st.start_key(0.0, 0);
        // 90% is there. The rest takes 2 s a node.
        c.xmss.start(1000, 900);
        st.observe(0.0, &c);
        assert_eq!(st.left(0.0), None);
        for i in 1..=10 {
            c.xmss.add(5);
            st.observe(f64::from(i) * 10.0, &c);
        }
        let left = st.key_left(100.0).unwrap();
        assert!((left - 150.0).abs() < 1.0, "{left}");
        // The key takes 220 s, a whole one 2050 s.
        let now = build(&mut st, &c, false, 100.0, 5, 10.0);
        c.vrf.start(10, 0);
        c.vrf.add(10);
        st.observe(now + 20.0, &c);
        st.key_done(now + 20.0, 0, "OK");
        assert!((st.average().unwrap() - 2050.0).abs() < 1.0, "{:?}", st.average());
        // A key that was all there says nothing about the next one.
        let (mut st, c) = state(2, None);
        st.start_key(0.0, 0);
        c.xmss.start(1000, 1000);
        c.vrf.start(10, 10);
        st.observe(1.0, &c);
        st.key_done(2.0, 0, "OK");
        assert_eq!((st.average(), st.left(2.0)), (None, None));
    }

    #[test]
    fn the_speed_is_that_of_the_last_steps() {
        let (mut st, c) = state(1, None);
        st.start_key(0.0, 0);
        c.xmss.start(100_000, 0);
        for i in 1..=1000 {
            c.xmss.add(10);
            st.observe(f64::from(i), &c);
        }
        // Four times slower from here on.
        for i in 1..=100 {
            c.xmss.add(10);
            st.observe(1000.0 + f64::from(i) * 4.0, &c);
        }
        let full = st.xmss.full_secs().unwrap();
        assert!((full - 40_000.0).abs() < 1.0, "{full}");
        assert!(st.xmss.steps.len() < 100);
    }

    #[test]
    fn a_stalled_build_says_so() {
        let (mut st, c) = state(1, None);
        st.start_key(0.0, 0);
        let doing = |st: &mut State, now: f64| st.frame(now, None)[6].clone();
        assert_eq!(doing(&mut st, 299.0), "/  working");
        assert_eq!(doing(&mut st, 301.0), "/  no part finished for 5 minutes");
        // Steps of 200 s: 800 s are not too long.
        c.xmss.start(1000, 0);
        for i in 1..=10 {
            c.xmss.add(10);
            st.observe(f64::from(i) * 200.0, &c);
        }
        assert_eq!(doing(&mut st, 2700.0), "/  working");
        assert_eq!(doing(&mut st, 2900.0), "/  no part finished for 15 minutes");
        // The other tree goes on.
        c.vrf.start(1000, 0);
        c.vrf.add(1);
        st.observe(2900.0, &c);
        assert_eq!(doing(&mut st, 2900.0), "/  no part finished for 15 minutes");
        c.xmss.add(10);
        st.observe(2901.0, &c);
        assert_eq!(doing(&mut st, 2901.0), "/  working");
    }

    /// What a terminal shows after `text`, with the few codes that the view uses.
    fn screen(text: &str) -> Vec<String> {
        let (mut rows, mut row, mut col) = (vec![vec![]], 0usize, 0usize);
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            match c {
                '\r' => col = 0,
                '\n' => (row, col) = (row + 1, 0),
                '\x1b' => {
                    assert_eq!(chars.next(), Some('['));
                    let mut n = 0;
                    let mut code = chars.next().unwrap();
                    while let Some(digit) = code.to_digit(10) {
                        n = n * 10 + digit as usize;
                        code = chars.next().unwrap();
                    }
                    match code {
                        'A' => row -= n,
                        'H' => (row, col) = (0, 0),
                        'K' => rows[row].truncate(col),
                        'J' => {
                            rows[row].truncate(col);
                            rows.truncate(row + 1);
                        }
                        c => panic!("{c}"),
                    }
                }
                c => {
                    if col < rows[row].len() {
                        rows[row][col] = c
                    } else {
                        rows[row].push(c)
                    }
                    col += 1;
                }
            }
            if row >= rows.len() {
                rows.resize(row + 1, vec![]);
            }
        }
        rows.into_iter().map(|r| r.into_iter().collect()).collect()
    }

    fn view(text: &Mutex<String>, rows: u16, head: Vec<String>) -> View<'_> {
        let screen = Screen {
            out: Box::new(|s| text.lock().unwrap().push_str(s)),
            size: Box::new(move || (rows, 80)),
            gpu_temp: Box::new(|| None),
            head,
        };
        View::new(screen, Arc::default(), 1, None, vec![false; 2])
    }

    #[test]
    fn the_block_stays_in_place_and_the_history_goes_above_it() {
        for head in [vec![], vec!["HEAD".to_string(), String::new()]] {
            let text = Mutex::new(String::new());
            let v = view(&text, 25, head.clone());
            let block = head.len() + LINES + 1;
            v.start_key(0);
            assert_eq!(screen(&text.lock().unwrap()).len(), block);
            for _ in 0..130 {
                v.tick();
            }
            assert_eq!(screen(&text.lock().unwrap()).len(), block);
            for i in 0..5 {
                v.line(&format!("xmss: rejected checkpoint: \u{e9}{i}\x1b"), &format!("[full] rejected {i}"));
            }
            v.line("xmss: mismatch at node 5 (unit 0): kept 00, the value of 3 of 4 builds", "[full] kept");
            v.line("xmss: 1/4 units accepted, chunk build 1/4", "[full] units");
            v.line("pubkey 1234", "[full] pubkey 1234");
            v.tick();
            let rows = screen(&text.lock().unwrap());
            let above = if head.is_empty() { 7 } else { 0 };
            assert_eq!(rows.len(), block + above, "{rows:#?}");
            assert_eq!(rows.iter().filter(|r| r.starts_with("[full]")).count(), above);
            assert!(!rows.contains(&"[full] units".to_string()));
            assert_eq!(rows.iter().filter(|r| r.starts_with("All keys")).count(), 1);
            let block = &rows[above + head.len()..];
            assert_eq!(block[8], "Warnings   6, the last 3:");
            assert_eq!(block[9], "  xmss: rejected checkpoint: ?3?");
            assert!(block[11].contains("mismatch at node 5") && block[4].ends_with("Mismatches fixed  1"));
            assert_eq!(v.mismatches(), 1);
        }
    }

    #[test]
    fn a_window_that_is_too_small_gets_the_history_only() {
        let text = Mutex::new(String::new());
        let v = view(&text, LINES as u16, vec![]);
        v.start_key(0);
        v.line("pubkey 1234", "pubkey 1234");
        assert_eq!(*text.lock().unwrap(), "pubkey 1234\n");
    }

    /// Runs only inside [`a_panic_prints_below_the_block`], in a process of its own.
    #[test]
    #[ignore = "it panics"]
    fn panic_child() {
        quiet_on_panic();
        let text = Mutex::new(String::new());
        let mut v = view(&text, 25, vec![]);
        v.screen.out = Box::new(|s| eprint!("{s}"));
        v.watch(|| {
            v.start_key(0);
            std::thread::sleep(Duration::from_millis(1100));
            panic!("the message");
        });
    }

    #[test]
    fn a_panic_prints_below_the_block() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture", "progress::tests::panic_child"])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let (block, message) = err.split_once("the message").expect(&err);
        assert!(!out.status.success() && block.contains("All keys") && !message.contains('\x1b'), "{err}");
    }

    #[test]
    fn the_view_has_ended_after_an_error_and_a_panic() {
        for panics in [false, true] {
            let text = Mutex::new(String::new());
            let v = view(&text, 25, vec![]);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                v.watch(|| {
                    v.start_key(0);
                    v.line("EDAC: 1 corrected", "EDAC: 1 corrected");
                    if panics {
                        panic!("the panic of this test");
                    }
                    Err::<(), _>("why")
                })
            }));
            assert_eq!(r.is_err(), panics);
            let out = std::mem::take(&mut *text.lock().unwrap());
            let rows = screen(&out);
            // The cursor is on the line below the last warning, and the wheel is gone.
            assert_eq!(rows[rows.len() - 2..], ["  EDAC: 1 corrected", ""], "{rows:#?}");
            assert!(!rows.iter().any(|r| r.contains("working")), "{rows:#?}");
        }
    }
}
