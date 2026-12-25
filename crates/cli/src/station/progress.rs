//! The progress screen: the core's log lines, read for their numbers, shown as one status line per update.

use std::sync::Mutex;
use std::time::Instant;

use super::host::Host;
use super::term::Term;

#[derive(Default)]
struct Now {
    key: usize,
    keys: usize,
    path: String,
    tree: String,
    units: String,
    chunk: String,
    tree_eta: f64,
    mismatches: usize,
    key_start: Option<Instant>,
    done_secs: Vec<f64>,
}

pub struct Progress<'a> {
    term: &'a dyn Term,
    host: &'a dyn Host,
    passes: u32,
    /// Seconds per key before one is done: the estimate from the speed test.
    estimate: f64,
    t0: Instant,
    now: Mutex<Now>,
}

pub fn hms(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// `"12/64"` after `prefix` in `line`, as the text up to the next comma.
fn field<'l>(line: &'l str, prefix: &str) -> Option<&'l str> {
    let rest = &line[line.find(prefix)? + prefix.len()..];
    Some(rest.split([',', ' ']).next().unwrap_or(rest))
}

impl<'a> Progress<'a> {
    pub fn new(term: &'a dyn Term, host: &'a dyn Host, passes: u32, estimate: f64, keys: usize) -> Self {
        Self { term, host, passes, estimate, t0: Instant::now(), now: Mutex::new(Now { keys, ..Now::default() }) }
    }

    pub fn start_key(&self, key: usize, path: &str) {
        let mut n = self.now.lock().unwrap();
        (n.key, n.path, n.tree, n.units, n.chunk, n.tree_eta) =
            (key, path.into(), String::new(), String::new(), String::new(), 0.0);
        n.key_start = Some(Instant::now());
        self.term.out(&format!("\n-- key {}/{}: {path}\n", key + 1, n.keys));
    }

    pub fn key_done(&self, skipped: bool) {
        let mut n = self.now.lock().unwrap();
        if !skipped && let Some(t) = n.key_start.take() {
            n.done_secs.push(t.elapsed().as_secs_f64());
        }
    }

    /// One log line of the core.
    pub fn line(&self, line: &str) {
        let mut n = self.now.lock().unwrap();
        if line.contains("units accepted, chunk build") {
            n.tree = line.split(':').next().unwrap_or("").to_string();
            n.units = field(line, ": ").unwrap_or("").to_string();
            n.chunk = field(line, "chunk build ").unwrap_or("").to_string();
            n.tree_eta = field(line, "eta ").and_then(|s| s.parse().ok()).unwrap_or(0.0);
            let status = self.status(&n);
            drop(n);
            self.term.out(&format!("{status}\n"));
            return;
        }
        if line.contains("mismatch at node") && line.contains(" kept ") {
            n.mismatches += 1;
        }
        drop(n);
        // Only the lines an operator can act on or must see; the full log is in the manifest.
        let keep = ["reused", "rejected", "earlier run", "mismatch", "verified", "pubkey", "EDAC", "passes,"];
        if keep.iter().any(|k| line.contains(k)) {
            let short = line.split(" | ").next().unwrap_or(line);
            self.term.out(&format!("   {short}\n"));
        }
    }

    fn status(&self, n: &Now) -> String {
        let elapsed = self.t0.elapsed().as_secs_f64();
        let per_key = if n.done_secs.is_empty() {
            self.estimate
        } else {
            n.done_secs.iter().sum::<f64>() / n.done_secs.len() as f64
        };
        let left = n.tree_eta + per_key * (n.keys.saturating_sub(n.key + 1)) as f64;
        let temp = self.host.gpu_temp().map(|t| format!(" | GPU {t}")).unwrap_or_default();
        format!(
            "key {}/{} | {} units {} chunk {} | {} pass{} | mismatches fixed {}{temp} | elapsed {} left ~{}",
            n.key + 1,
            n.keys,
            n.tree,
            n.units,
            n.chunk,
            self.passes,
            if self.passes == 1 { "" } else { "es" },
            n.mismatches,
            hms(elapsed),
            hms(left)
        )
    }

    pub fn mismatches(&self) -> usize {
        self.now.lock().unwrap().mismatches
    }

    pub fn elapsed(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields() {
        let l = "xmss: 12/64 units accepted, chunk build 3/10, 2 passes, 40 s, eta 120 s";
        assert_eq!(field(l, ": "), Some("12/64"));
        assert_eq!(field(l, "chunk build "), Some("3/10"));
        assert_eq!(field(l, "eta "), Some("120"));
        assert_eq!(hms(3725.0), "1:02:05");
    }
}
