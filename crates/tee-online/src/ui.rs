//! The window: plain lines on stdin and stdout, 80 x 25. A screen that only changes its numbers is not cleared, so a letter
//! that is typed meanwhile stays.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// What a closed window leaves behind. The handler of Ctrl-C can only write a constant.
#[derive(Clone, Copy)]
pub enum Left {
    Nothing = 0,
    Queue = 1,
    Machine = 2,
    Unknown = 3,
}

const LEFT: [&str; 4] = [
    "\n",
    "\nYou are still in the queue. The machine can start at any time. From then on it costs money.\n",
    "\nThe machine still runs and costs money.\n",
    "\nGoogle has not confirmed yet that the machine is deleted.\n",
];
static LEFT_NOW: AtomicUsize = AtomicUsize::new(0);
/// The process id of the gcloud that runs now, or 0. It must not outlive the window.
pub static CHILD: AtomicI32 = AtomicI32::new(0);

fn say_left() {
    let text = LEFT[LEFT_NOW.load(Ordering::Relaxed)].as_bytes();
    let child = CHILD.load(Ordering::Relaxed);
    // Only functions that a signal handler may call.
    unsafe {
        if child > 0 {
            libc::kill(child, libc::SIGTERM);
        }
        libc::write(1, text.as_ptr().cast(), text.len());
    }
}

extern "C" fn on_interrupt(_: libc::c_int) {
    say_left();
    unsafe { libc::_exit(130) }
}

#[derive(Clone, Default)]
pub struct Screen {
    pub title: String,
    pub body: Vec<String>,
    /// What the tool does now, behind a moving sign.
    pub busy: Option<String>,
    /// The keys, on the last line.
    pub keys: String,
}

const SIGNS: [char; 4] = ['/', '-', '\\', '|'];

impl Screen {
    /// The lines of the window. The last one has the cursor.
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![format!("==== pqkeygen-tee ==== {}", self.title), String::new()];
        v.extend(self.body.iter().cloned());
        if self.busy.is_some() || !self.keys.is_empty() {
            v.push(String::new());
        }
        v.extend(self.busy.as_ref().map(|b| format!("{}  {b}", SIGNS[0])));
        if !self.keys.is_empty() {
            v.push(format!("{}: ", self.keys));
        }
        // Names of sticks and texts of gcloud end up here.
        v.iter().map(|l| l.chars().map(|c| if c.is_control() { '?' } else { c }).collect()).collect()
    }

    fn busy_row(&self) -> Option<usize> {
        self.busy.as_ref().map(|_| self.lines().len() - usize::from(!self.keys.is_empty()))
    }
}

pub struct Ui {
    tty: bool,
    shown: RefCell<Screen>,
    sign: Cell<usize>,
    turned: Cell<Option<Instant>>,
    typed: RefCell<Vec<u8>>,
    answers: RefCell<VecDeque<String>>,
    /// Until then no answer counts.
    deaf: Cell<Option<Instant>>,
    pub ended: Cell<bool>,
}

fn out(text: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(text.as_bytes()).and_then(|_| o.flush());
}

/// Rows and columns of the window, 0 if it does not say.
fn size() -> (usize, usize) {
    let mut w: libc::winsize = unsafe { std::mem::zeroed() };
    unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut w) };
    (w.ws_row.into(), w.ws_col.into())
}

impl Ui {
    pub fn new() -> Self {
        let handler = on_interrupt as extern "C" fn(libc::c_int);
        unsafe { libc::signal(libc::SIGINT, handler as libc::sighandler_t) };
        Self {
            tty: unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 },
            shown: RefCell::default(),
            sign: Cell::new(0),
            turned: Cell::new(None),
            typed: RefCell::default(),
            answers: RefCell::default(),
            deaf: Cell::new(None),
            ended: Cell::new(false),
        }
    }

    pub fn left(&self, what: Left) {
        LEFT_NOW.store(what as usize, Ordering::Relaxed);
    }

    /// Shows a screen. An answer that was typed for another title or other keys does not count for it.
    pub fn show(&self, s: Screen) {
        let same = {
            let old = self.shown.borrow();
            old.title == s.title && old.keys == s.keys
        };
        if !same {
            self.forget_typed();
            self.deaf.set(None);
        }
        self.draw(s);
    }

    /// The same for the question that costs money. Here every change of the text is a new question, and for a second no answer
    /// counts: somebody who presses Enter twice has not read it.
    pub fn show_question(&self, s: Screen) {
        if self.shown.borrow().lines() != s.lines() {
            self.forget_typed();
            self.deaf.set(Some(Instant::now() + Duration::from_secs(1)));
        }
        self.draw(s);
    }

    /// Throws away what was typed until now: whole answers, half ones, and what the terminal still has.
    fn forget_typed(&self) {
        while !self.ended.get() && self.read(0) {}
        if self.tty {
            // A line without Enter is still in the terminal.
            unsafe { libc::tcflush(0, libc::TCIFLUSH) };
        }
        self.typed.borrow_mut().clear();
        self.answers.borrow_mut().clear();
    }

    fn draw(&self, s: Screen) {
        let (old, new) = (self.shown.replace(s.clone()), s.lines());
        let was = old.lines();
        if was == new {
            return;
        }
        let same = old.title == s.title && old.keys == s.keys && was.len() == new.len();
        let changed = || new.iter().enumerate().filter(|(i, l)| was.get(*i) != Some(l));
        if !self.tty {
            let part: Vec<&str> =
                if same { changed().map(|l| &l.1[..]).collect() } else { new.iter().map(|l| &l[..]).collect() };
            return out(&format!("{}\n", part.join("\n")));
        }
        let (rows, cols) = size();
        if same && new.len() <= rows && new.iter().all(|l| l.chars().count() <= cols) {
            for (i, l) in changed() {
                out(&format!("\x1b7\x1b[{};1H{l}\x1b[K\x1b8", i + 1));
            }
        } else {
            out(&format!("\x1b[2J\x1b[H{}", new.join("\n")));
        }
    }

    pub fn beep(&self) {
        if self.tty {
            out("\x07");
        }
    }

    /// Turns the sign and takes what was typed. It returns after at most a tenth of a second.
    pub fn tick(&self) {
        if self.tty && self.turned.get().is_none_or(|t| t.elapsed() >= Duration::from_millis(200)) {
            self.turned.set(Some(Instant::now()));
            self.sign.set(self.sign.get() + 1);
            let row = self.shown.borrow().busy_row();
            if let Some(row) = row.filter(|r| *r <= size().0) {
                out(&format!("\x1b7\x1b[{row};1H{}\x1b8", SIGNS[self.sign.get() % SIGNS.len()]));
            }
        }
        if self.ended.get() {
            return std::thread::sleep(Duration::from_millis(100));
        }
        self.read(100_000);
        if self.shown.borrow().keys.contains("[c]") && self.answers.borrow().iter().any(|a| a.eq_ignore_ascii_case("c"))
        {
            self.close();
        }
    }

    /// Takes what was typed, after at most `micros`. `false` if there was nothing.
    fn read(&self, micros: libc::suseconds_t) -> bool {
        let mut wait = libc::timeval { tv_sec: 0, tv_usec: micros };
        // select, because poll does not work on every terminal of macOS.
        let ready = unsafe {
            let mut fds: libc::fd_set = std::mem::zeroed();
            libc::FD_SET(0, &mut fds);
            let none = std::ptr::null_mut();
            libc::select(1, &mut fds, none, none, &mut wait)
        };
        if ready < 1 {
            return false;
        }
        let mut b = [0u8; 256];
        let n = unsafe { libc::read(0, b.as_mut_ptr().cast(), b.len()) };
        if n <= 0 {
            self.ended.set(true);
            return false;
        }
        let mut typed = self.typed.borrow_mut();
        typed.extend_from_slice(&b[..n as usize]);
        while let Some(end) = typed.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = typed.drain(..=end).collect();
            self.answers.borrow_mut().push_back(String::from_utf8_lossy(&line).trim().to_string());
        }
        // A runaway input is no answer.
        if typed.len() > 4096 {
            typed.clear();
        }
        true
    }

    /// Ends the program and leaves everything as it is.
    pub fn close(&self) -> ! {
        say_left();
        std::process::exit(0)
    }

    /// Waits for an answer, at most `time`.
    pub fn wait(&self, time: Duration) -> Option<String> {
        let start = Instant::now();
        loop {
            if self.deaf.get().is_some_and(|t| Instant::now() < t) {
                if !self.answers.borrow().is_empty() {
                    self.answers.borrow_mut().clear();
                    self.echoed();
                    return None;
                }
            } else if let Some(a) = self.answers.borrow_mut().pop_front() {
                self.echoed();
                return Some(a);
            }
            if start.elapsed() >= time {
                return None;
            }
            self.tick();
        }
    }

    /// The terminal has shown an answer and moved the cursor to the next line. The next screen starts from nothing.
    fn echoed(&self) {
        self.shown.replace(Screen::default());
    }

    /// Shows a question and waits for the answer. Without a terminal to ask, the program ends.
    pub fn ask(&self, s: Screen) -> String {
        self.forget_typed();
        self.deaf.set(None);
        self.draw(s);
        loop {
            if let Some(a) = self.wait(Duration::from_secs(1)) {
                return a;
            }
            if self.ended.get() && self.answers.borrow().is_empty() {
                self.close();
            }
        }
    }
}

/// `text` in lines of at most `width` characters. A line of it begins a new one.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = vec![];
    for line in text.lines() {
        let first = lines.len();
        for word in line.split_whitespace() {
            match lines[first..].last_mut() {
                Some(l) if l.chars().count() + 1 + word.chars().count() <= width => *l = format!("{l} {word}"),
                _ => lines.push(word.into()),
            }
        }
    }
    lines
}

/// `00:41:07`.
pub fn clock(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

fn local(time: u64) -> libc::tm {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = time as libc::time_t;
    unsafe { libc::localtime_r(&t, &mut tm) };
    tm
}

/// `14:02`, in the time of this computer.
pub fn hour(time: u64) -> String {
    let t = local(time);
    format!("{:02}:{:02}", t.tm_hour, t.tm_min)
}

/// `20:14 today`, `20:14 tomorrow` or `Thursday 15:20`.
pub fn when(time: u64, now: u64) -> String {
    const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    let (day, h) = (|t: u64| (local(t).tm_year, local(t).tm_yday), hour(time));
    if day(time) == day(now) {
        format!("{h} today")
    } else if day(time) == day(now + 86400) {
        format!("{h} tomorrow")
    } else {
        format!("{} {h}", DAYS[local(time).tm_wday.clamp(0, 6) as usize])
    }
}

/// `about 5 hours`, `about 20 minutes`.
pub fn about(secs: u64) -> String {
    let of = |n: u64, unit: &str| format!("about {n} {unit}{}", if n == 1 { "" } else { "s" });
    match secs {
        0..5400 => of((secs + 30).div_euclid(60).max(1), "minute"),
        _ => of((secs + 1800) / 3600, "hour"),
    }
}

/// `5 hours and 40 minutes`, never more than there are.
pub fn left(secs: u64) -> String {
    let of = |n: u64, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    match (secs / 3600, secs / 60 % 60) {
        (0, m) => of(m, "minute"),
        (h, m) => format!("{} and {}", of(h, "hour"), of(m, "minute")),
    }
}

/// `2026-12-29 14:34`, in the time of this computer.
pub fn date(time: u64) -> String {
    let t = local(time);
    format!("{}-{:02}-{:02} {}", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, hour(time))
}

/// `57 GB`, `9.1 GB`, `120 MB`.
pub fn gb(bytes: u64) -> String {
    match bytes {
        0..1_000_000_000 => format!("{} MB", bytes / 1_000_000),
        1_000_000_000..10_000_000_000 => format!("{:.1} GB", bytes as f64 / 1e9),
        _ => format!("{} GB", bytes / 1_000_000_000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_sizes() {
        assert_eq!((clock(2467).as_str(), clock(360_000).as_str()), ("00:41:07", "100:00:00"));
        assert_eq!(about(20), "about 1 minute");
        assert_eq!((about(300).as_str(), about(5399).as_str()), ("about 5 minutes", "about 90 minutes"));
        assert_eq!(about(34 * 3600), "about 34 hours");
        assert_eq!((gb(120_500_000).as_str(), gb(9_140_000_000).as_str()), ("120 MB", "9.1 GB"));
        assert_eq!(gb(57_900_000_000), "57 GB");
        assert_eq!((left(20_459).as_str(), left(3600).as_str()), ("5 hours and 40 minutes", "1 hour and 0 minutes"));
        assert!(date(1_798_554_840).starts_with("2026-12-"));
        let now = 1_798_300_000;
        assert!(when(now, now).ends_with(" today"));
        assert!(when(now + 86400, now).ends_with(" tomorrow"));
        assert!(when(now + 3 * 86400, now).contains("day "));
    }

    #[test]
    fn a_screen_has_no_control_characters() {
        let s = Screen { body: vec!["a\x1b[2J\u{9b}b\r".into()], ..Screen::default() };
        assert_eq!(s.lines()[2], "a?[2J?b?");
        assert_eq!(wrap("one two  three", 7), ["one two", "three"]);
    }
}
