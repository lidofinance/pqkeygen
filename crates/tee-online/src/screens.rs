//! Every text for the operator. `docs/tee-screens.txt` has the same screens, and a test compares them.
//!
//! One short sentence for one action or one fact. A line says what to do, what happens or what is wrong.

use pqkeygen_tee::attest::Refused;
use pqkeygen_tee::ticket::short_id;

use crate::cloud::Piece;
use crate::gcloud::Fail;
use crate::state::End;
use crate::ui::{Screen, about, clock, date, gb, hour, left, when, wrap};

/// Bytes of a full key on the stick: 10,485,762 and 2,621,442 for the caches, its record, and the blocks of the stick.
pub const KEY_BYTES: u64 = 13_300_000;
/// Measured on 2026-12-29 on Google's H100: 12 min 57 s for a full key with two passes.
pub const KEY_SECS: u64 = 780;
/// More are not ready before Google deletes the machine.
pub const MAX_KEYS: usize = 300;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const RUNNING: &str = "[c] close the window   [d] delete the machine";

fn screen(title: &str, body: &str, busy: Option<&str>, keys: &str) -> Screen {
    Screen {
        title: title.into(),
        body: body.trim_end().lines().map(Into::into).collect(),
        busy: busy.map(Into::into),
        keys: keys.into(),
    }
}

/// `40 of 150 keys`, `1 key`.
fn keys(n: usize) -> String {
    format!("{n} key{}", if n == 1 { "" } else { "s" })
}

fn run_hours(n: usize) -> String {
    // An hour for the start and the way to the station.
    about(n as u64 * KEY_SECS + 3600)
}

/// One line of a list: whether it is good, what it is, and the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// `None` for a remark that stops nobody.
    pub good: Option<bool>,
    pub name: &'static str,
    pub text: String,
}

impl Item {
    pub fn ok(name: &'static str, text: impl Into<String>) -> Self {
        Self { good: Some(true), name, text: text.into() }
    }
    pub fn no(name: &'static str, text: impl Into<String>) -> Self {
        Self { good: Some(false), name, text: text.into() }
    }
    pub fn note(name: &'static str, text: impl Into<String>) -> Self {
        Self { good: None, name, text: text.into() }
    }
}

fn list(items: &[Item]) -> String {
    let mut out = String::new();
    for i in items {
        let sign = match i.good {
            Some(true) => "OK",
            Some(false) => "NO",
            None => "--",
        };
        for (n, l) in wrap(&i.text, 56).iter().enumerate() {
            let (sign, name) = if n == 0 { (sign, i.name) } else { ("", "") };
            out += &format!("  {sign:<3}  {name:<15}{l}\n");
        }
    }
    out
}

/// What the tool found on the stick for the start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validators {
    None,
    Bad(String),
    Some { count: usize, network: String, file: String },
}

pub fn validators(v: &Validators) -> Item {
    const NAME: &str = "validators";
    match v {
        Validators::None => {
            Item::note(NAME, "no validators.json on the stick. Put it on now, or type the numbers at the station")
        }
        Validators::Bad(why) => Item::no(NAME, why.clone()),
        Validators::Some { count, file, .. } if *count > MAX_KEYS => {
            Item::no(NAME, format!("{count} in {file}. One machine makes at most {MAX_KEYS} keys"))
        }
        Validators::Some { count, network, file } => {
            let mut hours = run_hours(*count);
            hours[..1].make_ascii_uppercase();
            Item::ok(NAME, format!("{count}, {network}, from {file}. {hours}"))
        }
    }
}

pub fn room(name: &'static str, disk: &str, free: u64, need: Option<u64>) -> Item {
    let disk = if disk.is_empty() { String::new() } else { format!("{disk}, ") };
    match need {
        Some(n) if free < n => Item::no(name, format!("{disk}{} free, {} needed", gb(free), gb(n))),
        Some(n) => Item::ok(name, format!("{disk}{} free, {} needed", gb(free), gb(n))),
        None => Item::ok(name, format!("{disk}{} free, {} needed for each key", gb(free), gb(KEY_BYTES))),
    }
}

/// O1.
pub fn start(items: &[Item], later: bool, sticks: &[String]) -> Screen {
    let ready = if later {
        "  the KEYSTORE stick of this run, and both passwords\n"
    } else {
        "  an empty stick for the KEYSTORE stick. The station erases it\n  paper, and two new passwords of 12 characters or more\n"
    };
    let body = format!(
        "Makes post-quantum validator keys on a rented machine at Google.
For devnets and testnets, not for mainnet. Your mnemonic stays on your station.

{}
Have these ready:

  the offline station of release {VERSION}
{ready}
First this computer sends the program for the machine to your project, 41 MB.

The machine costs money while it runs, also while it waits for you. You have 6
hours to go to the station and come back. The machine deletes itself after 3
days at the latest.
",
        list(items)
    );
    let good = items.iter().all(|i| i.good != Some(false));
    let keys = if sticks.len() > 1 {
        let names: Vec<String> = sticks.iter().enumerate().map(|(n, s)| format!("[{}] {s}", n + 1)).collect();
        format!("Which is the PUBLIC stick?  {}   [q] quit", names.join("  "))
    } else if good {
        "[Enter] start the machine   [p] another project   [q] quit".into()
    } else {
        "[Enter] look again   [p] another project   [q] quit".into()
    };
    screen("start", &body, None, &keys)
}

pub fn step_prepare(region: &str) -> String {
    format!("network, account and storage in {region}")
}
pub fn step_machine(zone: &str) -> String {
    format!("machine in {zone}")
}
pub const STEP_IMAGE: &str = "image of the program, from the release";
pub const STEP_PUSH: &str = "image to your registry";
pub const STEP_PROOF: &str = "the machine proves what it is";
pub const WINDOWS_GCLOUD: &str = "the one of Windows. WSL needs its own";
pub const SEVERAL_IN: &str = "Several sticks are in";
pub const NO_STICK: &str = "Put it in";
pub const NO_QUOTA: &str = "Google does not let this project rent the machine yet";

/// O2.
pub fn queue(waited: u64) -> Screen {
    let body = format!(
        "Google has no free machine right now. You are in the queue.

Waiting          {}

The machine can start at any time, also at night. From then on it costs money.
You have 6 hours to go to the station and come back. After that the machine
switches itself off.

Keep the computer on and this window open. The computer beeps when the machine
starts. Without this window your place in the queue ends within 2 hours.",
        clock(waited)
    );
    screen(
        "waiting for a machine",
        &body,
        Some("asking every 30 seconds"),
        "[c] close the window   [d] leave the queue",
    )
}

/// O3.
pub fn starting(steps: &[(bool, String)], runs: bool) -> Screen {
    let line = |(done, t): &(bool, String)| format!("  {}   {t}\n", if *done { "OK" } else { ".." });
    let body: String = steps.iter().map(line).collect();
    let keys = if runs { RUNNING } else { "[c] close the window   [d] stop and delete all" };
    screen("starting", &body, Some("working"), keys)
}

/// O3, if the stick is out.
pub fn stick_for_ticket(until: u64, now: u64, trouble: Option<&str>) -> Screen {
    let body = format!(
        "THE MACHINE RUNS AND COSTS MONEY. You have until {} to go to the
station and come back.

Put the PUBLIC stick in. The ticket for the station goes on it.
{}",
        when(until, now),
        extra(trouble)
    );
    screen("put the PUBLIC stick in", &body, Some("waiting for the PUBLIC stick"), RUNNING)
}

fn extra(text: Option<&str>) -> String {
    text.map(|t| format!("\n{}\n", wrap(t, 78).join("\n"))).unwrap_or_default()
}

/// O4.
pub fn go_to_station(id: &str, until: u64, now: u64, later: bool, remark: Option<&str>) -> Screen {
    let take = if later {
        "Take to your offline station: the PUBLIC stick and the KEYSTORE stick of
     this run. You need both passwords."
    } else {
        "Take to your offline station: the PUBLIC stick, the empty KEYSTORE stick,
     paper, and your mnemonic if you use your own."
    };
    let body = format!(
        "THE MACHINE RUNS AND COSTS MONEY WHILE IT WAITS.
Be back here before {}, in {}.

The ticket for machine {} is on the PUBLIC stick.

  1  {take}
  2  Start the station. Pick 9 in the menu. Insert the PUBLIC stick.
  3  Come back. Put the PUBLIC stick in here. The KEYSTORE stick stays there.
{}
You can close this window and the computer.",
        when(until, now),
        left(until.saturating_sub(now)),
        short_id(id),
        extra(remark)
    );
    screen("go to the station", &body, Some("waiting for the PUBLIC stick"), RUNNING)
}

pub const NO_SECRETS: &str = "This stick has no secrets for the machine yet. Lock them at the station first.";
pub const NEW_TICKET: &str = "This stick had no ticket of this machine. It is on the stick now.";
pub const DAMAGED: &str = "The secrets on this stick are damaged. Pick 9 at the station again.";
pub const SEVERAL: &str = "Several sticks are in. Leave only the PUBLIC stick in.";
#[cfg(target_os = "linux")]
pub const CLOSED: &str = "A stick is in, but this computer has not opened it. Open it in your file manager.";

/// O26.
pub fn other_machine(id: &str) -> Screen {
    let body = format!(
        "The secrets on this stick are locked for another machine.
Machine {} cannot open them. It runs and costs money while it waits.

If you have another PUBLIC stick from today, put that one in.

If not, go to the station with this stick and the KEYSTORE stick. The new
ticket is on this stick now.",
        short_id(id)
    );
    screen("wrong stick", &body, Some("waiting for the PUBLIC stick"), RUNNING)
}

/// The machine is off and left no reason.
pub const NO_REASON: &str = "It did not say why. Google can have taken it back.";
pub const NO_REASON_LATE: &str = "It did not say why. It had no secrets for 6 hours.";

/// The stick has the keys of another run.
pub fn other_run(id: &str) -> String {
    format!("This stick is of another run. Put in the PUBLIC stick with the ticket of machine {}.", short_id(id))
}

/// `s` with what is wrong with the stick.
pub fn with_trouble(mut s: Screen, trouble: Option<&str>) -> Screen {
    if let Some(t) = trouble {
        s.body.push(String::new());
        s.body.extend(wrap(t, 78));
    }
    s
}

/// The KEYSTORE stick is in the online computer.
pub fn keystore_stick(keys: &str) -> Screen {
    let body = "This is the KEYSTORE stick. Take it out. Use it at the station only.
If this computer asks to format or initialize it, say no.

Then put the PUBLIC stick in.";
    screen("wrong stick", body, Some("waiting for the PUBLIC stick"), keys)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub done: usize,
    pub total: usize,
    pub started: u64,
    /// When the key in work began, and how long one takes.
    pub key_started: u64,
    pub key_secs: u64,
    /// `None` if the stick is out.
    pub on_stick: Option<usize>,
    pub trouble: Option<String>,
    /// The secrets were sent in this window.
    pub sent: bool,
}

fn bar(part: f64) -> String {
    let part = part.clamp(0.0, 1.0);
    let n = (part * 26.0) as usize;
    format!("[{}{}] {:>3}%", "#".repeat(n), "-".repeat(26 - n), (part * 100.0) as u32)
}

impl Progress {
    fn left(&self, now: u64) -> u64 {
        let in_key = now.saturating_sub(self.key_started).min(self.key_secs);
        ((self.total - self.done) as u64 * self.key_secs).saturating_sub(in_key)
    }

    fn lines(&self, now: u64) -> String {
        if self.done == self.total {
            return format!("All keys   {}   the last key is on its way here\n", bar(1.0));
        }
        let in_key = now.saturating_sub(self.key_started) as f64 / self.key_secs.max(1) as f64;
        let in_key = if self.key_started == 0 { 0.0 } else { in_key.min(0.99) };
        let all = (self.done as f64 + in_key) / self.total.max(1) as f64;
        let left = self.left(now);
        format!(
            "All keys   {}   key {} of {}\nThis key   {}\n\nElapsed    {}          Left  {}, until {}\n",
            bar(all),
            self.done + 1,
            self.total,
            bar(in_key),
            clock(now.saturating_sub(self.started)),
            about(left),
            when(now + left, now)
        )
    }
}

/// O5.
pub fn building(p: &Progress, now: u64) -> Screen {
    let stick = match p.on_stick {
        Some(n) => format!(", {n} on the PUBLIC stick"),
        None => ". The PUBLIC stick is out".into(),
    };
    let body = format!(
        "{}{}Saved      {} on this computer{stick}\n{}\nYou can close this window and the computer.",
        if p.sent { "The machine has your secrets. You can take the PUBLIC stick out or leave it in.\n\n" } else { "" },
        p.lines(now),
        keys(p.done),
        extra(p.trouble.as_deref())
    );
    screen("building", &body, Some("working"), RUNNING)
}

/// O28.
pub fn offline(since: u64, progress: Option<(&Progress, u64)>, keys: &str) -> Screen {
    let last = progress.map(|(p, now)| format!("\n{}", p.lines(now))).unwrap_or_default();
    let body = format!("No connection to Google since {}.\n{last}", hour(since));
    screen("no connection", &body, Some("trying again every 30 seconds"), keys)
}

/// The sign-in of gcloud ended.
pub fn sign_in(keys: &str, wsl: bool) -> Screen {
    let body = format!("Google wants you to sign in again. Type this in another window:\n\n{}", login(wsl));
    screen("sign in", &body, Some("trying again every 30 seconds"), keys)
}

/// A step that failed, at Google or on this computer.
pub fn trouble(text: &str, keys: &str) -> Screen {
    let body = format!("A step failed:\n\n  {}", wrap(text, 74).join("\n  "));
    screen("something is wrong", &body, Some("trying again every 30 seconds"), keys)
}

/// O6.
pub fn finished(done: usize, folder: &str, size: u64) -> Screen {
    let body = format!(
        "All {} are on the PUBLIC stick. The machine and its storage are deleted.
You can go to the station today or on another day.

  1  Take the PUBLIC stick and the KEYSTORE stick to your offline station.
  2  Pick 9 in the menu. You need both passwords.
  3  The station checks the keys. Then register them there.

A copy of the keys is in this folder ({}):

  {folder}

Keep it until the station says that all keys are finished. Then delete it.",
        keys(done),
        gb(size)
    );
    screen("finished", &body, None, "[Enter] close   [n] start a new machine")
}

/// O7 and O29.
pub fn stick_for_keys(done: usize, need: u64, now: &StickNow) -> Screen {
    let first = format!("All {} are on this computer. The machine and its storage are deleted.\n\n", keys(done));
    let (body, busy) = match now {
        StickNow::Out => {
            (format!("{first}Put the PUBLIC stick in. The keys need {}.", gb(need)), "waiting for the PUBLIC stick")
        }
        StickNow::Full { name, free } => (
            format!(
                "{first}The stick {name} has {} free. The keys need {}.

Delete something on it, or put in a larger stick. Do not delete the folder
pqkeygen-tee. Do not format the stick.",
                gb(*free),
                gb(need)
            ),
            "looking again when it changes",
        ),
        StickNow::Copying(n) => (format!("{first}Copied to the PUBLIC stick: {n} of {done}. Leave it in."), "copying"),
        StickNow::Trouble(t) => (format!("{first}{}", wrap(t, 78).join("\n")), "looking again when it changes"),
    };
    screen("put the PUBLIC stick in", &body, Some(busy), "[c] close the window")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StickNow {
    Out,
    Full { name: String, free: u64 },
    Copying(usize),
    Trouble(String),
}

/// O8. `total` is 0 before the machine has the secrets.
pub fn confirm(done: usize, total: usize) -> Screen {
    let what = match total {
        0 => "If you delete the machine now, no key is made.".to_string(),
        _ => {
            let not = format!("If you delete the machine now, {} of your {} are not made.", total - done, keys(total));
            let kept = match done {
                0 => String::new(),
                1 => "\nThe finished key stays on this computer.".into(),
                n => format!("\nThe {n} finished keys stay on this computer."),
            };
            not + &kept
        }
    };
    let body = format!("To close only the window, press c.\n\n{what}\n\nType STOP to delete it.");
    screen("delete the machine", &body, None, "STOP, [c] close the window, or [Enter] go back")
}

/// While the tool deletes everything.
pub fn deleting(gone: &[Piece], now: &str) -> Screen {
    let body: String = gone.iter().map(|p| format!("  OK   {} deleted\n", p.name())).collect();
    screen("deleting", &format!("{body}  ..   {now}"), Some("working"), "")
}

/// A deletion that Google has not confirmed.
///
/// `gone` is what Google confirmed. `saved`: the keys in the storage are on this computer too.
pub fn not_deleted(gone: &[Piece], left: &[(Piece, String)], saved: bool, name: &str, project: &str) -> Screen {
    let items: String = left
        .iter()
        .map(|(p, why)| {
            let why = wrap(why, 70);
            format!("  NO   {}\n{}", p.name(), why.iter().take(2).map(|l| format!("       {l}\n")).collect::<String>())
        })
        .take(3)
        .collect();
    let machine = gone.contains(&Piece::Machine);
    let warning = match machine {
        true => "The machine is deleted. Not everything else is.",
        false => "THE MACHINE CAN STILL RUN AND COST MONEY.",
    };
    let page = |page: &str| {
        format!(
            "If this stays, delete {name} yourself on this page:\n\n  https://console.cloud.google.com/{page}?project={project}"
        )
    };
    let advice = match (machine, saved) {
        (false, _) => page("compute/instances"),
        (true, true) => page("welcome"),
        (true, false) => String::new(),
    };
    let keep = if saved {
        ""
    } else {
        "The finished keys are not all saved on this computer yet.\nDO NOT DELETE THE STORAGE. It has keys that are only there.\n\n"
    };
    let body = format!("{warning}\nGoogle has not confirmed that these are deleted:\n\n{items}\n{keep}{advice}");
    screen("not deleted yet", body.trim_end(), Some("trying again every 30 seconds"), "[c] close the window")
}

/// O20 to O23 in one list.
pub fn problems(items: &[Item], help: &[String], keys: &str) -> Screen {
    let body = format!("{}\nNothing was started.\n\n{}", list(items), help.join("\n"));
    screen("start", &body, None, keys)
}

/// `wsl`: this is Windows with WSL. There it has to be the gcloud of Linux.
pub fn help_install(wsl: bool) -> Vec<String> {
    let mut v = vec![
        "gcloud is Google's command line tool. Install it from this page:".into(),
        String::new(),
        "  https://cloud.google.com/sdk/docs/install".into(),
    ];
    if wsl {
        v.extend([
            String::new(),
            "Take the steps for Linux, and type them in WSL. Do not install it in Windows.".into(),
        ]);
    }
    v
}

/// WSL often has no browser.
fn login(wsl: bool) -> &'static str {
    if wsl {
        "  gcloud auth login --no-launch-browser

Open its link in your browser in Windows. Copy the code back to WSL."
    } else {
        "  gcloud auth login"
    }
}

pub fn help_curl() -> Vec<String> {
    vec![
        "Type this in another window. Then press [Enter] here:".into(),
        String::new(),
        "  sudo apt install curl".into(),
    ]
}

pub fn help_sign_in(wsl: bool) -> Vec<String> {
    let mut v = vec!["Type this in another window. Then press [Enter] here:".into(), String::new()];
    v.extend(login(wsl).lines().map(Into::into));
    v
}

pub fn help_project() -> Vec<String> {
    vec![
        "Make a project on this page. Then press [Enter]:".into(),
        String::new(),
        "  https://console.cloud.google.com/projectcreate".into(),
    ]
}

pub fn help_billing(project: &str) -> Vec<String> {
    vec![
        "Add a billing account on this page:".into(),
        format!("  https://console.cloud.google.com/billing/linkedaccount?project={project}"),
    ]
}

/// The clicks are from Google's page "View and manage quotas", read on 2026-12-30.
/// The quota API is off in the project, or this gcloud cannot ask it. That stops nobody.
pub const QUOTA_UNKNOWN: &str = "not known. Google says at the start if there is none";

pub fn help_quota(project: &str, region: &str, all: bool, h100: bool) -> Vec<String> {
    let mut v = vec![
        "Ask Google for quota. It is free:".into(),
        "  1  Open this page:".into(),
        format!("     https://console.cloud.google.com/iam-admin/quotas?project={project}"),
        "  2  Select the checkbox of each quota in this list:".into(),
    ];
    if all {
        v.push("       GPUs (all regions)".into());
    }
    if h100 {
        v.push(format!("       Preemptible NVIDIA H100 GPUs, region {region}"));
    }
    v.push("  3  Click Edit. Type 1 as the new value. Click Submit request.".into());
    v.push("Google answers by e-mail. It can take days.".into());
    v
}

/// Google said only at the start that there is none.
pub fn no_quota(why: &str, project: &str, region: &str) -> Screen {
    let body = format!(
        "Google does not start the machine. Your project has no quota for it:

  {}

No machine runs. Everything that was made for it is deleted.

{}",
        wrap(why, 76).join("\n  "),
        help_quota(project, region, true, true).join("\n")
    );
    screen("no quota", &body, None, "[Enter] start again   [q] quit")
}

pub fn help_services(missing: &[&str]) -> Vec<String> {
    let mut v = vec!["pqkeygen-tee needs these Google services in your project:".into(), String::new()];
    v.extend(missing.iter().map(|m| format!("  {m}")));
    v.extend([String::new(), "They stay on after the run.".into()]);
    v
}

pub fn projects(names: &[String], more: bool) -> Screen {
    let mut body = "Which Google project shall pay for the machine?\n\n".to_string();
    for (n, p) in names.iter().enumerate() {
        body += &format!("  {:>2}  {p}\n", n + 1);
    }
    if more {
        body += "\nThere are more. You can type the name of one.\n";
    }
    screen("start", &body, None, "Number of the project ([q] quit)")
}

/// The machines of other runs in the project.
pub fn others(names: &[String], project: &str) -> Screen {
    let body = format!(
        "pqkeygen-tee has another machine in this project. It costs money while it runs:

{}

This computer did not start it. If nobody needs it, delete it on this page:

  https://console.cloud.google.com/compute/instances?project={project}",
        names.iter().take(8).map(|n| format!("  {n}")).collect::<Vec<_>>().join("\n")
    );
    screen("start", &body, None, "[Enter] go on   [q] quit")
}

/// The keys of the last run are still on the stick.
pub fn unfinished_stick(n: usize) -> Screen {
    let body = format!(
        "The PUBLIC stick has {} of your last run.
The station has not finished them.

To finish them, pick 9 at the station.

Start a new machine for them if the station says that they are damaged, or if
the KEYSTORE stick is lost.",
        keys(n)
    );
    screen("start", &body, None, "[m] new machine for these keys   [o] make other keys   [q] quit")
}

/// The tool was started again after all keys were on the stick.
pub fn copied(all: usize, again: Option<&Result<Vec<u32>, String>>, new_stick: bool) -> Screen {
    let last = match again {
        _ if new_stick => NEW_STICK.into(),
        None => "If the station found damaged keys, put the PUBLIC stick in.".to_string(),
        Some(Ok(v)) => {
            let list = wrap(&pqkeygen_core::output::ranges(v), 70).into_iter().take(5).collect::<Vec<_>>().join("\n  ");
            format!(
                "These damaged keys are on the PUBLIC stick again: index\n\n  {list}\n\nTake both sticks to the station. Pick 9 in the menu."
            )
        }
        Some(Err(e)) => wrap(e, 78).join("\n"),
    };
    let body = format!(
        "All {} were copied to the PUBLIC stick.\nThe machine and its storage are deleted.\n\n{last}",
        keys(all)
    );
    let copy = if new_stick { COPY } else { "" };
    screen("finished", &body, None, &format!("{copy}[Enter] close   [n] start a new machine"))
}

/// A stick without anything of a run is in, and another one has the keys. They can be wrong, and only the station knows.
pub const NEW_STICK: &str = "\
This is another stick. Press s to copy the keys to it if the first PUBLIC stick
is lost. Do not do it if the station has ended the run.";
pub const COPY: &str = "[s] copy the keys   ";

pub const NO_IMAGE: &str = "pqkeygen-tee cannot rent a machine yet. No machine image is published.";

pub fn no_release() -> Screen {
    screen("start", NO_IMAGE, None, "")
}

pub fn wrong_clock(made: u64, now: u64) -> Screen {
    let body = format!(
        "The clock of this computer is wrong. Set it.

The machine says   {}
This computer says {}",
        date(made),
        date(now)
    );
    screen("wrong clock", &body, Some("looking again every 30 seconds"), RUNNING)
}

/// Why the machine is not genuine, as one sentence.
pub fn reason(r: &Refused) -> String {
    match r {
        Refused::Signature(_) => "Google did not sign its ticket.".into(),
        Refused::NoRelease => "This pqkeygen-tee knows no program to compare with.".into(),
        Refused::Age { .. } => "Its ticket is old.".into(),
        Refused::Purpose(_) => "Its ticket is for another use.".into(),
        Refused::Key => "The key in the ticket is not the key of this machine.".into(),
        Refused::Debug => "Somebody can log in to it. It is a machine for debugging.".into(),
        Refused::System(_) => "Its system is not the one that Google supports.".into(),
        Refused::Override(_) => "Somebody changed how its program starts.".into(),
        Refused::Program(_) => format!("It does not run the program of release {VERSION}."),
        Refused::Memory(_) => "Its memory is not locked. Intel TDX is missing.".into(),
        Refused::MemoryOld(s) => format!("Its Intel TDX is not up to date. Google says: {s}."),
        Refused::GpuMode(_) => "Its graphics card is not locked.".into(),
        Refused::Gpu(_) => "Its graphics card says something that this version does not know.".into(),
        Refused::Driver(v) => format!("Its graphics driver, {v}, is too old."),
        Refused::Firmware(v) => format!("The firmware of its graphics card, {v}, is too old."),
    }
}

/// A stick of a run in which a key is wrong, or may be.
pub const OLD_STICK: &str = "This stick has a note that a key of its run is wrong. Take another stick. Or take this one \
                             to the station with its KEYSTORE stick and pick 9.";
/// The same while its machine works, or after that. Only the station can check who wrote the note.
pub const STATION_NOTE: &str = "The PUBLIC stick has a note that a key of this run is wrong. This computer knows of no \
                                wrong key. Only the station can check the note. If it has ended the run, press d.";
pub const STATION_NOTE_OVER: &str = "The PUBLIC stick has a note that a key of this run is wrong. This computer knows of no \
                                     wrong key. Only the station can check the note. If it has ended the run, start a \
                                     new one with other sticks.";

/// A node of a key is wrong: the machine said so. `noted`: whether the PUBLIC stick has the note for the station.
pub fn wrong_node(index: u32, noted: bool) -> Screen {
    let first = if noted {
        "The PUBLIC stick has a note about this. Take both sticks to the station"
    } else {
        "Put the PUBLIC stick in. It gets a note about this. Then take both sticks\n     to the station"
    };
    let body = format!(
        "The key with index {index} is wrong. THE OTHER KEYS OF THIS RUN CAN BE WRONG TOO.
Do not register or import any of them.

The machine and its storage are deleted.

  1  {first}
     and pick 9. The station ends the run. If it asks, type END.
  2  For a new run take other sticks, or format both first. You can use the
     same mnemonic."
    );
    screen("this run has ended", &body, None, "[Enter] start a new machine   [q] quit")
}

pub const NOT_OUR_IMAGE: &str = "The image from the release is not the one that this program knows. Get pqkeygen-tee \
                                 from the release again. If this stays, report it.";
pub const OTHER_IMAGE: &str = "Your registry shows another image than the one that was sent. Report this.";

/// The screens after the end of a machine: O24, O25, O27 and the ends that the operator chose.
pub fn ended(end: &End, done: usize, total: usize, on_stick: Option<usize>) -> Screen {
    const AGAIN: &str = "[Enter] start a new machine   [q] quit";
    let saved = match (done, on_stick) {
        (0, _) => "No key was made.\n".to_string(),
        (_, Some(n)) if n >= done => format!("{done} of {} are finished. They are on the PUBLIC stick.\n", keys(total)),
        _ => format!("{done} of {} are finished. Put the PUBLIC stick in. They go on it.\n", keys(total)),
    };
    let rest = total.saturating_sub(done);
    let again = format!(
        "To make the other {rest} you need a new machine and one more visit to the
station, with both sticks and both passwords.

Start when you have time for the station in the next hours. Keep the KEYSTORE
stick and the PUBLIC stick until then."
    );
    match end {
        End::Finished | End::WrongNode(_) | End::NoQuota(_) => unreachable!("has a screen of its own"),
        End::Stopped if total == 0 => {
            screen("the machine is deleted", "The machine and its storage are deleted. No key was made.", None, AGAIN)
        }
        End::Stopped => {
            let body = format!("The machine and its storage are deleted.\n{saved}\n{again}");
            screen("the machine is deleted", &body, None, AGAIN)
        }
        End::NoImage(why) => {
            let why = wrap(why, 78).join("\n");
            let body = format!("{why}\n\nNo machine was started. Everything that was made for it is deleted.");
            screen("no machine", &body, None, AGAIN)
        }
        End::LeftQueue => screen("the queue", "You left the queue. No machine was started.", None, AGAIN),
        End::QueueEnded => screen("the queue", "Your place in the queue ended. No machine was started.", None, AGAIN),
        End::Lost(why) if total == 0 => {
            let why = wrap(&format!("The machine stopped. {why}"), 78).join("\n");
            let body = format!("{why}\nThe machine and its storage are deleted. No key was made.");
            screen("a new machine is needed", &body, None, AGAIN)
        }
        End::Lost(why) => {
            let why = wrap(&format!("The machine stopped. {why}"), 78).join("\n");
            let body = format!("{why}\nThe machine and its storage are deleted.\n{saved}\n{again}");
            screen("a new machine is needed", &body, None, AGAIN)
        }
        End::Late => screen(
            "the machine is gone",
            "The machine waited 6 hours for your secrets and switched itself off. It is
deleted. No key was made.

If you HAVE been at the station, keep the KEYSTORE stick and the paper. Next
time take BOTH sticks. You need both passwords.

Start a new machine when you have time for the station in the next hours.",
            None,
            AGAIN,
        ),
        End::NotGenuine(why) => {
            let body = format!(
                "The machine started, but its proof is not right:

  {}

The machine and its storage are deleted. It got none of your secrets.

Try again on another day. Report this text.",
                wrap(why, 76).join("\n  ")
            );
            screen("STOPPED", &body, None, AGAIN)
        }
        End::Refused(why) => {
            let body = format!(
                "Google did not start the machine:

  {}

Everything that was made for it is deleted.",
                wrap(why, 76).join("\n  ")
            );
            screen("no machine", &body, None, AGAIN)
        }
    }
}

/// `keys` for the screens of trouble, by what is there to delete.
pub fn trouble_keys(machine: bool) -> &'static str {
    if machine { RUNNING } else { "[c] close the window   [d] stop and delete all" }
}

pub fn fail_text(f: &Fail) -> String {
    match f {
        Fail::Missing => "gcloud is not on this computer any more".into(),
        Fail::Offline => "no connection to Google".into(),
        Fail::SignIn => "Google wants you to sign in again. Type: gcloud auth login".into(),
        Fail::Quota(t) => t.clone(),
        Fail::NoObject => "a file is missing in the storage".into(),
        Fail::Stopped => "you ended the transfer".into(),
        Fail::Other(t) => t.clone(),
    }
}

/// All screens with example values, for docs/tee-screens.txt.
#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "7f3a21c4";
    // 2026-12-29 14:34 UTC, and the test sets the time zone to UTC.
    const NOW: u64 = 1_798_554_840;

    fn all() -> Vec<(&'static str, Screen)> {
        let google = Item::ok("Google", "you@example.org, project my-validators");
        let stick = |n| room("PUBLIC stick", "SANDISK", 57_300_000_000, n);
        let here = |n| room("this computer", "", 210_000_000_000, n);
        let need = Some(150 * KEY_BYTES);
        let v = Validators::Some { count: 150, network: "hoodi".into(), file: "validators.json".into() };
        let good = [google.clone(), stick(need), here(need), validators(&v)];
        let empty = [google.clone(), stick(None), here(None), validators(&Validators::None)];
        let missing = [google.clone(), Item::no("PUBLIC stick", NO_STICK), here(None)];
        let p = Progress {
            done: 40,
            total: 150,
            started: NOW - 32_650,
            key_started: NOW - 480,
            key_secs: KEY_SECS,
            on_stick: Some(40),
            trouble: None,
            sent: false,
        };
        let first = Progress { done: 0, started: NOW - 20, key_started: 0, on_stick: Some(0), sent: true, ..p.clone() };
        let full = Progress {
            on_stick: Some(30),
            trouble: Some("The PUBLIC stick is full. Change it when all keys are finished.".into()),
            ..p.clone()
        };
        let ok = |n, t: &str| Item::ok(n, t);
        let account = [ok("gcloud", "installed"), ok("sign-in", "you@example.org")];
        let project = [&account[..], &[ok("project", "my-validators")]].concat();
        let quota =
            [&project[..], &[ok("billing", "on"), ok("services", "on")], &[Item::no("quota", NO_QUOTA)]].concat();
        let services = [&project[..], &[ok("billing", "on"), Item::no("services", "2 are off")]].concat();
        let billing = [&project[..], &[Item::no("billing", "no billing account")]].concat();
        let again = "[Enter] look again   [q] quit";
        let step = |done, t: &str| (done, t.to_string());
        let copy = "/home/you/pqkeygen-tee/7F3A-21C4";
        vec![
            ("O1  start", start(&good, false, &[])),
            ("O1b  start, without a list of validators", start(&empty, false, &[])),
            ("O1c  start, a new machine for the same keys", start(&good, true, &[])),
            ("O1d  start, the stick is missing", start(&missing, false, &[])),
            (
                "O1f  start in WSL, the stick is not mounted",
                start(&[google.clone(), Item::no("PUBLIC stick", crate::wsl::mount('E')), here(None)], false, &[]),
            ),
            (
                "O4d  go to the station, in WSL",
                with_trouble(
                    go_to_station(ID, NOW + 20_400, NOW, true, Some(NO_SECRETS)),
                    crate::wsl::eject_text('E', "/mnt/e").as_deref(),
                ),
            ),
            (
                "O6e  finished, in WSL",
                with_trouble(finished(150, copy, 150 * KEY_BYTES), crate::wsl::eject_text('E', "/mnt/e").as_deref()),
            ),
            (
                "O1e  start, two sticks",
                start(
                    &[google, Item::no("PUBLIC stick", SEVERAL_IN), here(None)],
                    false,
                    &["SANDISK".into(), "BACKUP".into()],
                ),
            ),
            ("O2  waiting for a machine", queue(2467)),
            (
                "O3  the machine starts",
                starting(
                    &[
                        step(true, &step_prepare("europe-west4")),
                        step(true, &step_machine("europe-west4-c")),
                        step(false, STEP_PROOF),
                    ],
                    true,
                ),
            ),
            (
                "O3a  the image goes to the registry",
                starting(
                    &[
                        step(true, STEP_IMAGE),
                        step(true, &step_prepare("europe-west4")),
                        step(
                            false,
                            &format!("{STEP_PUSH}: {}", crate::image::how_far(18_000_000, 41_000_000, 0, 60.0)),
                        ),
                    ],
                    false,
                ),
            ),
            ("O3b  the ticket is ready, the stick is out", stick_for_ticket(NOW + 20_400, NOW, None)),
            ("O4  go to the station", go_to_station(ID, NOW + 20_400, NOW, false, None)),
            (
                "O4b  go to the station, a new machine for the same keys",
                go_to_station(ID, NOW + 20_400, NOW, true, None),
            ),
            ("O4c  the stick is in, without secrets", go_to_station(ID, NOW + 20_400, NOW, false, Some(NO_SECRETS))),
            ("O5  building, just after the secrets arrived", building(&first, NOW)),
            ("O5b  building", building(&p, NOW)),
            ("O5c  building, the stick is full", building(&full, NOW)),
            ("O6  finished", finished(150, copy, 150 * KEY_BYTES)),
            ("O6b  the tool is started again", copied(150, None, false)),
            ("O6c  the same, with damaged keys", copied(150, Some(&Ok(vec![64, 90])), false)),
            ("O6d  the same, with another stick", copied(150, None, true)),
            ("O7  finished, but the stick is out", stick_for_keys(150, 150 * KEY_BYTES, &StickNow::Out)),
            ("O7b  copying to the stick", stick_for_keys(150, 150 * KEY_BYTES, &StickNow::Copying(12))),
            ("O8  delete the machine", confirm(40, 150)),
            ("O8b  delete the machine before it has the secrets", confirm(0, 0)),
            ("O9  deleting", deleting(&[Piece::Machine, Piece::Disk], "storage")),
            (
                "O10  a deletion is not confirmed",
                not_deleted(
                    &[],
                    &[(Piece::Machine, "(gcloud.compute.instances.delete) Internal error".into())],
                    true,
                    "pqkeygen-tee-0123456789",
                    "my-validators",
                ),
            ),
            (
                "O10a  the last keys cannot be saved",
                not_deleted(
                    &[Piece::Machine, Piece::Disk],
                    &[(Piece::Bucket, "This computer cannot store a key. No space left on device".into())],
                    false,
                    "pqkeygen-tee-0123456789",
                    "my-validators",
                ),
            ),
            ("O11  sign in again", sign_in(RUNNING, false)),
            ("O11b  the same, in WSL", sign_in(RUNNING, true)),
            (
                "O12  a step failed",
                trouble("(gcloud.iam) Permission 'iam.serviceAccounts.create' denied", trouble_keys(false)),
            ),
            (
                "O13  a machine of another run",
                others(&["pqkeygen-tee-9876543210 in us-central1-a".into()], "my-validators"),
            ),
            ("O14  the stick has keys of the last run", unfinished_stick(150)),
            ("O20  gcloud is missing", problems(&[Item::no("gcloud", "not installed")], &help_install(false), again)),
            ("O20b  the same, in WSL", problems(&[Item::no("gcloud", WINDOWS_GCLOUD)], &help_install(true), again)),
            (
                "O21  not signed in",
                problems(
                    &[ok("gcloud", "installed"), Item::no("sign-in", "not signed in")],
                    &help_sign_in(false),
                    again,
                ),
            ),
            (
                "O21b  no project",
                problems(&[&account[..], &[Item::no("project", "you have none")]].concat(), &help_project(), again),
            ),
            ("O21c  which project", projects(&["my-validators".into(), "my-website".into()], false)),
            ("O22  no quota", problems(&quota, &help_quota("my-validators", "europe-west4", true, true), again)),
            (
                "O22b  services are off",
                problems(
                    &services,
                    &help_services(&["confidentialcomputing.googleapis.com", "iam.googleapis.com"]),
                    "[Enter] switch them on   [p] another project   [q] quit",
                ),
            ),
            ("O23  no billing", problems(&billing, &help_billing("my-validators"), again)),
            (
                "O24  the machine is not genuine",
                ended(&End::NotGenuine(reason(&Refused::Driver("580.95.05".into()))), 0, 0, None),
            ),
            (
                "O24b  Google did not start the machine",
                ended(&End::Refused("The requested image is not available.".into()), 0, 0, None),
            ),
            ("O24d  the image is not the one of this release", ended(&End::NoImage(NOT_OUR_IMAGE.into()), 0, 0, None)),
            (
                "O24e  no quota after all",
                no_quota(
                    "Quota 'PREEMPTIBLE_NVIDIA_H100_GPUS' exceeded.  Limit: 0.0 in region europe-west4.",
                    "my-validators",
                    "europe-west4",
                ),
            ),
            ("O24c  the clock is wrong", wrong_clock(NOW, NOW - 3 * 86400)),
            ("O25  not back in time", ended(&End::Late, 0, 0, None)),
            ("O26  the stick is for another machine", other_machine("b0e29d11")),
            ("O26b  the KEYSTORE stick is in", keystore_stick(RUNNING)),
            ("O27  the machine stopped while it built", ended(&End::Lost(NO_REASON.into()), 40, 150, Some(40))),
            (
                "O27b  a key failed",
                ended(&End::Lost("It could not make the key with index 40, in two tries.".into()), 40, 150, None),
            ),
            ("O27c  the operator deleted the machine", ended(&End::Stopped, 40, 150, Some(40))),
            ("O27d  the same, before the first key", ended(&End::Stopped, 0, 0, None)),
            ("O27e  the operator left the queue", ended(&End::LeftQueue, 0, 0, None)),
            ("O27f  the queue ended while the window was closed", ended(&End::QueueEnded, 0, 0, None)),
            ("O30  a wrong key", wrong_node(40, false)),
            ("O30b  the same, and the stick has the note", wrong_node(40, true)),
            (
                "O30c  the stick has a note of the station",
                go_to_station(ID, NOW + 20_400, NOW, true, Some(STATION_NOTE)),
            ),
            (
                "O30d  the same, after the machine was deleted",
                with_trouble(copied(150, None, false), Some(STATION_NOTE_OVER)),
            ),
            ("O28  no connection", offline(NOW - 1920, Some((&p, NOW)), RUNNING)),
            (
                "O29  the stick is full",
                stick_for_keys(150, 150 * KEY_BYTES, &StickNow::Full { name: "SANDISK".into(), free: 940_000_000 }),
            ),
        ]
    }

    /// Set PQKEYGEN_WRITE_SCREENS=1 to write the document in place of comparing it.
    #[test]
    fn the_document_has_every_screen() {
        // The times on the screens are local.
        unsafe { std::env::set_var("TZ", "UTC") };
        let (mut text, mut bad) = (String::new(), vec![]);
        for (name, s) in all() {
            let lines = s.lines();
            if lines.len() > 24 {
                bad.push(format!("{name} has {} rows", lines.len()));
            }
            let wide = lines.iter().filter(|l| l.len() >= 80 || !l.is_ascii());
            bad.extend(wide.map(|l| format!("{name}: {l:?} has {} columns", l.len())));
            text += &format!("{:=<79}\n{}\n", format!("==== {name} "), lines.join("\n").trim_end());
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/tee-screens.txt");
        let doc = std::fs::read_to_string(file).unwrap();
        let (from, to) = (doc.find("==== O1  ").unwrap(), doc.find("==== S1  ").unwrap());
        if std::env::var_os("PQKEYGEN_WRITE_SCREENS").is_some() {
            std::fs::write(file, format!("{}{text}{}", &doc[..from], &doc[to..])).unwrap();
            return;
        }
        for (have, want) in doc[from..to].lines().zip(text.lines()) {
            assert_eq!(have, want, "docs/tee-screens.txt is not what the program shows");
        }
        assert_eq!(doc[from..to].lines().count(), text.lines().count());
    }

    #[test]
    fn strange_numbers() {
        let p = Progress { total: 3, key_secs: 0, ..Progress::default() };
        for now in [0, 5, u64::from(u32::MAX)] {
            assert!(building(&p, now).lines().iter().all(|l| l.len() < 80));
        }
        let done = Progress { done: 3, total: 3, ..Progress::default() };
        assert!(building(&done, 9).lines().join("\n").contains("100%"));
        for r in [Refused::NoRelease, Refused::Debug, Refused::MemoryOld("OutOfDate".into())] {
            assert!(reason(&r).ends_with('.'));
        }
    }
}
