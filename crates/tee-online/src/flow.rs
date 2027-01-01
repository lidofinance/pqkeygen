//! The steps of a run. Every step can be the first one after a restart: `run.json` says which, and Google says the rest.

use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pqkeygen_core::network::{self, Network};
use pqkeygen_core::output::read_untrusted;
use pqkeygen_core::validators;
use pqkeygen_tee::attest::{Attestation, Refused};
use pqkeygen_tee::machine::{self, WAIT};
use pqkeygen_tee::seal::{self, Job};
use pqkeygen_tee::store::{self, Hints, Status, Store};
use pqkeygen_tee::ticket::{self, Ticket, short_id};
use pqkeygen_tee::{Error, result};
use serde_json::Value;

use crate::cloud::{Bucket, Cloud, DAYS, LABEL, Machine, Piece, Request, SERVICES, ZONES};
use crate::gcloud::{Fail, Gcloud};
use crate::image::{self, Hear, Image, Registry};
use crate::screens::{self, Item, KEY_BYTES, KEY_SECS, Progress, StickNow, Validators};
use crate::state::{self, End, Run, Stage, now};
use crate::stick::{self, Folder, Stick, Sticks};
use crate::ui::{Left, Screen, Ui};
use crate::web::{self, Web};
use crate::wsl;

/// Seconds between two looks at Google.
const LOOK: u64 = 30;
/// Seconds in which a machine has to give its ticket. It took under 3 minutes in the test.
const PROOF: u64 = 45 * 60;
/// Seconds after a request in which Google's list may not have the machine yet.
const NEW: u64 = 120;

/// Seconds after which a request of an open window has a successor. One lasts two hours.
const REQUEST: u64 = 2 * 3600 + 900;

/// `secs`, or a hundredth of it in a test.
pub fn pace(secs: u64) -> Duration {
    #[cfg(debug_assertions)]
    if std::env::var_os("PQKEYGEN_TEE_TEST_FAST").is_some() {
        return Duration::from_millis(secs * 10);
    }
    Duration::from_secs(secs)
}

/// The operator wants the machine deleted.
pub struct Delete;
type Step<T> = Result<T, Delete>;

pub struct App<'a> {
    pub ui: &'a Ui,
    pub g: &'a Gcloud<'a>,
    pub home: PathBuf,
    pub check: Box<dyn Attestation>,
    /// The hash of the image of the program on the machine. `None` if this is not a release with one.
    pub image: Option<String>,
    pub run: RefCell<Option<Run>>,
    /// The stick that the operator chose from several.
    pub chosen: RefCell<Option<PathBuf>>,
}

/// The id of the quota for the machine's card, as Google's quota API has it.
const H100_QUOTA: &str = "PREEMPTIBLE-NVIDIA-H100-GPUS-per-project-region";

/// What the operator needs at Google is there.
struct Ready {
    account: String,
    zone: &'static str,
    quota_known: bool,
}

enum Pick {
    None,
    One(Stick),
    Several(Vec<Stick>),
}

fn is(answer: &Option<String>, key: &str) -> bool {
    answer.as_ref().is_some_and(|a| a.eq_ignore_ascii_case(key))
}

impl App<'_> {
    pub fn go(&self) -> Result<(), String> {
        loop {
            let run = self.run.borrow().clone();
            let Some(run) = run else {
                self.start(None)?;
                continue;
            };
            self.g.use_account(Some(&run.account), Some(&run.project));
            let step = match run.stage {
                Stage::Rent => self.rent(),
                Stage::Wait => self.wait_for_secrets(),
                Stage::Build => self.build(),
                Stage::Delete => {
                    self.delete();
                    Ok(())
                }
                Stage::Over => {
                    self.over()?;
                    Ok(())
                }
            };
            if step.is_err() {
                self.end(End::Stopped);
            }
        }
    }

    fn run(&self) -> Run {
        self.run.borrow().clone().expect("a run")
    }

    /// Changes the run and writes it. Nothing goes on before it is on the disk.
    fn save(&self, change: impl FnOnce(&mut Run)) {
        let mut r = self.run();
        change(&mut r);
        while let Err(e) = state::write(&self.home, &r) {
            self.ui.show(screens::trouble(&format!("This computer cannot write a file. {e}"), "[c] close the window"));
            self.ui.wait(pace(5));
        }
        self.run.replace(Some(r));
    }

    fn end(&self, why: End) {
        self.save(|r| {
            r.stage = Stage::Delete;
            r.end = Some(why);
        });
    }

    fn cloud(&self) -> Cloud<'_> {
        Cloud::new(self.g, &self.run(), self.image.clone().unwrap_or_default())
    }

    /// The folder on this computer with the files of the machine.
    fn folder(&self, machine: &str) -> Folder {
        Folder::new(self.home.join(short_id(machine)))
    }

    fn here(&self) -> Option<Folder> {
        self.run().machine.map(|m| self.folder(&m))
    }

    /// The indices of the keys that the machine makes, once it has the secrets.
    fn all_keys(&self) -> Option<Vec<u32>> {
        let kept = || Some(self.run().keys).filter(|k| !k.is_empty());
        job_in(&self.here()?).map(|j| j.indices).or_else(kept)
    }

    /// Finished keys on this computer and all keys, of this machine.
    fn counts(&self) -> (usize, usize) {
        let (Some(here), Some(all)) = (self.here(), self.all_keys()) else { return (0, 0) };
        (all.iter().filter(|i| here.has(&store::record(**i))).count(), all.len())
    }

    /// The finished keys of `machine` on this computer.
    fn keys_of(&self, machine: &str) -> (Folder, Vec<u32>) {
        let here = self.folder(machine);
        let mut keys = job_in(&here).map_or_else(|| here.results(), |j| j.indices);
        keys.retain(|i| here.has(&store::record(*i)));
        (here, keys)
    }

    /// The finished keys of this machine on this computer.
    fn keys(&self) -> Vec<u32> {
        self.run().machine.map_or(vec![], |m| self.keys_of(&m).1)
    }

    // ---- waiting

    /// Waits for a key, at most `secs`. `d` leads to the question whether to delete the machine.
    fn pause(&self, secs: u64) -> Step<()> {
        let a = self.ui.wait(pace(secs));
        if is(&a, "d") && self.sure() { Err(Delete) } else { Ok(()) }
    }

    fn sure(&self) -> bool {
        let (done, total) = self.counts();
        loop {
            match self.ui.ask(screens::confirm(done, total)).as_str() {
                "" => return false,
                a if a.eq_ignore_ascii_case("stop") => return true,
                _ => {}
            }
        }
    }

    fn show_fail(&self, e: &Fail, since: u64, p: Option<&Progress>, keys: &str) {
        self.ui.show(match e {
            Fail::Offline => screens::offline(since, p.map(|p| (p, now())), keys),
            Fail::SignIn => screens::sign_in(keys, wsl::is()),
            e => screens::trouble(&screens::fail_text(e), keys),
        });
    }

    /// Tries until it works.
    fn retry<T>(&self, p: Option<&Progress>, f: impl Fn() -> Result<T, Fail>) -> Step<T> {
        let mut since = None;
        loop {
            let e = match f() {
                Ok(v) => return Ok(v),
                Err(e) => e,
            };
            if since.is_none() && e == Fail::SignIn {
                self.ui.beep();
            }
            let since = *since.get_or_insert_with(now);
            self.show_fail(&e, since, p, screens::trouble_keys(self.run().started > 0));
            self.pause(LOOK)?;
        }
    }

    // ---- sticks

    /// The sticks that are in. Each one of a run with a wrong key gets its note, whatever this computer does at the moment.
    fn look(&self) -> Sticks {
        let s = stick::look();
        s.open.iter().for_each(|s| _ = self.is_of_wrong_run(&s.files()));
        s
    }

    fn pick(&self, s: &Sticks) -> Pick {
        let chosen = self.chosen.borrow().clone();
        if let Some(s) = s.open.iter().find(|s| Some(&s.path) == chosen.as_ref()) {
            return Pick::One(s.clone());
        }
        // The stick of this machine, then one that looks like a PUBLIC stick, then the only one.
        let machine = self.run.borrow().as_ref().and_then(|r| r.machine.clone());
        let ours = |s: &&Stick| machine.is_some() && ticket_of(&s.files()) == machine;
        let looks = |s: &&Stick| s.files().path().is_dir() || s.path.join("validators.json").is_file();
        for v in [s.open.iter().filter(ours).collect::<Vec<_>>(), s.open.iter().filter(looks).collect()] {
            if let [one] = v[..] {
                return Pick::One(one.clone());
            }
        }
        match &s.open[..] {
            [] => Pick::None,
            // The right one can be the one that is not open yet.
            [_] if s.closed.is_some() => Pick::None,
            [one] => Pick::One(one.clone()),
            all => Pick::Several(all.to_vec()),
        }
    }

    /// In WSL, `s` with the way to take the stick out, if one is in.
    fn with_eject(&self, s: Screen) -> Screen {
        let text = match self.pick(&stick::look()) {
            Pick::One(stick) => wsl::eject(&stick.path),
            _ => None,
        };
        screens::with_trouble(s, text.as_deref())
    }

    // ---- before the start

    /// Everything up to Enter on the first screen. Nothing is made at Google.
    fn start(&self, before: Option<String>) -> Result<(), String> {
        self.ui.left(Left::Nothing);
        if self.image.is_none() {
            self.ui.show(screens::no_release());
            return Err(String::new());
        }
        let last = self.run.borrow().clone();
        let mut project = last.as_ref().map(|r| r.project.clone());
        let mut told = false;
        loop {
            let Some(Ready { account, zone, quota_known }) = self.ready(&mut project) else { continue };
            let p = project.clone().expect("ready() sets it");
            if !told {
                self.tell_others(&p);
                told = true;
            }
            let mut google = vec![Item::ok("Google", format!("{account}, project {p}"))];
            if !quota_known {
                google.push(Item::note("quota", screens::QUOTA_UNKNOWN));
            }
            let Some(stick) = self.first_screen(&google, before.is_some()) else {
                self.choose_project(&mut project);
                continue;
            };
            // Also for the same keys once more: the machine before this one can have found nothing, and an older one did.
            let files = stick.files();
            if self.is_of_wrong_run(&files) || files.has(store::WRONG_NODE) {
                let items = [Item::no("PUBLIC stick", screens::OLD_STICK)];
                self.ui.ask(screens::problems(&items, &[], "[Enter] look again"));
                continue;
            }
            if before.is_none() && !self.tidy(&stick, last.as_ref()) {
                continue;
            }
            let mut run = Run::new(&account, &p, zone, before)?;
            // The operator was at the station for these keys.
            run.later |= stick.files().has(store::SEALED);
            state::write(&self.home, &run)?;
            self.chosen.replace(Some(stick.path));
            self.run.replace(Some(run));
            return Ok(());
        }
    }

    fn quit(&self) -> ! {
        std::process::exit(0)
    }

    /// Like [`App::retry`], before there is anything to delete.
    fn first<T>(&self, f: impl Fn() -> Result<T, Fail>) -> T {
        let since = now();
        loop {
            match f() {
                Ok(v) => return v,
                Err(e) => self.show_fail(&e, since, None, "[q] quit"),
            }
            if is(&self.ui.wait(pace(LOOK)), "q") || self.ui.ended.get() {
                self.quit();
            }
        }
    }

    /// Shows what is missing and waits. `true` for Enter, `false` after another project was chosen.
    fn problem(&self, items: &[Item], help: &[String], enter: &str, project: &mut Option<String>) -> bool {
        let p = if project.is_some() { "   [p] another project" } else { "" };
        loop {
            match self.ui.ask(screens::problems(items, help, &format!("[Enter] {enter}{p}   [q] quit"))).as_str() {
                "" => return true,
                "q" | "Q" => self.quit(),
                "p" | "P" if project.is_some() => {
                    self.choose_project(project);
                    return false;
                }
                _ => {}
            }
        }
    }

    fn choose_project(&self, project: &mut Option<String>) {
        let all = self.first(|| self.g.json(&["projects", "list", "--sort-by=projectId", "--limit=100"]));
        let mut ids: Vec<String> = ids_of(&all, "projectId");
        let more = ids.len() > 15;
        ids.truncate(15);
        if ids.is_empty() {
            *project = None;
            return;
        }
        loop {
            let a = self.ui.ask(screens::projects(&ids, more));
            if a.eq_ignore_ascii_case("q") {
                self.quit();
            }
            let at = a.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
            if let Some(id) = at.and_then(|n| ids.get(n)).cloned().or((more && is_project(&a)).then_some(a)) {
                *project = Some(id);
                return;
            }
        }
    }

    /// The account and a zone, if this project can rent the machine. Shows what is missing otherwise.
    fn ready(&self, project: &mut Option<String>) -> Option<Ready> {
        let g = self.g;
        // The account that is signed in now, not the one of the last run.
        g.use_account(None, None);
        self.ui.show(Screen {
            title: "start".into(),
            body: vec!["Looking at your Google project.".into()],
            busy: Some("working".into()),
            keys: String::new(),
        });
        let list = || match g.text(&["auth", "list", "--filter=status:ACTIVE", "--format=value(account)"]) {
            Err(Fail::Missing) => Ok(None),
            r => r.map(Some),
        };
        if wsl::has_gcloud_of_windows() {
            let items = [Item::no("gcloud", screens::WINDOWS_GCLOUD)];
            self.problem(&items, &screens::help_install(true), "look again", &mut None);
            return None;
        }
        let Some(accounts) = self.first(list) else {
            let help = screens::help_install(wsl::is());
            self.problem(&[Item::no("gcloud", "not installed")], &help, "look again", &mut None);
            return None;
        };
        let mut items = vec![Item::ok("gcloud", "installed")];
        if !web::is_there() {
            items.push(Item::no("curl", "not installed"));
            self.problem(&items, &screens::help_curl(), "look again", &mut None);
            return None;
        }
        let Some(account) = accounts.into_iter().next() else {
            items.push(Item::no("sign-in", "not signed in"));
            self.problem(&items, &screens::help_sign_in(wsl::is()), "look again", &mut None);
            return None;
        };
        g.use_account(Some(&account), None);
        items.push(Item::ok("sign-in", account.clone()));

        if project.is_none() {
            let set = self.first(|| g.text(&["config", "get-value", "project"]));
            *project = set.into_iter().next().filter(|p| is_project(p));
        }
        if project.is_none() {
            self.choose_project(project);
        }
        let Some(p) = project.clone() else {
            items.push(Item::no("project", "you have none"));
            self.problem(&items, &screens::help_project(), "look again", project);
            return None;
        };
        g.use_account(Some(&account), Some(&p));
        items.push(Item::ok("project", p.clone()));

        // Without the right to see it, the start itself shows whether billing is on.
        let billing = self.first(|| match g.json(&["billing", "projects", "describe", &p]) {
            Err(Fail::Other(_)) => Ok(Value::Null),
            r => r,
        });
        if billing["billingEnabled"] == false {
            items.push(Item::no("billing", "no billing account"));
            self.problem(&items, &screens::help_billing(&p), "look again", project);
            return None;
        }
        items.push(Item::ok("billing", "on"));

        let on = self.first(|| g.text(&["services", "list", "--enabled", "--format=value(config.name)"]));
        let off: Vec<&str> = SERVICES.into_iter().filter(|s| !on.iter().any(|o| o == s)).collect();
        if !off.is_empty() {
            items.push(Item::no("services", format!("{} are off", off.len())));
            if self.problem(&items, &screens::help_services(&off), "switch them on", project) {
                self.first(|| g.run_for(&[&["services", "enable"], &off[..]].concat(), crate::gcloud::TEXT, 600));
            }
            return None;
        }
        items.push(Item::ok("services", "on"));

        let all = self.first(|| g.json(&["compute", "project-info", "describe"]));
        let all = has_room(&all, "GPUS_ALL_REGIONS");
        // `compute regions describe` does not list this quota. gcloud asks another API, which can be off in the project, and
        // an older gcloud does not have the command. Then the answer is not known, and that stops nobody.
        let service = "--service=compute.googleapis.com";
        let h100 = self.first(|| match g.json(&["quotas", "info", "describe", H100_QUOTA, service]) {
            Err(Fail::Other(_) | Fail::Quota(_)) => Ok(Value::Null),
            r => r,
        });
        let in_zone = |z: &&str| quota_in(&h100, z.rsplit_once('-').expect("a zone").0);
        let zone = ZONES.into_iter().find(|z| in_zone(z) == Some(true));
        let unknown = ZONES.into_iter().find(|z| in_zone(z).is_none());
        match zone.or(unknown) {
            Some(z) if all != Some(false) => {
                Some(Ready { account, zone: z, quota_known: zone.is_some() && all.is_some() })
            }
            z => {
                items.push(Item::no("quota", screens::NO_QUOTA));
                let region = ZONES[0].rsplit_once('-').expect("a zone").0;
                let help = screens::help_quota(&p, region, all == Some(false), z.is_none());
                self.problem(&items, &help, "look again", project);
                None
            }
        }
    }

    /// Machines that a run on another computer forgot, or that a colleague uses.
    fn tell_others(&self, project: &str) {
        let filter = format!("--filter=labels.{LABEL}:*");
        let v = self.first(|| self.g.json(&["compute", "instances", "list", &filter]));
        let text = |v: &Value| {
            let zone = v["zone"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
            Some(pqkeygen_core::json::printable(&format!("{} in {zone}", v["name"].as_str()?), 70))
        };
        let names: Vec<String> = v.as_array().into_iter().flatten().filter_map(text).collect();
        if !names.is_empty() && self.ui.ask(screens::others(&names, project)).eq_ignore_ascii_case("q") {
            self.quit();
        }
    }

    /// O1. The stick, or `None` for another project.
    fn first_screen(&self, google: &[Item], later: bool) -> Option<Stick> {
        loop {
            let s = self.look();
            if s.keystore && s.open.is_empty() {
                self.ui.show(screens::keystore_stick("[q] quit"));
                if is(&self.ui.wait(pace(1)), "q") {
                    self.quit();
                }
                continue;
            }
            let (mut items, mut names, mut one) = (google.to_vec(), vec![], None);
            let mut need = None;
            match self.pick(&s) {
                Pick::One(s) => {
                    let v = validators_on(&s);
                    if let Validators::Some { count, .. } = v {
                        need = Some(count as u64 * KEY_BYTES);
                    }
                    items.push(screens::room("PUBLIC stick", &s.name, s.free, need));
                    items.push(screens::validators(&v));
                    one = Some(s);
                }
                Pick::Several(v) => {
                    items.push(Item::no("PUBLIC stick", screens::SEVERAL_IN));
                    names = v.iter().map(|s| s.name.clone()).collect();
                }
                Pick::None => items.push(Item::no("PUBLIC stick", s.closed.as_deref().unwrap_or(screens::NO_STICK))),
            }
            if let Some(free) = stick::free(&self.home) {
                items.insert(items.len().min(google.len() + 1), screens::room("this computer", "", free, need));
            }
            let later = later || one.as_ref().is_some_and(|s| s.files().has(store::SEALED));
            let good = names.is_empty() && items.iter().all(|i| i.good != Some(false));
            // Enter here rents the machine.
            self.ui.show_question(screens::start(&items, later, &names));
            let a = self.ui.wait(pace(2));
            if self.ui.ended.get() && a.is_none() {
                self.quit();
            }
            match a.as_deref() {
                Some("") if good => return one,
                Some("p" | "P") => return None,
                Some("q" | "Q") => self.quit(),
                Some(n) => {
                    if let (Ok(n @ 1..), Pick::Several(v)) = (n.parse::<usize>(), self.pick(&s)) {
                        self.chosen.replace(v.get(n - 1).map(|s| s.path.clone()));
                    }
                }
                None => {}
            }
        }
    }

    /// Asks about unfinished keys of the last run on the stick. `false` to look again.
    fn tidy(&self, stick: &Stick, last: Option<&Run>) -> bool {
        let files = stick.files();
        let Some(r) = last.filter(|r| r.end == Some(End::Finished) && r.machine == ticket_of(&files)) else {
            return true;
        };
        let job = r.machine.as_ref().and_then(|m| job_in(&self.folder(m)));
        // The station deletes a record when it has finished the key, and the folder after the last one.
        let left = job.map_or(0, |j| j.indices.iter().filter(|i| files.has(&store::record(**i))).count());
        if left > 0 {
            loop {
                match self.ui.ask(screens::unfinished_stick(left)).as_str() {
                    "q" | "Q" => self.quit(),
                    "m" | "M" => return true,
                    "o" | "O" => break,
                    _ => {}
                }
            }
        }
        let Err(why) = files.set_all_aside() else { return true };
        self.ui.ask(screens::problems(&[Item::no("PUBLIC stick", why)], &[], "[Enter] look again"));
        false
    }

    // ---- the machine

    fn rent(&self) -> Step<()> {
        // An older run of a program that had an image. This one has none, so nothing more is made at Google.
        if self.image.is_none() && self.run().asked == 0 {
            return Err(Delete);
        }
        let mut steps = vec![];
        let show = |steps: &[(bool, String)]| self.ui.show(screens::starting(steps, self.run().started > 0));
        if self.run().asked == 0 {
            // Before anything is made at Google.
            let Some(image) = self.get_image(&steps)? else { return Ok(()) };
            steps.extend([(true, screens::STEP_IMAGE.into()), (false, screens::step_prepare(self.run().region()))]);
            self.retry(None, || {
                show(&steps);
                self.cloud().prepare(&self.home)
            })?;
            steps[1].0 = true;
            if !self.push(&steps, &image)? {
                return Ok(());
            }
            steps.push((true, screens::STEP_PUSH.into()));
        }
        steps.push((false, screens::step_machine(&self.run().zone)));
        self.queue(|| show(&steps))?;
        if self.run().stage != Stage::Rent {
            return Ok(());
        }
        self.ui.left(Left::Machine);
        self.ui.beep();
        steps.last_mut().expect("the machine").0 = true;
        steps.push((false, screens::STEP_PROOF.into()));
        self.proof(|| show(&steps))
    }

    /// A transfer until it works, behind the `steps` that are done. `d` ends it after a question.
    fn transfer<T>(&self, steps: &[(bool, String)], text: &str, f: impl Fn(&Hear) -> Result<T, Fail>) -> Step<T> {
        let hear = |far: &str| {
            let now = (false, if far.is_empty() { text.into() } else { format!("{text}: {far}") });
            self.ui.show(screens::starting(&[steps, &[now]].concat(), false));
            !is(&self.ui.wait(Duration::ZERO), "d")
        };
        let mut since = None;
        loop {
            if !hear("") && self.sure() {
                return Err(Delete);
            }
            match f(&hear) {
                Ok(v) => return Ok(v),
                Err(Fail::Stopped) if self.sure() => return Err(Delete),
                Err(Fail::Stopped) => {}
                Err(e) => {
                    self.show_fail(&e, *since.get_or_insert_with(now), None, screens::trouble_keys(false));
                    self.pause(LOOK)?;
                }
            }
        }
    }

    /// The image of this release. `None`: there is none that is right, and the run ends.
    fn get_image(&self, steps: &[(bool, String)]) -> Step<Option<Image>> {
        let digest = self.image.as_ref().ok_or(Delete)?;
        let web = Web { ui: self.ui };
        let got = self.transfer(steps, screens::STEP_IMAGE, |hear| image::get(&web, &self.home, digest, hear))?;
        if got.is_err() {
            self.end(End::NoImage(screens::NOT_OUR_IMAGE.into()));
        }
        Ok(got.ok())
    }

    /// Gives the image to the registry of the run, and asks the registry what it has. `false`: not this image, and the run
    /// ends.
    fn push(&self, steps: &[(bool, String)], image: &Image) -> Step<bool> {
        let digest = self.image.as_ref().ok_or(Delete)?;
        let (web, cloud) = (Web { ui: self.ui }, self.cloud());
        let (host, path, scratch) = (cloud.registry_host(), cloud.registry_path(), self.home.clone());
        let registry = Registry { web: &web, g: self.g, host, path, scratch };
        let there = self.transfer(steps, screens::STEP_PUSH, |hear| {
            if !registry.has(digest)? {
                registry.push(image, hear)?;
            }
            registry.has(digest)
        })?;
        if !there {
            self.end(End::NoImage(screens::OTHER_IMAGE.into()));
        }
        Ok(there)
    }

    /// Until the machine runs, or the end is known.
    fn queue(&self, show: impl Fn()) -> Step<()> {
        show();
        loop {
            let run = self.run();
            match self.retry(None, || self.cloud().machine())? {
                Machine::Queue => {
                    self.ui.left(Left::Queue);
                    self.ui.show(screens::queue(now().saturating_sub(run.queued)));
                    // Nothing is lost here, so there is no second question.
                    if is(&self.ui.wait(pace(LOOK)), "d") {
                        self.end(End::LeftQueue);
                        return Ok(());
                    }
                }
                Machine::Starting => {
                    self.ui.left(Left::Machine);
                    show();
                    self.pause(5)?;
                }
                Machine::Running(since) => {
                    self.save(|r| r.started = since);
                    return Ok(());
                }
                Machine::Stopped => {
                    self.gone(None)?;
                    return Ok(());
                }
                Machine::None if run.started > 0 => {
                    self.gone(None)?;
                    return Ok(());
                }
                Machine::None if run.asked == 0 => {
                    if !self.ask()? {
                        return Ok(());
                    }
                }
                Machine::None if is_new(run.asked) => self.pause(5)?,
                Machine::None => {
                    let age = now().saturating_sub(run.asked);
                    let end = match self.retry(None, || self.cloud().request())? {
                        Request::Failed { code, text } if code.contains("QUOTA") => End::NoQuota(text),
                        Request::Failed { code, text } if !is_full(&code) => End::Refused(format!("{text} ({code})")),
                        // It ran and is gone, while nobody looked. Its last note can say why.
                        Request::Made => return self.gone(None),
                        // The window was closed. A new machine is a new decision.
                        _ if age > REQUEST => End::QueueEnded,
                        // The request ended without a machine. The next one keeps the operator in the queue.
                        _ => {
                            // The program can be of a newer release since the last request.
                            let Some(image) = self.get_image(&[])? else { return Ok(()) };
                            if !self.push(&[], &image)? {
                                return Ok(());
                            }
                            if !self.ask()? {
                                return Ok(());
                            }
                            continue;
                        }
                    };
                    self.end(end);
                    return Ok(());
                }
            }
        }
    }

    /// Asks for the machine. `false`: the project has no quota for it, and the run ends.
    fn ask(&self) -> Step<bool> {
        // A machine without an image can do nothing, and it costs money.
        if self.image.is_none() {
            return Err(Delete);
        }
        self.save(|r| {
            r.asked = now();
            r.queued = if r.queued == 0 { r.asked } else { r.queued };
        });
        self.ui.left(Left::Queue);
        let refused = self.retry(None, || match self.cloud().ask() {
            // An answer that did not arrive.
            Err(Fail::Other(e)) if e.contains("already exists") => Ok(None),
            Err(Fail::Quota(why)) => Ok(Some(why)),
            r => r.map(|_| None),
        })?;
        let Some(why) = refused else { return Ok(true) };
        self.end(End::NoQuota(why));
        Ok(false)
    }

    /// Waits for the ticket and checks it.
    fn proof(&self, show: impl Fn()) -> Step<()> {
        loop {
            show();
            let cloud = self.cloud();
            let bucket = cloud.bucket();
            if let Some(bytes) = self.retry(None, || bucket.read(store::TICKET, ticket::MAX_FILE))? {
                let Ok(t) = Ticket::parse(&bytes) else {
                    self.end(End::NotGenuine("Its ticket is damaged.".into()));
                    return Ok(());
                };
                match self.check.check(&t, now()) {
                    Ok(m) => {
                        let here = self.folder(m.id());
                        self.retry(None, || here.put(store::TICKET, &bytes).map_err(Fail::Other))?;
                        self.save(|r| {
                            r.machine = Some(m.id().into());
                            r.stage = Stage::Wait;
                        });
                        return Ok(());
                    }
                    Err(Refused::Age { made, now }) => {
                        self.ui.show(screens::wrong_clock(made, now));
                        self.pause(LOOK)?;
                        continue;
                    }
                    Err(r) => {
                        self.end(End::NotGenuine(screens::reason(&r)));
                        return Ok(());
                    }
                }
            }
            match self.retry(None, || cloud.machine())? {
                Machine::None | Machine::Stopped => {
                    self.gone(None)?;
                    return Ok(());
                }
                _ if now() > self.run().started + PROOF => {
                    self.end(End::Lost("It gave no ticket in 45 minutes.".into()));
                    return Ok(());
                }
                _ => self.pause(10)?,
            }
        }
    }

    /// Whether the machine said that a key is wrong, by its note or in `status.json`. Then this computer keeps the note, or one
    /// without a MAC in its place. Nobody can check either of them here, so this only counts when the machine is off and keys
    /// are missing.
    fn said_wrong(&self, bucket: &Bucket, here: &Folder, status: Option<&Status>) -> Result<Option<End>, Fail> {
        let note = bucket.read(store::WRONG_NODE, result::MAX_WRONG_NODE)?;
        let index = note.as_ref().and_then(|b| result::wrong_node_index(b).ok());
        let error = status.and_then(|s| s.error.as_deref()).and_then(|e| e.strip_prefix(machine::WRONG_NODE));
        let said = error.and_then(|e| e.strip_prefix("index ")?.split_once(':')?.0.parse().ok());
        let (index, note) = match (index, note, said) {
            (Some(i), Some(b), _) => (i, b),
            (_, _, Some(i)) => (i, result::unsigned_wrong_node(i).into_bytes()),
            _ => return Ok(None),
        };
        here.put(store::WRONG_NODE, &note).map_err(Fail::Other)?;
        Ok(Some(End::WrongNode(index)))
    }

    /// The note of a run on this computer in which the machine found a wrong key, if the stick is of that run. The stick gets
    /// the note, so that the station sees it too.
    fn is_of_wrong_run(&self, files: &Folder) -> bool {
        let of = [ticket_of(files), sealed_for(files)];
        let note = of
            .iter()
            .flatten()
            .find_map(|m| self.folder(m).get(store::WRONG_NODE, result::MAX_WRONG_NODE).ok().flatten());
        if let Some(note) = &note
            && files.get(store::WRONG_NODE, result::MAX_WRONG_NODE).ok().flatten().as_ref() != Some(note)
        {
            // What fails here is tried again at the next look, and the stick is refused in any case.
            let _ = files.put(store::WRONG_NODE, note);
        }
        note.is_some()
    }

    /// The PUBLIC stick of this run has a note that this computer knows nothing of. Nobody but the station can check it, so it
    /// is shown and nothing else happens.
    fn has_note(&self) -> bool {
        let Pick::One(s) = self.pick(&self.look()) else { return false };
        let files = s.files();
        files.has(store::WRONG_NODE) && ticket_of(&files) == self.run().machine
    }

    /// The machine does not run any more. Finds out why and ends the run.
    fn gone(&self, p: Option<&Progress>) -> Step<()> {
        let status = self.status(p)?;
        if let Some(here) = self.here() {
            let cloud = self.cloud();
            let bucket = cloud.bucket();
            if let Some(end) = self.retry(p, || self.said_wrong(&bucket, &here, status.as_ref()))? {
                self.end(end);
                return Ok(());
            }
        }
        let error = status.and_then(|s| s.error);
        // 0 if nobody saw it run.
        let started = self.run().started;
        let age = if started == 0 { 0 } else { now().saturating_sub(started) };
        self.end(match error {
            Some(e) if e.contains("in time") => End::Late,
            Some(e) => {
                End::Lost(match e.strip_prefix("index ").and_then(|e| e.split_once(':')?.0.parse::<u32>().ok()) {
                    Some(i) => format!("It could not make the key with index {i}, in two tries."),
                    None => format!("It says: {e}"),
                })
            }
            None if self.all_keys().is_none() && age >= WAIT => End::Lost(screens::NO_REASON_LATE.into()),
            None if age + 3600 >= DAYS * 86400 => End::Lost(format!("It reached its limit of {DAYS} days.")),
            None => End::Lost(screens::NO_REASON.into()),
        });
        Ok(())
    }

    /// For the screen only. A file that cannot be read says nothing.
    fn status(&self, p: Option<&Progress>) -> Step<Option<Status>> {
        let cloud = self.cloud();
        let bytes = self.retry(p, || match cloud.bucket().read(store::STATUS, store::MAX_STATUS) {
            Err(Fail::Other(_)) => Ok(None),
            r => r,
        })?;
        Ok(bytes.and_then(|b| Status::parse(&b).ok()))
    }

    // ---- the way to the station and back

    fn wait_for_secrets(&self) -> Step<()> {
        self.ui.left(Left::Machine);
        let run = self.run();
        let id = run.machine.clone().expect("a machine with a ticket");
        let until = run.started + WAIT;
        let here = self.folder(&id);
        let ticket = here.get(store::TICKET, ticket::MAX_FILE).ok().flatten().unwrap_or_default();
        let mut remark: Option<String> = None;
        // The stick with the secrets of another machine, as long as it is in.
        let mut wrong: Option<PathBuf> = None;
        let mut away = run.ticket_given;
        let mut looked: Option<Instant> = None;
        loop {
            if looked.is_none_or(|t| t.elapsed() >= pace(60)) {
                if matches!(self.retry(None, || self.cloud().machine())?, Machine::None | Machine::Stopped) {
                    return self.gone(None);
                }
                looked = Some(Instant::now());
            }
            let s = self.look();
            wrong = wrong.filter(|w| s.open.iter().any(|s| s.path == *w));
            match self.pick(&s) {
                Pick::One(stick) => {
                    let files = stick.files();
                    let sealed = files.get(store::SEALED, seal::MAX_FILE);
                    let header = sealed.as_ref().ok().and_then(|s| s.as_ref()).map(|s| seal::header(s));
                    if let (Some(Ok((machine, _))), Ok(Some(bytes))) = (&header, &sealed)
                        && *machine == id
                    {
                        self.send(&here, bytes)?;
                        return Ok(());
                    }
                    if ticket_of(&files).as_ref() == Some(&id) && files.has(store::WRONG_NODE) {
                        // The station found it at the visit for this machine.
                        remark = Some(screens::STATION_NOTE.into());
                    } else if self.is_of_wrong_run(&files) || files.has(store::WRONG_NODE) {
                        remark = Some(screens::OLD_STICK.into());
                    } else if ticket_of(&files).as_ref() != Some(&id) {
                        // The station finishes the keys of the machine before at the same visit.
                        if !self.run().ticket_given {
                            self.bring_before(&files)?;
                        }
                        let hints = Hints { wait_until: Some(until), ..Hints::read(&files) };
                        match hints.write(&files).and_then(|_| files.put(store::TICKET, &ticket)) {
                            Ok(()) => {
                                let other = matches!(header, Some(Ok(_))) && self.run().ticket_given;
                                wrong = other.then(|| stick.path.clone());
                                remark = (self.run().ticket_given && !other).then(|| screens::NEW_TICKET.into());
                                if !self.run().ticket_given {
                                    self.save(|r| r.ticket_given = true);
                                    self.ui.beep();
                                }
                            }
                            Err(e) => remark = Some(format!("The stick cannot be written. {e}")),
                        }
                    } else if away {
                        let damaged = matches!(header, Some(Err(_))) || sealed.is_err();
                        remark = Some(if damaged { screens::DAMAGED } else { screens::NO_SECRETS }.into());
                    }
                    away = false;
                }
                Pick::Several(_) => remark = Some(screens::SEVERAL.into()),
                Pick::None => {
                    away |= self.run().ticket_given;
                    remark = s.closed.clone();
                }
            }
            self.ui.show(if s.keystore && s.open.is_empty() {
                screens::keystore_stick(screens::trouble_keys(true))
            } else if wrong.is_some() {
                screens::other_machine(&id)
            } else if !self.run().ticket_given {
                screens::stick_for_ticket(until, now(), remark.as_deref())
            } else {
                self.with_eject(screens::go_to_station(&id, until, now(), run.later, remark.as_deref()))
            });
            self.pause(1)?;
        }
    }

    /// Copies the keys of the machine before this one to the stick, as far as they are not there.
    fn bring_before(&self, files: &Folder) -> Step<()> {
        let Some((from, keys)) = self.run().before.map(|m| self.keys_of(&m)) else { return Ok(()) };
        // With the secrets of a third machine it is the stick of another run.
        if sealed_for(files).is_some_and(|m| Some(m) != self.run().before) {
            return Ok(());
        }
        // What fails here shows up when the ticket is written, or at the station.
        let _ = mend(&from, &keys, files);
        for (n, i) in keys.iter().enumerate() {
            let step = |done, t: String| (done, t);
            let text = format!("copying the finished keys to the PUBLIC stick, {} of {}", n + 1, keys.len());
            self.ui.show(screens::starting(&[step(true, "the machine is genuine".into()), step(false, text)], true));
            if stick::free(files.path().parent().expect("a stick")).is_some_and(|f| f < size(&from, *i) + (1 << 20)) {
                break;
            }
            if result::copy_key(&from, files, *i, false).is_err() {
                break;
            }
            self.pause(0)?;
        }
        Ok(())
    }

    /// Gives the machine its secrets, which nobody else can open.
    fn send(&self, here: &Folder, sealed: &[u8]) -> Step<()> {
        self.retry(None, || {
            here.put(store::SEALED, sealed).map_err(Fail::Other)?;
            self.cloud().bucket().send(&here.path().join(store::SEALED), store::SEALED)
        })?;
        // The station wants these keys from the new machine. The old copies are of no use any more.
        if let (Some(before), Some(job)) = (self.run().before, job_in(here)) {
            let old = self.folder(&before);
            for i in job.indices {
                for name in [store::record(i), store::nodes(i), store::vrf(i)] {
                    let _ = old.set_aside(&name);
                }
            }
        }
        let keys = job_in(here).map_or(vec![], |j| j.indices);
        self.save(|r| {
            r.stage = Stage::Build;
            r.sent = now();
            r.keys = keys;
        });
        Ok(())
    }

    // ---- building

    fn build(&self) -> Step<()> {
        self.ui.left(Left::Machine);
        let (Some(here), Some(all)) = (self.here(), self.all_keys()) else {
            // Somebody deleted the folder on this computer. The bucket has the same file.
            return self.fetch_sealed();
        };
        let run = self.run();
        let mut p = Progress { total: all.len(), key_secs: KEY_SECS, started: run.sent, ..Progress::default() };
        let mut quiet = 0;
        loop {
            p.done = self.counts().0;
            p.sent = p.done == 0;
            let state = self.retry(Some(&p), || self.cloud().machine())?;
            if let Some(s) = self.status(Some(&p))? {
                p.key_started = s.key_started;
                p.key_secs = if s.key_secs > 0 { s.key_secs } else { p.key_secs };
            }
            let cloud = self.cloud();
            let bucket = cloud.bucket();
            let listed = self.retry(Some(&p), || bucket.finished())?;
            let missing = |i: &&u32| !here.has(&store::record(**i)) && listed.contains(i);
            let new: Vec<u32> = all.iter().filter(missing).copied().collect();
            p.trouble = self.has_note().then(|| screens::STATION_NOTE.into());
            if self.look().open.iter().any(|s| self.is_of_wrong_run(&s.files())) {
                // Somebody has put in the stick of an older run.
                p.trouble = Some(screens::OLD_STICK.into());
            }
            for i in &new {
                self.show_building(&mut p);
                match self.retry(Some(&p), || fetch(&bucket, &here, *i, false))? {
                    Ok(()) => p.done += 1,
                    Err(e) => p.trouble = Some(e),
                }
                self.pause(0)?;
            }
            while self.show_building(&mut p) {
                self.pause(0)?;
            }
            if p.done == p.total {
                self.end(End::Finished);
                return Ok(());
            }
            if matches!(state, Machine::None | Machine::Stopped) {
                // The last files can be in the list only now, so one more round.
                quiet += 1;
                if quiet > 2 {
                    return self.gone(Some(&p));
                }
                self.pause(2)?;
                continue;
            }
            quiet = 0;
            self.pause(LOOK)?;
        }
    }

    fn fetch_sealed(&self) -> Step<()> {
        let here = self.here().expect("a machine");
        let cloud = self.cloud();
        let got = self.retry(None, || {
            let bytes = cloud.bucket().read(store::SEALED, seal::MAX_FILE)?;
            bytes.map(|b| here.put(store::SEALED, &b).map_err(Fail::Other)).transpose()
        })?;
        if got.is_none() || self.all_keys().is_none() {
            self.end(End::Lost("Its files are gone.".into()));
        }
        Ok(())
    }

    /// Shows the progress and copies one key to the stick, if it is in. Returns whether there are more to copy.
    fn show_building(&self, p: &mut Progress) -> bool {
        let id = self.run().machine;
        let s = self.look();
        let mine = s.open.iter().find(|s| ticket_of(&s.files()) == id && !of_another(&s.files(), id.as_deref()));
        let Some(stick) = mine else {
            p.on_stick = None;
            self.ui.show(screens::building(p, now()));
            return false;
        };
        let files = stick.files();
        let (here, keys) = self.keys_of(&id.unwrap_or_default());
        let todo: Vec<u32> = keys.iter().filter(|i| !same_record(&here, &files, **i)).copied().collect();
        p.on_stick = Some(keys.len() - todo.len());
        let full = todo.first().is_some_and(|i| stick.free < size(&here, *i) + (1 << 20));
        if full {
            p.trouble = Some("The PUBLIC stick is full. Change it when all keys are finished.".into());
        }
        self.ui.show(screens::building(p, now()));
        let Some(i) = todo.first().filter(|_| !full) else { return false };
        if let Err(e) = result::copy_key(&here, &files, *i, false) {
            p.trouble = Some(format!("The stick cannot be written. {e}"));
            self.ui.show(screens::building(p, now()));
            return false;
        }
        todo.len() > 1 || self.show_building(p)
    }

    // ---- the end

    /// Until Google confirms that nothing of this run is left. It does not give up, and it cannot be told to.
    fn delete(&self) {
        self.ui.left(Left::Unknown);
        let run = self.run();
        let mut saved = false;
        loop {
            let cloud = self.cloud();
            let mut gone = vec![];
            let mut left: Vec<(Piece, String)> = vec![];
            // The machine costs money, so it goes first. Every finished key is in the storage by now.
            for piece in [
                Piece::Machine,
                Piece::Disk,
                Piece::Registry,
                Piece::Bucket,
                Piece::Role,
                Piece::Account,
                Piece::Subnet,
                Piece::Network,
            ] {
                if piece == Piece::Bucket && !saved {
                    self.ui.show(screens::deleting(&gone, "saving the finished keys on this computer"));
                    saved = self.save_results(&gone, &mut left);
                    if !saved {
                        continue;
                    }
                }
                self.ui.show(screens::deleting(&gone, piece.name()));
                let r = match cloud.delete(piece) {
                    Ok(false) if piece == Piece::Machine => self.settle(&cloud),
                    r => r.map(|_| ()),
                };
                match r {
                    Ok(()) => gone.push(piece),
                    Err(e) => left.push((piece, screens::fail_text(&e))),
                }
            }
            if left.is_empty() {
                break;
            }
            self.ui.beep();
            self.ui.show(screens::not_deleted(&gone, &left, saved, &cloud.name, &run.project));
            self.ui.wait(pace(LOOK));
        }
        let _ = std::fs::remove_dir_all(self.home.join(".records"));
        self.save(|r| r.stage = Stage::Over);
        self.ui.left(Left::Nothing);
        self.ui.beep();
    }

    /// A request that was on its way can still become a machine. Google's list has it soon.
    fn settle(&self, cloud: &Cloud) -> Result<(), Fail> {
        while is_new(self.run().asked) {
            self.ui.wait(pace(10));
            if cloud.delete(Piece::Machine)? {
                break;
            }
        }
        Ok(())
    }

    /// Whether every finished key in the storage is on this computer, with the right sizes and hashes. The storage is not
    /// deleted before.
    fn save_results(&self, gone: &[Piece], left: &mut Vec<(Piece, String)>) -> bool {
        // Without a ticket the machine got no secrets.
        let Some(here) = self.here() else { return true };
        let cloud = self.cloud();
        let bucket = cloud.bucket();
        let tmp = Folder::new(self.home.join(".records"));
        let all = || -> Result<Vec<u32>, Fail> {
            let listed = match cloud.machine_bucket()? {
                true => bucket.finished()?,
                // An earlier try deleted it, after this check.
                false => return Ok(vec![]),
            };
            // The operator can have deleted the machine just when it found a wrong key. With every key there it found none.
            let whole = self.all_keys().is_some_and(|all| all.iter().all(|i| listed.contains(i)));
            if !whole {
                let status = bucket.read(store::STATUS, store::MAX_STATUS)?.and_then(|b| Status::parse(&b).ok());
                if let Some(end) = self.said_wrong(&bucket, &here, status.as_ref())? {
                    self.save(|r| r.end = Some(end));
                }
            }
            // Nobody may use the keys of a run with a wrong node.
            if listed.is_empty() || matches!(self.run().end, Some(End::WrongNode(_))) {
                return Ok(vec![]);
            }
            // The operator can have moved the folder of the run. The station wants this file on the stick too.
            if job_in(&here).is_none()
                && let Some(sealed) = bucket.read(store::SEALED, seal::MAX_FILE)?.filter(|b| seal::header(b).is_ok())
            {
                here.put(store::SEALED, &sealed).map_err(Fail::Other)?;
            }
            // Without any list, the keys in the storage are all that is known.
            let all = self.all_keys().unwrap_or_else(|| listed.clone());
            if self.all_keys().is_none() {
                self.save(|r| r.keys = all.clone());
            }
            let _ = std::fs::remove_dir_all(tmp.path());
            bucket.records(&tmp.path().join("results"))?;
            let mut bad = vec![];
            for (n, &i) in all.iter().enumerate() {
                if !listed.contains(&i) {
                    continue;
                }
                let step = format!("checking the copy of key {} of {}", n + 1, all.len());
                self.ui.show(screens::deleting(gone, &step));
                self.ui.tick();
                let has = || result::has_key(&tmp, &here, i).unwrap_or(false);
                let mut good = has();
                for _ in 0..3 {
                    if !good {
                        // A file of this computer that cannot be written stops everything here.
                        good = fetch(&bucket, &here, i, true)?.is_ok() && has();
                    }
                }
                if !good {
                    bad.push(i);
                }
            }
            Ok(bad)
        };
        self.ui.show(screens::deleting(gone, "checking the keys on this computer"));
        match all() {
            Ok(bad) => {
                for i in &bad {
                    // So that nobody takes the damaged copy for a key.
                    let _ = here.set_aside(&store::record(*i));
                }
                let (done, total) = self.counts();
                if done < total && self.run().end == Some(End::Finished) {
                    let n = total - done;
                    self.save(|r| r.end = Some(End::Lost(format!("{n} of its keys are damaged."))));
                }
                true
            }
            Err(e) => {
                left.push((Piece::Bucket, screens::fail_text(&e)));
                false
            }
        }
    }

    fn over(&self) -> Result<(), String> {
        self.ui.left(Left::Nothing);
        let run = self.run();
        let end = run.end.clone().unwrap_or(End::Stopped);
        match end {
            End::Finished => return self.over_finished(),
            End::WrongNode(index) => return self.over_wrong(index),
            End::NoQuota(why) => loop {
                let screen = screens::no_quota(&why, &run.project, run.region());
                match self.ui.ask(screen).as_str() {
                    "" => return self.start(run.before.clone()),
                    "q" | "Q" => self.quit(),
                    _ => {}
                }
            },
            _ => {}
        }
        let (here, keys) = run.machine.as_ref().map(|m| self.keys_of(m)).unzip();
        let mut before = if self.all_keys().is_some() { run.machine.clone() } else { run.before.clone() };
        loop {
            let (done, total) = self.counts();
            let mut trouble = None;
            if self.has_note() {
                // If the station has ended the run, its keys are of no use for the next machine.
                (before, trouble) = (None, Some(screens::STATION_NOTE_OVER.into()));
            }
            let mut new_stick = false;
            let on = if self.run().copied {
                if let (Pick::One(s), Some(here), Some(keys)) = (self.pick(&self.look()), &here, &keys) {
                    if of_another(&s.files(), run.machine.as_deref()) {
                        // Nothing of this run goes on it.
                    } else if s.files().path().is_dir() {
                        let _ = mend(here, keys, &s.files());
                    } else if station_was_here(&s.path) {
                        // The station ended the run with the finished keys. The next machine is for new ones.
                        before = None;
                    } else {
                        new_stick = true;
                        trouble = Some(screens::NEW_STICK.into());
                    }
                }
                Some(done)
            } else {
                match self.fill_stick() {
                    Some((_, 0)) => {
                        self.save(|r| r.copied = true);
                        Some(done)
                    }
                    Some((StickNow::Copying(n), _)) => Some(n),
                    Some((StickNow::Trouble(t), _)) => {
                        trouble = Some(t);
                        None
                    }
                    _ => None,
                }
            };
            let screen = screens::with_trouble(screens::ended(&end, done, total, on), trouble.as_deref());
            let mut screen = self.with_eject(screen);
            if new_stick {
                screen.keys.insert_str(0, screens::COPY);
            }
            self.ui.show(screen);
            let a = self.ui.wait(pace(1));
            if new_stick && is(&a, "s") {
                self.save(|r| r.copied = false);
            }
            if is(&a, "q") || (a.is_none() && self.ui.ended.get()) {
                self.quit();
            }
            if is(&a, "") {
                break;
            }
        }
        self.start(before)
    }

    /// A node of a key is wrong. Nothing of the run goes on a stick but the note for the station.
    fn over_wrong(&self, index: u32) -> Result<(), String> {
        loop {
            // The operator can have deleted the folder. Every later look for a stick of this run needs the note in it.
            if let Some(here) = self.here().filter(|h| !h.has(store::WRONG_NODE)) {
                let _ = here.put(store::WRONG_NODE, result::unsigned_wrong_node(index).as_bytes());
            }
            if let Pick::One(s) = self.pick(&self.look())
                && self.is_of_wrong_run(&s.files())
                && s.files().has(store::WRONG_NODE)
                && !self.run().copied
            {
                self.save(|r| r.copied = true);
                self.ui.beep();
            }
            self.ui.show(self.with_eject(screens::wrong_node(index, self.run().copied)));
            let a = self.ui.wait(pace(1));
            if is(&a, "q") || (a.is_none() && self.ui.ended.get()) {
                self.quit();
            }
            if is(&a, "") {
                return self.start(None);
            }
        }
    }

    fn over_finished(&self) -> Result<(), String> {
        let keys = self.keys();
        // Without keys here, because the operator deleted the folder, only a new run is left.
        let Some(here) = self.here().filter(|_| !keys.is_empty()) else { return self.start(None) };
        if self.run().copied {
            return self.after_copying(keys.len());
        }
        while let Some((now, need)) = self.fill_stick().filter(|f| f.1 > 0) {
            self.ui.show(screens::stick_for_keys(keys.len(), need, &now));
            let copying = matches!(now, StickNow::Copying(_));
            self.ui.wait(if copying { Duration::ZERO } else { pace(1) });
        }
        // An older list of damaged keys is about files that are replaced now.
        if let Pick::One(s) = self.pick(&self.look())
            && !of_another(&s.files(), self.run().machine.as_deref())
        {
            let _ = mend(&here, &keys, &s.files());
        }
        self.save(|r| r.copied = true);
        self.ui.beep();
        let bytes = keys.iter().map(|i| size(&here, *i)).sum();
        self.last_question(|| self.with_eject(screens::finished(keys.len(), &here.path().display().to_string(), bytes)))
    }

    fn last_question(&self, screen: impl Fn() -> Screen) -> Result<(), String> {
        loop {
            match self.ui.ask(screen()).as_str() {
                "" => self.quit(),
                "n" | "N" => return self.start(None),
                _ => {}
            }
        }
    }

    /// The operator comes back after the station had the keys. It can have found damaged ones.
    fn after_copying(&self, all: usize) -> Result<(), String> {
        let mut last: Option<Result<Vec<u32>, String>> = None;
        loop {
            let mut new_stick = false;
            if let Pick::One(s) = self.pick(&self.look()) {
                new_stick = !s.files().path().is_dir() && !station_was_here(&s.path);
                if ticket_of(&s.files()) == self.run().machine {
                    match mend(&self.folder(&self.run().machine.unwrap_or_default()), &self.keys(), &s.files()) {
                        Ok(v) if v.is_empty() => {}
                        r => last = Some(r),
                    }
                }
            }
            let note = self.has_note().then_some(screens::STATION_NOTE_OVER);
            let screen = screens::with_trouble(screens::copied(all, last.as_ref(), new_stick), note);
            self.ui.show(self.with_eject(screen));
            let a = self.ui.wait(pace(1));
            if new_stick && is(&a, "s") {
                self.save(|r| r.copied = false);
                return Ok(());
            }
            if is(&a, "") || (a.is_none() && self.ui.ended.get()) {
                self.quit();
            }
            if is(&a, "n") {
                return self.start(None);
            }
        }
    }

    /// Copies one key to the stick. Returns what the stick is like, and the bytes that it still needs. `None` if this machine
    /// made no key.
    fn fill_stick(&self) -> Option<(StickNow, u64)> {
        let keys = self.keys();
        let here = self.here().filter(|_| !keys.is_empty())?;
        let whole = |of: &[u32]| of.iter().map(|i| size(&here, *i)).sum::<u64>().max(1);
        let s = self.look();
        let stick = match self.pick(&s) {
            Pick::One(s) => s,
            Pick::Several(_) => return Some((StickNow::Trouble(screens::SEVERAL.into()), whole(&keys))),
            Pick::None if s.closed.is_some() => {
                return Some((StickNow::Trouble(s.closed.expect("checked")), whole(&keys)));
            }
            Pick::None => return Some((StickNow::Out, whole(&keys))),
        };
        let files = stick.files();
        let id = self.run().machine.unwrap_or_default();
        if self.is_of_wrong_run(&files) {
            return Some((StickNow::Trouble(screens::OLD_STICK.into()), whole(&keys)));
        }
        if of_another(&files, Some(&id)) {
            return Some((StickNow::Trouble(screens::other_run(&id)), whole(&keys)));
        }
        let trouble = |e: String| Some((StickNow::Trouble(format!("The stick cannot be written. {e}")), whole(&keys)));
        let todo: Vec<u32> = keys.iter().filter(|i| !same_record(&here, &files, **i)).copied().collect();
        let Some(i) = todo.first() else { return Some((StickNow::Copying(keys.len()), 0)) };
        let need = whole(&todo);
        if stick.free < need + (1 << 20) {
            return Some((StickNow::Full { name: stick.name, free: stick.free }, need));
        }
        // The station finds the run by these.
        for name in [store::TICKET, store::SEALED] {
            if !files.has(name)
                && let Ok(Some(b)) = here.get(name, seal::MAX_FILE)
                && let Err(e) = files.put(name, &b)
            {
                return trouble(e);
            }
        }
        match result::copy_key(&here, &files, *i, false) {
            Ok(_) => Some((StickNow::Copying(keys.len() - todo.len() + 1), need)),
            Err(e) => trouble(e.to_string()),
        }
    }
}

/// Copies the keys again that the station found damaged, and empties its list. Returns their indices. The list is a hint:
/// anybody can write it, and a copy from here does no harm.
fn mend(here: &Folder, keys: &[u32], stick: &Folder) -> Result<Vec<u32>, String> {
    let mut hints = Hints::read(stick);
    let damaged: Vec<u32> = std::mem::take(&mut hints.damaged).into_iter().filter(|i| keys.contains(i)).collect();
    for i in &damaged {
        if !result::has_key(here, here, *i).unwrap_or(false) {
            return Err(format!("The copy of index {i} on this computer is damaged too."));
        }
        result::copy_key(here, stick, *i, true).map_err(|e| format!("The stick cannot be written. {e}"))?;
    }
    if !damaged.is_empty() {
        hints.write(stick)?;
    }
    Ok(damaged)
}

/// The station puts the public files of a run into a folder with this start.
fn station_was_here(stick: &std::path::Path) -> bool {
    let names = std::fs::read_dir(stick).into_iter().flatten().filter_map(|e| e.ok()?.file_name().into_string().ok());
    names.take(1000).any(|n| n.starts_with("pqkeygen-"))
}

fn ids_of(v: &Value, key: &str) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p[key].as_str())
        .filter(|p| is_project(p))
        .map(Into::into)
        .collect()
}

/// The id of a Google project, so that it cannot be taken for a flag.
fn is_project(p: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:".contains(&b);
    p.starts_with(|c: char| c.is_ascii_lowercase()) && p.len() <= 100 && p.bytes().all(plain)
}

/// Whether a quota has room for one more. `None` if the answer does not have it.
fn has_room(v: &Value, metric: &str) -> Option<bool> {
    let q = v["quotas"].as_array()?.iter().find(|q| q["metric"] == metric)?;
    Some(q["limit"].as_f64()? - q["usage"].as_f64().unwrap_or(0.0) >= 1.0)
}

/// Whether a quota is at least 1 in `region`. Google lists a region with an own value under its name, and all others
/// together in one entry, which has no value if they have none. How much of it is used is not in the answer.
fn quota_in(v: &Value, region: &str) -> Option<bool> {
    let all = v["dimensionsInfos"].as_array()?;
    let own = all.iter().find(|i| i["dimensions"]["region"] == region);
    let has = |i: &&Value| i["applicableLocations"].as_array().is_some_and(|l| l.iter().any(|l| l == region));
    let value = &own.or(all.iter().find(has))?["details"]["value"];
    Some(value.as_str().is_some_and(|v| v.parse::<i64>().is_ok_and(|v| v >= 1)))
}

/// Whether a request is so young that Google's list may not have the machine yet.
fn is_new(asked: u64) -> bool {
    asked > 0 && Duration::from_secs(now().saturating_sub(asked)) < pace(NEW)
}

/// Codes of Google for a request that ended because there was no free machine.
fn is_full(code: &str) -> bool {
    ["RESOURCE_POOL_EXHAUSTED", "STOCKOUT", "CAPACITY", "TIMEOUT", "EXPIRED"].iter().any(|c| code.contains(c))
}

fn ticket_of(f: &Folder) -> Option<String> {
    let bytes = f.get(store::TICKET, ticket::MAX_FILE).ok()??;
    Ticket::parse(&bytes).ok().map(|t| t.machine_id())
}

/// The machine that can open the secrets in `f`.
fn sealed_for(f: &Folder) -> Option<String> {
    let bytes = f.get(store::SEALED, seal::MAX_FILE).ok()??;
    seal::header(&bytes).ok().map(|h| h.0)
}

/// Whether a stick has the ticket or the secrets of another machine than `id`. Its keys are of another run then.
fn of_another(f: &Folder, id: Option<&str>) -> bool {
    [ticket_of(f), sealed_for(f)].into_iter().flatten().any(|m| Some(&m[..]) != id)
}

fn job_in(f: &Folder) -> Option<Job> {
    let bytes = f.get(store::SEALED, seal::MAX_FILE).ok()??;
    seal::header(&bytes).ok().map(|h| h.1)
}

fn same_record(a: &Folder, b: &Folder, index: u32) -> bool {
    let get = |f: &Folder| f.get(&store::record(index), result::MAX_FILE).ok().flatten();
    get(a).is_some_and(|r| Some(r) == get(b))
}

fn size(f: &Folder, index: u32) -> u64 {
    let of = |name: String| std::fs::metadata(f.path().join(name)).map_or(0, |m| m.len());
    of(store::record(index)) + of(store::nodes(index)) + of(store::vrf(index))
}

/// Copies one key to this computer. The outer error is one of Google or of this computer: try again. The inner one is a
/// damaged file.
fn fetch(bucket: &Bucket, here: &Folder, index: u32, again: bool) -> Result<Result<(), String>, Fail> {
    bucket.fail.take();
    match result::copy_key(bucket, here, index, again) {
        Ok(true) => Ok(Ok(())),
        Ok(false) => Ok(Err(format!("index {index} is not in the storage"))),
        Err(e) => match (bucket.fail.take(), e) {
            (Some(f), _) => Err(f),
            (None, Error::Other(e)) => Err(Fail::Other(format!("This computer cannot store a key. {e}"))),
            (None, e) => Ok(Err(e.to_string())),
        },
    }
}

/// The list of validators in the top folder of the stick, as the station reads it.
fn validators_on(s: &Stick) -> Validators {
    let names = std::fs::read_dir(&s.path).into_iter().flatten().filter_map(|e| e.ok()?.file_name().into_string().ok());
    let mut deposits: Vec<String> =
        names.take(1000).filter(|n| n.starts_with("deposit_data-") && n.ends_with(".json")).collect();
    let file = match (s.path.join("validators.json").exists(), deposits.len()) {
        (true, _) => "validators.json".to_string(),
        (false, 1) => deposits.remove(0),
        _ => return Validators::None,
    };
    let read = |name: &str, max: u64| read_untrusted(&s.path.join(name), max).map_err(|e| e.to_string());
    let list = match read(&file, validators::MAX_FILE).and_then(|b| validators::File::parse(&b)) {
        Ok(l) => l,
        Err(e) => return Validators::Bad(pqkeygen_core::json::printable(&e, 200)),
    };
    let own = read("network.json", 1 << 20).ok().and_then(|b| Network::from_file(&b).ok());
    let known = network::built_in().into_iter().chain(own).find(|n| list.check_network(n).is_ok());
    let mainnet =
        Network { name: "mainnet".into(), chain_id: 1, genesis_fork_version: [0; 4], ..network::built_in().remove(0) };
    match known {
        _ if list.check_network(&mainnet).is_ok() => {
            Validators::Bad(format!("{file} is for mainnet. A rented machine makes no mainnet keys"))
        }
        Some(n) => Validators::Some { count: list.count(), network: n.name, file },
        None => Validators::Bad(format!("{file} is for an unknown network. Put its network.json on the stick too")),
    }
}
