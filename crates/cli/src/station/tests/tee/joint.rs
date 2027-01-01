//! Both sides of a run together: the real `pqkeygen-tee` with a gcloud of the test, the real loop of the machine with small
//! trial keys, and menu 9. One folder is the PUBLIC stick, and the test carries it from one computer to the other.

use std::time::Duration;

use pqkeygen_tee::store::Hints;

use super::cloud as common;
use super::*;

#[path = "../../../../../tee-online/tests/world/mod.rs"]
mod world;

use world::{Tool, World, program};

/// The online computer, Google and the station.
struct Both {
    w: World,
    host: Fake,
}

impl Both {
    /// `keys` of the list are on the PUBLIC stick. The KEYSTORE stick is out.
    fn new(name: &str, keys: &[(u8, Option<u32>, u16)]) -> Self {
        let w = World::with(program("pqkeygen-tee", "pqkeygen-tee-online"), &format!("joint-{name}"));
        let host = Fake::new(&format!("joint-{name}"));
        *host.public.lock().unwrap() = Some(Fs::Fat32);
        host.lose_ks();
        w.write("sticks/PUBLIC/network.json", network_json());
        w.write("sticks/PUBLIC/validators.json", list_json(keys));
        std::fs::create_dir(w.dir.join("sticks/PUBLIC/photos")).unwrap();
        w.write("sticks/PUBLIC/photos/cat.jpg", "cat");
        Self { w, host }
    }

    /// A machine that makes real trial keys, and stops at the index `stop`.
    fn machine(&self, stop: u32) -> std::thread::JoinHandle<Result<(), String>> {
        self.w.machine_of(stop, |_| (), build)
    }

    /// Takes the PUBLIC stick to the station, and one visit there.
    fn visit(&self, input: &[&str]) -> String {
        self.w.stick_out();
        std::fs::rename(self.w.dir.join("pocket"), self.host.public_dir()).unwrap();
        let mut all = vec!["", "9"];
        all.extend(input);
        let term = Script::new(&all);
        if let Err(e) = station(&term, &self.host).main() {
            panic!("{e}\n{}", term.text());
        }
        fits(&term.text());
        term.text()
    }

    /// Back to the online computer.
    fn back(&self) {
        std::fs::rename(self.host.public_dir(), self.w.dir.join("pocket")).unwrap();
        self.w.stick_in();
    }

    /// The first visit with the test mnemonic and the list of the stick, as trial keys.
    fn first_visit(&self) -> String {
        let plug = plug(&self.host);
        let mut input = vec!["e", "", "", "", "", "16", "x", "n", PW, PW, "12", MNEMONIC, "", ""];
        input.extend([plug.as_str(), "ERASE", LUKS, LUKS, ""]);
        self.visit(&input)
    }

    /// The last visit, with the registration.
    fn last_visit(&self, indices: &[u32]) -> String {
        let mut input = vec![LUKS, PW, "", "n", "1"];
        input.extend(SIGN);
        let text = self.visit(&input);
        assert!(text.contains(&format!("REGISTERED: {} validators on Test Net", indices.len())), "{text}");
        complete(&self.host, indices);
        text
    }

    /// The tool from its first screen to the ticket on the stick.
    fn to_ticket(&self, mut t: Tool) -> Tool {
        t.expect("[Enter] start the machine").read_it().send("");
        t.expect("go to the station").expect("Be back here before");
        t
    }

    fn end(self) {
        self.w.end();
        done_with(self.host);
    }
}

#[test]
fn a_run_from_the_ticket_to_the_registration() {
    let b = Both::new("normal", &[(1, Some(3), 0), (2, Some(9), 0)]);
    let machine = b.machine(99);
    let mut t = b.w.open();
    t.expect("2, Test Net, from validators.json");
    let mut t = b.to_ticket(t);
    let text = b.first_visit();
    assert!(text.contains("THIS MACHINE IS GENUINE.") && text.contains("Validators       2 (index 3, 9)"), "{text}");
    assert!(text.contains("about 6 hours to be back") || text.contains("at most 6 hours"), "{text}");
    b.back();
    t.expect("The machine has your secrets.").expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    b.w.nothing_left();
    b.last_visit(&[3, 9]);

    // The tool leaves the stick as the station gave it back.
    b.back();
    let mut t = b.w.open();
    t.expect("All 2 keys were copied");
    std::thread::sleep(Duration::from_millis(500));
    assert!(!b.w.stick().0.exists(), "nothing is copied again");
    // The next run on the same stick is a new one for both sides.
    let machine = b.machine(99);
    t.send("n");
    let mut t = b.to_ticket(t);
    t.expect("the empty KEYSTORE stick");
    b.host.lose_ks();
    let text = b.visit(&["m", "", "p"]);
    assert!(text.contains("[n] new mnemonic") && !text.contains("not finished"), "{text}");
    t.kill();
    drop(machine);
    b.end();
}

#[test]
fn a_lost_machine_and_the_next_one() {
    let b = Both::new("lost", &[(1, Some(0), 0), (2, Some(1), 0), (3, Some(2), 0)]);
    let machine = b.machine(1);
    let mut t = b.to_ticket(b.w.open());
    b.first_visit();
    b.back();
    t.expect("key 2 of 3").expect("1 on the PUBLIC stick");
    b.w.write("fake/status", "TERMINATED");
    b.w.write("fake/fail", "");
    machine.join().unwrap().unwrap_err();
    t.expect("The machine stopped.").expect("1 of 3 keys are finished. They are on the PUBLIC stick.");
    b.w.nothing_left();

    b.w.write("fake/status", "RUNNING");
    let machine = b.machine(99);
    t.send("").expect("the KEYSTORE stick of this run");
    let mut t = b.to_ticket(t);
    t.expect("You need both passwords.");
    let text = b.visit(&[LUKS, PW, ""]);
    assert!(text.contains("1 of 3 are made") && text.contains("1 of 3 keys are finished and good."), "{text}");
    assert!(text.contains("The secrets of 2 keys are on the PUBLIC stick"), "{text}");
    b.back();
    t.expect("The machine has your secrets.").expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    // The first key is on the station already, and it does not come a second time.
    assert_eq!(Folder(b.w.stick().0.clone()).get(&store::record(0), 1 << 20).unwrap(), None);
    b.last_visit(&[0, 1, 2]);
    b.end();
}

#[test]
fn a_damaged_key_comes_a_second_time() {
    let b = Both::new("damaged", &[(1, Some(0), 0), (2, Some(1), 0)]);
    let machine = b.machine(99);
    let mut t = b.to_ticket(b.w.open());
    b.first_visit();
    b.back();
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();

    let good = b.w.stick().get(&store::vrf(1), 1 << 20).unwrap().unwrap();
    let mut bad = good.clone();
    bad[9] ^= 1;
    b.w.stick().put(&store::vrf(1), &bad).unwrap();
    let text = b.visit(&[LUKS, PW, ""]);
    assert!(text.contains("1 of 2 keys are finished and good.") && text.contains("stick: index 1."), "{text}");
    b.back();
    let mut t = b.w.open();
    t.expect("These damaged keys are on the PUBLIC stick again").expect("  1\n").send("");
    t.done();
    assert_eq!(b.w.stick().get(&store::vrf(1), 1 << 20).unwrap().unwrap(), good);
    assert_eq!(Hints::read(&b.w.stick()).damaged, Vec::<u32>::new());
    assert!(b.w.stick().get(&store::record(0), 1 << 20).unwrap().is_none(), "only the damaged key");
    b.last_visit(&[0, 1]);
    b.end();
}

/// The machine finds a wrong node in its second key. Its note goes over the online computer to the station.
#[test]
fn a_wrong_node_ends_the_run_on_both_sides() {
    let b = Both::new("wrong", &[(1, Some(0), 0), (2, Some(1), 0), (3, Some(2), 0)]);
    let machine = b.machine(1);
    let mut t = b.to_ticket(b.w.open());
    b.first_visit();
    b.back();
    t.expect("key 2 of 3").expect("1 on the PUBLIC stick");
    b.w.write("fake/wrong", "");
    machine.join().unwrap().unwrap_err();
    b.w.write("fake/status", "TERMINATED");
    t.expect("The key with index 1 is wrong.").expect("The PUBLIC stick has a note about this.");
    b.w.nothing_left();
    let text = b.visit(&[LUKS, PW, "", "p"]);
    assert!(stopped(&text).contains("a node of index 1 is wrong."), "{text}");
    assert!(stopped(&text).contains("Finished keys: index 0-1\n"), "{text}");
    assert!(!read_manifest(&b.host.ks()).is_ok_and(|m| !m.keys.is_empty()), "no key was stored");
    ended(&b.host);
    b.back();
    t.send("q");
    t.done();
    b.end();
}

/// The KEYSTORE stick is lost after the machine has made the keys. The same keys again, with the same PUBLIC stick.
#[test]
fn a_second_start_after_the_keystore_stick_was_lost() {
    let b = Both::new("lost-stick", &[(1, Some(0), 0), (2, Some(1), 0)]);
    let machine = b.machine(99);
    let mut t = b.to_ticket(b.w.open());
    b.first_visit();
    b.back();
    t.expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();

    std::fs::remove_dir_all(b.host.ks()).unwrap();
    *b.host.luks.lock().unwrap() = None;
    b.host.lose_ks();
    let text = b.visit(&["l", "n", ""]);
    assert!(text.contains("start a new machine") && text.contains("an empty KEYSTORE stick"), "{text}");
    b.back();
    let machine = b.machine(99);
    let mut t = b.w.open();
    t.expect("All 2 keys were copied").expect("[n] start a new machine").send("n");
    t.expect("[Enter] start the machine").read_it().send("");
    t.expect("or if\nthe KEYSTORE stick is lost").send("m");
    t.expect("go to the station").expect("Be back here before");
    let plug = plug(&b.host);
    let mut input = vec!["l", "n", "", "x", PW, PW, "12", MNEMONIC, "", ""];
    input.extend([plug.as_str(), "ERASE", LUKS, LUKS, ""]);
    let text = b.visit(&input);
    assert!(text.contains("TRIAL KEYS of height 16") && !text.contains("[n] new mnemonic"), "{text}");
    b.back();
    t.expect("The machine has your secrets.").expect("All 2 keys are on the PUBLIC stick").send("");
    t.done();
    machine.join().unwrap().unwrap();
    b.last_visit(&[0, 1]);
    b.end();
}
