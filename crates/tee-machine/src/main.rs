//! The program on the rented machine, in Google Confidential Space (docs/tee-protocol.md). The steps are in
//! `pqkeygen_tee::machine`. Here are Google's storage, the token socket, and how pqkeygen runs without a network.
//!
//! Google logs the environment, the arguments and the claims, and its operator can read what goes over the network. So the
//! account seeds and the result key are in the memory of this program and of its child only. The child gets a seed through a
//! pipe. The program takes no argument and no variable: a changed start is a refusal at the station.

#[cfg(target_os = "linux")]
mod google;
#[cfg(target_os = "linux")]
mod offline;

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOC: pqkeygen_core::process::Wiping<std::alloc::System> = pqkeygen_core::process::Wiping(std::alloc::System);

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this program runs in Google Confidential Space only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use pqkeygen_core::seeds::AccountSeed;
    use pqkeygen_tee::machine::{Agent, Builder, Built, Clock, NoKey, Pqkeygen, SystemClock, WAIT};
    use pqkeygen_tee::seal::Job;

    use crate::google::{Curl, Google};
    use crate::offline;

    /// Where things are in the image and on the machine.
    struct Places {
        metadata: String,
        storage: String,
        /// The socket of Google's launcher.
        socket: PathBuf,
        pqkeygen: PathBuf,
        /// In memory.
        work: PathBuf,
        backend: String,
        clock: Box<dyn Clock>,
    }

    fn places() -> Places {
        let real = Places {
            metadata: "http://metadata.google.internal".into(),
            storage: "https://storage.googleapis.com".into(),
            socket: "/run/container_launcher/teeserver.sock".into(),
            pqkeygen: "/opt/pqkeygen/pqkeygen".into(),
            work: "/dev/shm/pqkeygen".into(),
            backend: "cuda".into(),
            clock: Box::new(SystemClock),
        };
        // A folder of a test: the address of its Google, its socket, and the pqkeygen of this build. A release does not have
        // this code.
        #[cfg(debug_assertions)]
        if let Some(dir) = std::env::var_os("PQKEYGEN_TEE_TEST_MACHINE").map(PathBuf::from) {
            let google = std::fs::read_to_string(dir.join("google")).expect("the address of the test");
            let speed = std::fs::read_to_string(dir.join("speed")).map_or(100, |s| s.parse().expect("a number"));
            return Places {
                metadata: google.clone(),
                storage: google,
                socket: dir.join("socket"),
                pqkeygen: dir.join("pqkeygen"),
                work: dir.join("work"),
                backend: "cpu".into(),
                clock: Box::new(Fast(std::time::Instant::now(), speed)),
            };
        }
        real
    }

    /// So many times as fast, for a test.
    #[cfg(debug_assertions)]
    struct Fast(std::time::Instant, u64);

    #[cfg(debug_assertions)]
    impl Clock for Fast {
        fn now(&self) -> u64 {
            pqkeygen_core::output::unix_now() + self.0.elapsed().as_millis() as u64 * self.1 / 1000
        }
        fn sleep(&self, secs: u64) {
            std::thread::sleep(std::time::Duration::from_millis(secs * 1000 / self.1));
        }
    }

    /// The machine has its secrets.
    static BUSY: AtomicBool = AtomicBool::new(false);

    /// Notes that the work began.
    struct Noted(Pqkeygen);

    impl Builder for Noted {
        fn build(&self, job: &Job, index: u32, seed: &AccountSeed) -> Result<Built, NoKey> {
            BUSY.store(true, Ordering::Relaxed);
            self.0.build(job, index, seed)
        }
    }

    pub fn main() {
        pqkeygen_core::process::harden();
        println!("pqkeygen-tee-machine {}", env!("CARGO_PKG_VERSION"));
        if std::env::args_os().len() > 1 {
            eprintln!("this program takes no arguments");
            std::process::exit(1);
        }
        // Google switches the machine off when this program ends. It costs money until then, so it ends in any case: the
        // loop gives up after 6 hours, and this thread an hour later if the loop hangs. After the first secret Google's own
        // limit of 3 days is left, and one for each key.
        std::thread::spawn(|| {
            let clock = places().clock;
            clock.sleep(WAIT + 3600);
            if !BUSY.load(Ordering::Relaxed) {
                std::process::exit(1);
            }
        });
        let p = places();
        let result = std::fs::create_dir_all(p.work.join("keys"))
            .map_err(|e| format!("{}: {e}", p.work.display()))
            .and_then(|_| {
                let google =
                    Google::new(Curl::new("/usr/bin/curl"), &p.metadata, &p.storage, p.socket, p.work.join("header"));
                let builder = Noted(Pqkeygen {
                    program: p.pqkeygen,
                    work: p.work.join("keys"),
                    backend: p.backend,
                    offline: Some(offline::no_network),
                });
                let self_test = || builder.0.self_test();
                Agent { store: &google, tokens: &google, builder: &builder, clock: &*p.clock, self_test: &self_test }
                    .run()
            });
        // status.json has the reason. It has no secret, and this output is off in Google's logs.
        match result {
            Ok(()) => println!("finished"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
}
