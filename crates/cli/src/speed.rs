//! How long a key takes on this machine, for the estimate before a build.

#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use pqkeygen_backend::cpu::Cpu;
use pqkeygen_backend::{DeviceKind, SubtreeBackend, VrfJob, XmssJob};
#[cfg(target_os = "linux")]
use pqkeygen_backend::{Kind, Spec};
use pqkeygen_core::keygen::{self, VrfChoice};

/// In the error of [`Speed::measure`] for a backend whose nodes differ from the CPU's.
pub const WRONG_NODES: &str = "it gives wrong nodes";

/// Seconds per leanXMSS node of level 10 and per leanVRF slot, from a short build on this machine. The leanVRF nodes of
/// a short key cover fewer slots than those of a full one.
#[derive(Clone, Copy, Debug)]
pub struct Speed {
    xmss: f64,
    vrf: f64,
    /// The VRF runs on its own CPU threads while the GPU builds leanXMSS.
    vrf_parallel: bool,
}

impl Speed {
    /// Seconds for one key of height `b` with `passes` passes, checks included (a rough 10%).
    pub fn key_secs(&self, b: u32, passes: u32) -> f64 {
        let x = (1u64 << (b - 10)) as f64 * self.xmss;
        let job = VrfJob::new(&[0; 32], 0..=((1u64 << b) - 1) as u32).expect("non-empty");
        let v = ((job.nodes().end() - job.nodes().start() + 1) << job.level()) as f64 * self.vrf;
        let pass = if self.vrf_parallel { x.max(v) } else { x + v };
        pass * f64::from(passes) * 1.1
    }

    /// Builds a few nodes twice, with public test seeds. A backend whose nodes differ from the CPU's is an error.
    pub fn measure(backend: &mut dyn SubtreeBackend, vrf: VrfChoice, threads: usize) -> Result<Self, String> {
        Self::measure_for(backend, vrf, threads, Duration::ZERO)
    }

    /// As [`Speed::measure`], but it builds the nodes again and again: for `each` to warm up, then for `each` with the
    /// clock on. A GPU raises its clock only after some work.
    fn measure_for(
        backend: &mut dyn SubtreeBackend,
        vrf: VrfChoice,
        threads: usize,
        each: Duration,
    ) -> Result<Self, String> {
        let info = backend.info();
        let gpu = info.device_kind != DeviceKind::Cpu;
        let vrf_on_device = keygen::vrf_on_backend(vrf, &info).map_err(|e| e.to_string())?;
        let time = |f: &mut dyn FnMut() -> Result<(), String>| -> Result<f64, String> {
            let mut round = || -> Result<f64, String> {
                let (t, mut n) = (Instant::now(), 0);
                loop {
                    f()?;
                    n += 1;
                    if t.elapsed() >= each {
                        return Ok(t.elapsed().as_secs_f64() / f64::from(n));
                    }
                }
            };
            round()?; // the first call loads kernels and buffers
            round()
        };
        let xjob = XmssJob::new(&[7; 32], if gpu { 22 } else { 16 }).expect("b in range");
        let xn = if gpu { backend.preferred_xmss_nodes().min(xjob.nodes()) } else { 8 };
        let mut xout = vec![[0u8; 20]; xn as usize];
        let tx = time(&mut || backend.xmss_subtree_roots(&xjob, 0..xn, &mut xout).map_err(|e| e.to_string()))?;
        if info.kind != "cpu" {
            let js: Vec<u32> = (0..xn).step_by((xn as usize / 8).max(1)).chain([xn - 1]).collect();
            for j in js {
                agree(&xout[j as usize], &format!("leanXMSS node {j}"), &mut || {
                    let mut want = [[0u8; 20]];
                    Cpu::new(threads).xmss_subtree_roots(&xjob, j..j + 1, &mut want).map_err(|e| e.to_string())?;
                    Ok(want[0])
                })?;
            }
        }
        let vjob = VrfJob::new(&[7; 32], 0..=(1 << 20) - 1).expect("non-empty");
        let v0 = *vjob.nodes().start();
        let vn = 8u64;
        let mut vout = vec![[0u8; 40]; vn as usize];
        let tv = if vrf_on_device {
            let secs =
                time(&mut || backend.vrf_subtree_roots(&vjob, v0..v0 + vn, &mut vout).map_err(|e| e.to_string()))?;
            agree(&vout, "leanVRF", &mut || {
                let mut want = vec![[0u8; 40]; vn as usize];
                Cpu::new(threads).vrf_subtree_roots(&vjob, v0..v0 + vn, &mut want).map_err(|e| e.to_string())?;
                Ok(want)
            })?;
            secs
        } else {
            let mut cpu = Cpu::new(threads);
            time(&mut || cpu.vrf_subtree_roots(&vjob, v0..v0 + vn, &mut vout).map_err(|e| e.to_string()))?
        };
        backend.wipe().map_err(|e| e.to_string())?;
        Ok(Self {
            xmss: tx / f64::from(xn),
            vrf: tv / (vn << vjob.level()) as f64,
            vrf_parallel: gpu && !vrf_on_device,
        })
    }
}

/// Fails if the CPU gives another value than the backend's `got`. The CPU can fault too, so it computes a value that differs
/// twice more, as the check of a build does. The backend is to blame only if the CPU gives one value each time.
fn agree<T: PartialEq>(got: &T, what: &str, cpu: &mut dyn FnMut() -> Result<T, String>) -> Result<(), String> {
    let first = cpu()?;
    if first == *got {
        return Ok(());
    }
    let again = [cpu()?, cpu()?];
    if again.iter().all(|v| v == got) {
        Ok(())
    } else if again.iter().all(|v| *v == first) {
        Err(format!("{WRONG_NODES}, {what}"))
    } else {
        Err(format!("the CPU of this computer gives different values for one node, {what}"))
    }
}

/// How long [`Trial::run`] waits for one backend.
#[cfg(target_os = "linux")]
const PATIENCE: Duration = Duration::from_secs(120);

/// The speed of one backend, measured in a process of its own.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct Trial {
    pub spec: Spec,
    pub speed: Speed,
    /// The name of the card, as the backend knows it.
    pub name: String,
}

/// The last bytes that a pipe gave. A thread reads it, so the writer never waits.
#[cfg(target_os = "linux")]
struct Tail {
    last: Arc<Mutex<Vec<u8>>>,
    ended: mpsc::Receiver<()>,
}

#[cfg(target_os = "linux")]
impl Tail {
    const KEEP: usize = 16 << 10;

    fn new(mut pipe: impl Read + Send + 'static) -> Self {
        let last = Arc::new(Mutex::new(Vec::new()));
        let (end, ended) = mpsc::channel();
        let kept = last.clone();
        std::thread::spawn(move || {
            // Dropped when the pipe ends.
            let _end: mpsc::Sender<()> = end;
            let mut buf = [0u8; 4096];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
                        kept.extend_from_slice(&buf[..n]);
                        let old = kept.len().saturating_sub(Self::KEEP);
                        kept.drain(..old);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        Self { last, ended }
    }

    /// The text, at the end of the pipe or after `wait`: another process can keep it open.
    fn text(&self, wait: Duration) -> String {
        let _ = self.ended.recv_timeout(wait);
        String::from_utf8_lossy(&self.last.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
    }
}

#[cfg(target_os = "linux")]
impl Trial {
    /// Runs `pqkeygen speed` for `spec`. A GPU runtime can crash or hang on a card that it does not support. Then only
    /// that process ends. An error is one short line.
    pub fn run(spec: Spec) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(exe);
        cmd.args(["speed", "--backend", &spec_name(spec)]);
        Self::from_command(cmd, PATIENCE)
    }

    fn from_command(mut cmd: Command, patience: Duration) -> Result<Self, String> {
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let t = Instant::now();
        let (out, err) = (child.stdout.take().map(Tail::new), child.stderr.take().map(Tail::new));
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if t.elapsed() > patience {
                // Not waited for: a process that hangs in the driver may not end.
                let _ = child.kill();
                return Err(format!("no answer in {} s", patience.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // What the process wrote is in the pipes already.
        let end = Instant::now() + Duration::from_secs(2).min(patience.saturating_sub(t.elapsed()));
        let text =
            |p: Option<Tail>| p.map(|p| p.text(end.saturating_duration_since(Instant::now()))).unwrap_or_default();
        let (out, err) = (text(out), text(err));
        match err.lines().rev().find_map(|l| l.strip_prefix("error: ")) {
            // The reason comes after the names of the calls.
            Some(why) => Err(pqkeygen_core::json::printable(why.rsplit(": ").next().unwrap_or(why), 100)),
            None if !status.success() => Err(format!("it stopped: {status}")),
            None => out.lines().find_map(Self::parse).ok_or_else(|| "it gave no numbers".to_string()),
        }
    }

    /// The line that `pqkeygen speed` prints. The runtimes may print others.
    fn line(&self) -> String {
        let s = &self.speed;
        format!("speed {} {:e} {:e} {} {}", spec_name(self.spec), s.xmss, s.vrf, s.vrf_parallel, self.name)
    }

    pub fn parse(line: &str) -> Option<Self> {
        let mut words = line.strip_prefix("speed ")?.splitn(5, ' ');
        let spec = words.next()?.parse().ok()?;
        let mut secs = || words.next()?.parse::<f64>().ok().filter(|s| s.is_finite() && *s > 0.0);
        let (xmss, vrf) = (secs()?, secs()?);
        let vrf_parallel = words.next()?.parse().ok()?;
        let name = pqkeygen_core::json::printable(words.next().unwrap_or_default(), 60);
        Some(Self { spec, speed: Speed { xmss, vrf, vrf_parallel }, name })
    }
}

/// `cpu`, `hip:0`: as `--backend` takes it.
#[cfg(target_os = "linux")]
pub fn spec_name(spec: Spec) -> String {
    match spec.device {
        Some(d) => format!("{}:{d}", spec.kind.name()),
        None => spec.kind.name().into(),
    }
}

/// The same with the name that people know.
#[cfg(target_os = "linux")]
pub fn label(spec: Spec) -> String {
    match spec.kind {
        Kind::Hip | Kind::Sycl | Kind::Vulkan => format!("{} ({})", kind_label(spec.kind), spec_name(spec)),
        _ => spec_name(spec),
    }
}

#[cfg(target_os = "linux")]
pub fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Hip => "ROCm",
        Kind::Sycl => "SYCL",
        Kind::Vulkan => "Vulkan",
        _ => kind.name(),
    }
}

/// The card's name from the line that a backend lists for it.
#[cfg(target_os = "linux")]
pub fn card_name(device: &str) -> &str {
    let name = device.split(" | ").next().unwrap_or(device);
    name.split(", ").next().unwrap_or(name)
}

/// The first card, else the first graphics chip inside a processor. The kernels need 64-bit integers. SYCL also lists
/// CPUs, and a GPU once more for OpenCL: only GPUs on Level Zero count there.
#[cfg(target_os = "linux")]
pub fn best_device(kind: Kind, devs: &[String]) -> Option<usize> {
    let usable = |d: &String| match kind {
        Kind::Sycl => d.contains("Level-Zero") && d.contains(" | gpu "),
        _ => !software(d) && !d.contains("shaderInt64 false"),
    };
    // As the vulkan backend and as the others write it.
    let chip = |d: &String| d.contains(" | INTEGRATED_GPU | ") || d.ends_with(", integrated gpu");
    let gpu = |integrated: bool| devs.iter().position(|d| usable(d) && chip(d) == integrated);
    gpu(false).or_else(|| gpu(true))
}

/// Mesa's Vulkan drivers have one that computes on the CPU, slower than the cpu backend.
#[cfg(target_os = "linux")]
pub fn software(device: &str) -> bool {
    device.contains(" | CPU | ")
}

/// `pqkeygen speed --backend B`: measures one backend for some seconds. Without a device number it takes the best one.
#[cfg(target_os = "linux")]
pub fn run(mut args: crate::Args) -> Result<(), String> {
    let mut spec: Spec = args.value("--backend")?.ok_or("--backend is required")?.parse()?;
    args.done()?;
    let devs = pqkeygen_backend::devices(spec.kind)?;
    if spec.device.is_none() && spec.kind != Kind::Cpu {
        spec.device = Some(best_device(spec.kind, &devs).ok_or("no GPU found")?);
    }
    let name = devs.get(spec.device.unwrap_or(0)).map(|d| card_name(d).to_string()).unwrap_or_default();
    let mut backend = pqkeygen_backend::open(spec, 0).map_err(|e| e.to_string())?;
    let speed = Speed::measure_for(backend.as_mut(), VrfChoice::Auto, 0, Duration::from_secs(2))?;
    println!("{}", Trial { spec, speed, name }.line());
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn sh(script: &str, millis: u64) -> Result<Trial, String> {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        Trial::from_command(cmd, Duration::from_millis(millis))
    }

    #[test]
    fn a_trial_reads_its_own_line() {
        let spec = Spec { kind: Kind::Hip, device: Some(1) };
        let t = Trial {
            spec,
            speed: Speed { xmss: 2.5e-4, vrf: 1.25e-9, vrf_parallel: true },
            name: "A Card gfx1201".into(),
        };
        let back = Trial::parse(&t.line()).unwrap();
        assert_eq!(back.name, t.name);
        assert_eq!((back.spec, format!("{:?}", back.speed)), (spec, format!("{:?}", t.speed)));
        for bad in ["", "speed", "speed hip:0 1", "speed hip:0 0 1 true", "speed hip:0 NaN 1 true", "speed x 1 1 true"]
        {
            assert!(Trial::parse(bad).is_none(), "{bad}");
        }
    }

    /// The runtime prints, fails, crashes or hangs.
    #[test]
    fn a_trial_outlives_its_process() {
        let ok = sh("echo hello; echo speed hip:0 1e-4 1e-6 false", 60_000).unwrap();
        assert_eq!(spec_name(ok.spec), "hip:0");
        assert_eq!(sh("echo noise >&2; echo error: no GPU found >&2; exit 1", 60_000).unwrap_err(), "no GPU found");
        let hip = "error: device error: hip device count (-1): hipGetDeviceCount(n) at cuda/xmss.cu:632: no device";
        assert_eq!(sh(&format!("echo '{hip}' >&2; exit 1"), 60_000).unwrap_err(), "no device");
        assert!(sh("kill -SEGV $$", 60_000).unwrap_err().starts_with("it stopped: signal: 11"));
        assert_eq!(sh("true", 60_000).unwrap_err(), "it gave no numbers");
        assert_eq!(sh("exec sleep 60", 1_000).unwrap_err(), "no answer in 1 s");
        let noisy =
            "head -c 300000 /dev/zero | tr '\\0' x; head -c 300000 /dev/zero >&2; echo; echo speed hip:0 1 1 true";
        assert_eq!(spec_name(sh(noisy, 60_000).unwrap().spec), "hip:0", "more than a pipe holds");
        let t = Instant::now();
        sh("sleep 30 & echo speed hip:0 1 1 true", 60_000).unwrap();
        assert!(t.elapsed() < Duration::from_secs(20), "the child of the child has the pipe open");
    }

    #[test]
    fn a_card_goes_before_a_chip() {
        let of = |kind, d: &[&str]| best_device(kind, &d.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let best = |d: &[&str]| of(Kind::Hip, d);
        let (chip, card) = ("gfx1036, 512 MiB, integrated gpu", "gfx1201, 16304 MiB, discrete gpu");
        assert_eq!((best(&[chip, card]), best(&[chip]), best(&[])), (Some(1), Some(0), None));
        assert_eq!(best(&["a | INTEGRATED_GPU | b", "a | CPU | b", "a | DISCRETE_GPU | b"]), Some(2));

        // The lines of the sycl backend. The OpenCL ones are as its code would write them.
        let chip = "Intel(R) Graphics [0xa780] | Intel(R) oneAPI Unified Runtime over Level-Zero | gpu 1.14.37020 | 32 CUs, 61045 MiB, integrated gpu";
        let card = "A Card | Intel(R) oneAPI Unified Runtime over Level-Zero V2 | gpu 1.14.37020 | 160 CUs, 12216 MiB, discrete gpu";
        let opencl = "A Card | Intel(R) OpenCL Graphics | gpu 26.05 | 160 CUs, 12216 MiB, discrete gpu";
        let cpu = "A Processor | Intel(R) OpenCL | cpu 2026.1 | 24 CUs, 31000 MiB, cpu";
        let best = |d: &[&str]| of(Kind::Sycl, d);
        assert_eq!((best(&[cpu, opencl, chip, card]), best(&[opencl, chip])), (Some(3), Some(1)));
        assert_eq!((best(&[cpu]), best(&[opencl]), best(&[cpu, opencl]), best(&[])), (None, None, None, None));
        assert_eq!(card_name(chip), "Intel(R) Graphics [0xa780]");
    }

    #[test]
    fn the_card_has_its_name() {
        assert_eq!(card_name("AMD Radeon RX 9070 XT gfx1201, 64 CUs, rotate funnel"), "AMD Radeon RX 9070 XT gfx1201");
        assert_eq!(
            card_name("AMD Radeon RX 9070 XT (RADV GFX1201) | radv | x"),
            "AMD Radeon RX 9070 XT (RADV GFX1201)"
        );
    }

    /// A node of leanVRF covers 2^10 slots in the short key and 2^16 in a full one.
    #[test]
    fn a_full_key_has_every_slot() {
        let secs = |xmss, vrf, b| Speed { xmss, vrf, vrf_parallel: false }.key_secs(b, 1) / 1.1;
        assert!((secs(0.0, 1e-9, 32) - 4.294967296).abs() < 1e-6);
        assert!((secs(1e-4, 0.0, 32) - 419.4304).abs() < 1e-6);
        assert!((secs(0.0, 1e-9, 20) - 1048576e-9).abs() < 1e-9);
    }

    /// The CPU's nodes, one bit of one of them wrong.
    struct Wrong(Cpu, bool);

    impl SubtreeBackend for Wrong {
        fn info(&self) -> pqkeygen_backend::BackendInfo {
            let device_kind = DeviceKind::DiscreteGpu;
            pqkeygen_backend::BackendInfo { kind: "fake", device_kind, vrf_auto_on_device: true, ..self.0.info() }
        }
        fn xmss_subtree_roots(
            &mut self,
            job: &XmssJob,
            js: std::ops::Range<u32>,
            out: &mut [[u8; 20]],
        ) -> pqkeygen_backend::Result<()> {
            self.0.xmss_subtree_roots(job, js, out)?;
            out.last_mut().unwrap()[3] ^= u8::from(!self.1);
            Ok(())
        }
        fn vrf_subtree_roots(
            &mut self,
            job: &VrfJob,
            js: std::ops::Range<u64>,
            out: &mut [[u8; 40]],
        ) -> pqkeygen_backend::Result<()> {
            self.0.vrf_subtree_roots(job, js, out)?;
            out[0][39] ^= u8::from(self.1);
            Ok(())
        }
        fn wipe(&mut self) -> pqkeygen_backend::Result<()> {
            Ok(())
        }
        fn preferred_xmss_nodes(&self) -> u32 {
            16
        }
    }

    /// One wrong value of the CPU says nothing about the backend.
    #[test]
    fn a_cpu_glitch_is_no_wrong_node() {
        let run = |values: &[u8]| {
            let mut left = values.iter();
            let r = agree(&7u8, "node 1", &mut || Ok(*left.next().expect("no more")));
            assert!(left.next().is_none(), "every value was asked for");
            r
        };
        assert_eq!(run(&[7]), Ok(()));
        assert_eq!(run(&[8, 7, 7]), Ok(()));
        assert!(run(&[8, 8, 8]).unwrap_err().contains(WRONG_NODES));
        for mixed in [[8, 7, 8], [8, 8, 7], [8, 9, 9]] {
            assert!(!run(&mixed).unwrap_err().contains(WRONG_NODES), "{mixed:?}");
        }
    }

    #[test]
    fn wrong_nodes_fail_the_speed_test() {
        for (vrf, what) in [(false, "leanXMSS node 15"), (true, "leanVRF")] {
            let e = Speed::measure(&mut Wrong(Cpu::new(0), vrf), VrfChoice::Auto, 0).unwrap_err();
            assert!(e.contains(WRONG_NODES) && e.contains(what), "{e}");
        }
    }
}
