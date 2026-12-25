//! How the Metal backend compiles metal/xmss.metal: the Keccak lane form and the round loop options, from the
//! `PQKEYGEN_METAL_*` variables. Plain Rust, built on every OS so its tests run without a Mac; `metal` (macOS only)
//! uses it.

use crate::{Error, Result};

/// The kernel source, also read by the tests here for its defaults.
pub const SOURCE: &str = include_str!("../metal/xmss.metal");

/// The Keccak lane form the kernel is compiled with (`PQ_ROT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotate {
    /// 64-bit lanes, rotates as 64-bit shifts.
    Plain = 0,
    /// 64-bit lanes, each rotate as two 32-bit funnel shifts on the halves, as the CUDA build.
    Halves = 1,
    /// 64-bit lanes, MSL's `rotate`.
    Builtin = 2,
    /// Each lane as its even and odd bits in two 32-bit words, so a rotate is two 32-bit rotates.
    Interleaved = 3,
}

impl Rotate {
    pub const ALL: [Rotate; 4] = [Rotate::Plain, Rotate::Halves, Rotate::Builtin, Rotate::Interleaved];

    /// A `PQKEYGEN_METAL_ROTATE` value; `None` (unset) gives the default form, interleaved.
    pub fn parse(v: Option<&str>) -> Result<Self> {
        match v {
            None => Ok(KernelOptions::DEFAULT.rotate),
            Some(s) => Self::ALL.into_iter().find(|r| r.name() == s).ok_or_else(|| {
                Error::Device(format!("PQKEYGEN_METAL_ROTATE={s}: interleaved, halves, plain or builtin"))
            }),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Rotate::Plain => "plain",
            Rotate::Halves => "halves",
            Rotate::Builtin => "builtin",
            Rotate::Interleaved => "interleaved",
        }
    }
}

/// How the kernel source is compiled: the lane form and the round loop options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelOptions {
    pub rotate: Rotate,
    /// `PQ_ROUNDS_UNROLL`: 0 unrolls the 24 rounds fully, 1 keeps a loop, n unrolls the loop n times.
    pub unroll: u32,
    /// `PQ_RC_THREAD`: copy the round constants to a thread array before each permutation.
    pub rc_thread: bool,
}

impl KernelOptions {
    /// Interleaved lanes, the rounds as a loop, the round constants in constant memory: the fastest variant on an
    /// Apple M1 (2^22 leaves in 8.32 s; halves fully unrolled, the earlier default, 12.54 s). The same as the
    /// #ifndef defaults in metal/xmss.metal, which build.rs compiles without defines.
    pub const DEFAULT: KernelOptions = KernelOptions { rotate: Rotate::Interleaved, unroll: 1, rc_thread: false };

    /// The values of `PQKEYGEN_METAL_ROTATE`, `PQKEYGEN_METAL_UNROLL` and `PQKEYGEN_METAL_RC`, each `None` if unset
    /// (then its default).
    pub fn parse(rotate: Option<&str>, unroll: Option<&str>, rc: Option<&str>) -> Result<Self> {
        let unroll = match unroll {
            None => Self::DEFAULT.unroll,
            Some("full") => 0,
            Some("loop") => 1,
            Some(n) => n.parse().ok().filter(|&n: &u32| n > 1 && 24 % n == 0).ok_or_else(|| {
                Error::Device(format!("PQKEYGEN_METAL_UNROLL={n}: loop, full or a divisor of 24 above 1"))
            })?,
        };
        let rc_thread = match rc {
            None => Self::DEFAULT.rc_thread,
            Some("constant") => false,
            Some("thread") => true,
            Some(other) => return Err(Error::Device(format!("PQKEYGEN_METAL_RC={other}: constant or thread"))),
        };
        Ok(Self { rotate: Rotate::parse(rotate)?, unroll, rc_thread })
    }

    const VARS: [&str; 3] = ["PQKEYGEN_METAL_ROTATE", "PQKEYGEN_METAL_UNROLL", "PQKEYGEN_METAL_RC"];

    /// From the environment; unset variables take the defaults.
    pub fn from_env() -> Result<Self> {
        let [r, u, c] = Self::VARS.map(|v| std::env::var(v).ok());
        Self::parse(r.as_deref(), u.as_deref(), c.as_deref())
    }

    /// Whether any of the three variables is set.
    pub fn env_set() -> bool {
        Self::VARS.iter().any(|v| std::env::var_os(v).is_some())
    }

    /// The default round options with lane form `rotate`.
    pub fn with_rotate(rotate: Rotate) -> Self {
        Self { rotate, ..Self::DEFAULT }
    }

    /// The source to compile: the defines, then metal/xmss.metal.
    pub fn source(self) -> String {
        format!(
            "#define PQ_ROT {}\n#define PQ_ROUNDS_UNROLL {}\n#define PQ_RC_THREAD {}\n{SOURCE}",
            self.rotate as u32,
            self.unroll,
            u32::from(self.rc_thread)
        )
    }

    /// As the device line shows it: `rotate interleaved | rounds loop | rc constant`.
    pub fn describe(self) -> String {
        let rounds = match self.unroll {
            0 => "full".to_string(),
            1 => "loop".to_string(),
            n => format!("x{n}"),
        };
        let rc = if self.rc_thread { "thread" } else { "constant" };
        format!("rotate {} | rounds {rounds} | rc {rc}", self.rotate.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_interleaved_loop_constant() {
        let d = KernelOptions::parse(None, None, None).unwrap();
        assert_eq!(d, KernelOptions::DEFAULT);
        assert_eq!(d, KernelOptions { rotate: Rotate::Interleaved, unroll: 1, rc_thread: false });
        assert_eq!(d.describe(), "rotate interleaved | rounds loop | rc constant");
    }

    #[test]
    fn parses_every_value() {
        for r in Rotate::ALL {
            assert_eq!(Rotate::parse(Some(r.name())).unwrap(), r);
        }
        assert!(Rotate::parse(Some("funnel")).is_err());
        let o = KernelOptions::parse(Some("halves"), Some("full"), Some("thread")).unwrap();
        assert_eq!(o, KernelOptions { rotate: Rotate::Halves, unroll: 0, rc_thread: true });
        assert_eq!(o.describe(), "rotate halves | rounds full | rc thread");
        assert_eq!(KernelOptions::parse(None, Some("loop"), Some("constant")).unwrap(), KernelOptions::DEFAULT);
        assert_eq!(KernelOptions::parse(None, Some("4"), None).unwrap().unroll, 4);
        for bad in ["0", "1", "5", "48", "x"] {
            assert!(KernelOptions::parse(None, Some(bad), None).is_err(), "unroll {bad}");
        }
        assert!(KernelOptions::parse(None, None, Some("shared")).is_err());
    }

    /// build.rs compiles metal/xmss.metal without defines, so its #ifndef defaults must be KernelOptions::DEFAULT.
    #[test]
    fn source_defaults_match() {
        let default_of = |name: &str| -> u32 {
            let line = format!("#define {name} ");
            let at = SOURCE.find(&format!("#ifndef {name}\n{line}")).unwrap_or_else(|| panic!("no default {name}"));
            let rest = &SOURCE[at..];
            let v = &rest[rest.find(&line).unwrap() + line.len()..];
            v[..v.find('\n').unwrap()].trim().parse().unwrap()
        };
        let d = KernelOptions::DEFAULT;
        assert_eq!(default_of("PQ_ROT"), d.rotate as u32);
        assert_eq!(default_of("PQ_ROUNDS_UNROLL"), d.unroll);
        assert_eq!(default_of("PQ_RC_THREAD"), u32::from(d.rc_thread));
    }

    #[test]
    fn source_puts_the_defines_first() {
        let s = KernelOptions::parse(Some("plain"), Some("6"), Some("thread")).unwrap().source();
        assert!(s.starts_with("#define PQ_ROT 0\n#define PQ_ROUNDS_UNROLL 6\n#define PQ_RC_THREAD 1\n"));
        assert!(s.ends_with(SOURCE));
    }
}
