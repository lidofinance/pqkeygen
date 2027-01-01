//! What every program with secrets does for its process: it wipes freed memory and leaves no core dump.

use std::alloc::{GlobalAlloc, Layout};

/// An allocator that wipes every block of up to [`MAX_WIPED`] bytes before it frees it. Text helpers, the standard library
/// and other crates make copies of a mnemonic or a password that nobody else wipes. Memory that a GPU library allocates
/// itself is not covered, nor is the stack.
pub struct Wiping<A>(pub A);

/// The largest blocks with secrets are those of a leanVRF subtree of a full key, 3,670,016 bytes, which leanVM does not
/// wipe. Text, seeds and passwords are far smaller. Larger blocks are tree nodes, which are public. A CPU build takes less
/// than 1% longer than with a limit of 64 KiB.
pub const MAX_WIPED: usize = 4 << 20;

// SAFETY: every call goes to `A` with the caller's own arguments. The default `realloc` allocates, copies and frees, so
// the old block of a buffer that grows is wiped too.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe {
            if layout.size() <= MAX_WIPED {
                p.write_bytes(0, layout.size());
                // The compiler may drop writes to memory that is freed next. It has to assume that this reads them.
                std::arch::asm!("/* {0} */", in(reg) p, options(nostack, preserves_flags, readonly));
            }
            self.0.dealloc(p, layout)
        }
    }
}

/// No core dumps, files private by default, and on Linux not ptrace-able by other users' processes. macOS has no
/// PR_SET_DUMPABLE; there only the first two apply.
pub fn harden() {
    unsafe {
        libc::umask(0o077);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            eprintln!("warning: could not disable core dumps");
        }
        #[cfg(target_os = "linux")]
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            eprintln!("warning: could not mark the process non-dumpable");
        }
    }
}
