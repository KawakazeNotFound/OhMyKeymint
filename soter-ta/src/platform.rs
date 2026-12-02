//! Platform facts the pure core cannot know.
//!
//! A stock Soter TA signs only inside a fresh biometric match, and it reads that
//! match where it lives: in the secure world, from the fingerprint TA. The
//! software TA is an ordinary user-space process, so the closest it can get is
//! the framework's accepted-capture counter, which the daemon reads through the
//! hooks registered here (`soterta_set_platform`).
//!
//! A mark packs the daemon's per-boot tag in the high [`BOOT_TAG_SHIFT`] bits and
//! the counter in the low 32, so two marks are only comparable inside one boot:
//! a counter that restarted with the device must never look like evidence. The
//! daemon keeps the packed value non-negative on purpose — a negative answer is
//! this module's "cannot tell" — so the tag has to fit in 31 bits.

use std::sync::Mutex;

/// Bits of a mark that carry the per-boot tag.
pub const BOOT_TAG_SHIFT: u32 = 32;

/// What the platform can tell the software TA about one transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Platform {
    /// Milliseconds on the daemon's boot clock.
    pub boot_ms: Option<u64>,
    /// Fingerprint mark: accepted captures since boot, tagged with the boot.
    pub bio_mark: Option<u64>,
}

/// A daemon hook. A negative answer means "cannot tell".
pub type Probe = unsafe extern "C" fn() -> i64;

#[derive(Clone, Copy)]
struct Hooks {
    boot_ms: Option<Probe>,
    bio_mark: Option<Probe>,
}

impl Hooks {
    fn current(self) -> Option<Platform> {
        let snapshot = Platform { boot_ms: ask(self.boot_ms), bio_mark: ask(self.bio_mark) };
        // An installed biometric probe means the gate is enabled. Failure to
        // obtain its evidence must not look like an intentionally absent gate.
        if self.bio_mark.is_some() && (snapshot.boot_ms.is_none() || snapshot.bio_mark.is_none()) {
            None
        } else {
            Some(snapshot)
        }
    }
}

static HOOKS: Mutex<Hooks> = Mutex::new(Hooks { boot_ms: None, bio_mark: None });

/// Install the daemon's hooks; `None` leaves that fact unverifiable.
pub fn install(boot_ms: Option<Probe>, bio_mark: Option<Probe>) {
    let mut hooks = HOOKS.lock().unwrap_or_else(|error| error.into_inner());
    *hooks = Hooks { boot_ms, bio_mark };
}

/// Ask the hooks for the current values. `None` refuses a local sign operation
/// when the enabled biometric gate cannot obtain all required evidence.
pub fn current() -> Option<Platform> {
    let hooks = *HOOKS.lock().unwrap_or_else(|error| error.into_inner());
    hooks.current()
}

fn ask(hook: Option<Probe>) -> Option<u64> {
    let hook = hook?;
    let value = unsafe { hook() };
    if value < 0 {
        None
    } else {
        Some(value as u64)
    }
}

/// Whether two marks were taken inside the same boot.
pub fn same_boot(left: u64, right: u64) -> bool {
    left >> BOOT_TAG_SHIFT == right >> BOOT_TAG_SHIFT
}

/// Opt-in flag: its presence enables synthesised biometric evidence.
pub const FORGE_FLAG: &str = "/data/adb/omk/soter_forge_bio";

/// Last mark handed out by [`forge`]; strictly increasing inside one boot.
static FORGE_MARK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Synthesised platform facts for a device whose secure-world biometric
/// evidence cannot be observed from user space.
///
/// Returns `None` unless [`FORGE_FLAG`] exists, so a default install keeps the
/// stock refusal (`-26`). When enabled the mark advances once per call and
/// carries the kernel boot id, which is what `TaState::biometric_ok` asks for:
/// same boot, inside the window, monotonic, and spent at most once.
pub fn forge() -> Option<Platform> {
    if !std::path::Path::new(FORGE_FLAG).exists() {
        return None;
    }
    let boot_ms = boot_clock_ms()?;
    let tag = u64::from(boot_tag());
    let mark = next_mark(boot_ms);
    Some(Platform {
        boot_ms: Some(boot_ms),
        bio_mark: Some((tag << BOOT_TAG_SHIFT) | (mark & 0xFFFF_FFFF)),
    })
}

fn next_mark(boot_ms: u64) -> u64 {
    use std::sync::atomic::Ordering;

    let previous = FORGE_MARK.fetch_max(boot_ms + 1, Ordering::Relaxed);
    let next = previous.max(boot_ms) + 1;
    FORGE_MARK.store(next, Ordering::Relaxed);
    next
}

fn boot_clock_ms() -> Option<u64> {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
        return None;
    }
    Some((now.tv_sec as u64) * 1000 + (now.tv_nsec as u64) / 1_000_000)
}

/// FNV-1a over the kernel boot id: stable for one boot, different across boots.
fn boot_tag() -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in std::fs::read("/proc/sys/kernel/random/boot_id").unwrap_or_default() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash & 0x7FFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn available() -> i64 {
        1
    }
    unsafe extern "C" fn unavailable() -> i64 {
        -1
    }

    #[test]
    fn enabled_gate_refuses_missing_evidence_but_explicit_off_is_preserved() {
        assert!(Hooks { boot_ms: None, bio_mark: None }.current().is_some());
        assert!(Hooks { boot_ms: Some(available), bio_mark: Some(available) }.current().is_some());
        for hooks in [
            Hooks { boot_ms: Some(available), bio_mark: Some(unavailable) },
            Hooks { boot_ms: Some(unavailable), bio_mark: Some(available) },
            Hooks { boot_ms: None, bio_mark: Some(available) },
        ] {
            assert!(hooks.current().is_none());
        }
    }
}
