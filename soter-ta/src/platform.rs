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

use crate::state::TaState;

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

/// Synthesised platform facts for explicitly enabled local software signing.
///
/// The caller must hold the private directory's exclusive lock from loading
/// this ledger through persisting the transaction. Marks advance beyond both
/// spent evidence and open sessions in this boot, independently of uptime.
pub fn forge(state: &TaState) -> Option<Platform> {
    forge_at(state, boot_clock_ms(), boot_tag())
}

fn forge_at(state: &TaState, boot_ms: Option<u64>, tag: Option<u32>) -> Option<Platform> {
    let boot_ms = boot_ms?;
    let tag = u64::from(tag?) << BOOT_TAG_SHIFT;
    let previous = std::iter::once(state.bio_watermark)
        .chain(state.sessions.values().filter_map(|session| session.bio_mark))
        .filter(|mark| same_boot(*mark, tag))
        .map(|mark| mark as u32)
        .max()
        .unwrap_or(0);
    let next = previous.checked_add(1)?;
    Some(Platform { boot_ms: Some(boot_ms), bio_mark: Some(tag | u64::from(next)) })
}

fn boot_clock_ms() -> Option<u64> {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
        return None;
    }
    Some((now.tv_sec as u64) * 1000 + (now.tv_nsec as u64) / 1_000_000)
}

/// FNV-1a over the kernel boot id: stable for one boot, different across boots.
fn boot_tag() -> Option<u32> {
    boot_tag_at(std::path::Path::new("/proc/sys/kernel/random/boot_id"))
}

fn boot_tag_at(path: &std::path::Path) -> Option<u32> {
    let id = std::fs::read_to_string(path).ok()?;
    let id = id.trim();
    if id.is_empty() {
        return None;
    }
    let mut hash: u32 = 0x811c_9dc5;
    for byte in id.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    Some(hash & 0x7FFF_FFFF)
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

    #[test]
    fn forged_marks_advance_from_same_boot_ledger_and_sessions_not_uptime() {
        let mut state = TaState::generate_local().unwrap();
        let tag = 42_u64 << BOOT_TAG_SHIFT;
        state.bio_watermark = tag | 5;
        for (id, mark) in [(1, Some(tag | 9)), (2, Some((43 << BOOT_TAG_SHIFT) | 99)), (3, None)] {
            state.sessions.insert(
                id,
                crate::state::Session {
                    uid: 10123,
                    kname: "auth".into(),
                    challenge: "challenge".into(),
                    opened_ms: Some(0),
                    bio_mark: mark,
                },
            );
        }
        for uptime in [0, u64::from(u32::MAX), u64::from(u32::MAX) + 1, u64::MAX] {
            assert_eq!(forge_at(&state, Some(uptime), Some(42)).unwrap().bio_mark, Some(tag | 10));
        }
        state.bio_watermark = tag | 20;
        let reloaded = TaState::from_json(&state.to_json()).unwrap();
        assert_eq!(forge_at(&reloaded, Some(1), Some(42)).unwrap().bio_mark, Some(tag | 21));
        assert_eq!(
            forge_at(&reloaded, Some(1), Some(44)).unwrap().bio_mark,
            Some((44 << BOOT_TAG_SHIFT) | 1)
        );
    }

    #[test]
    fn forged_counter_exhaustion_fails_closed_for_watermark_and_sessions() {
        let mut state = TaState::generate_local().unwrap();
        let tag = 42_u64 << BOOT_TAG_SHIFT;
        let last = tag | u64::from(u32::MAX);
        state.bio_watermark = last - 1;
        assert_eq!(forge_at(&state, Some(1), Some(42)).unwrap().bio_mark, Some(last));
        state.bio_watermark = last;
        assert_eq!(forge_at(&state, Some(1), Some(42)), None);
        state.bio_watermark = 0;
        state.sessions.insert(
            1,
            crate::state::Session {
                uid: 10123,
                kname: "auth".into(),
                challenge: "challenge".into(),
                opened_ms: Some(0),
                bio_mark: Some(last),
            },
        );
        assert_eq!(forge_at(&state, Some(1), Some(42)), None);
    }

    #[test]
    fn missing_boot_id_empty_boot_id_and_failed_clock_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("boot_id");
        let state = TaState::generate_local().unwrap();
        assert_eq!(boot_tag_at(&path), None);
        assert_eq!(forge_at(&state, Some(1), boot_tag_at(&path)), None);
        for id in ["", " \n\t\r"] {
            std::fs::write(&path, id).unwrap();
            assert_eq!(boot_tag_at(&path), None);
            assert_eq!(forge_at(&state, Some(1), boot_tag_at(&path)), None);
        }
        std::fs::write(&path, "boot-id").unwrap();
        let tag = boot_tag_at(&path).unwrap();
        std::fs::write(&path, " \tboot-id\n").unwrap();
        assert_eq!(boot_tag_at(&path), Some(tag));
        assert!(tag <= i32::MAX as u32);
        assert_eq!(forge_at(&state, None, Some(tag)), None);
    }
}
