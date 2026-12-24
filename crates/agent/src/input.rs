//! Input activity: when a person last touched a keyboard, mouse, touchpad, touchscreen or gamepad.
//!
//! Reads `/dev/input/event*` (needs root) without grabbing the devices, so the desktop still gets
//! every event. **Only the time of the last event is kept.** Which key was pressed is never stored
//! or logged (ADR-007). Devices are found by scanning every few seconds, which also handles hotplug
//! and devices that come back after suspend.
//!
//! Findings of the spike: `docs/spikes/input.md`.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use evdev::{AbsoluteAxisCode, Device, EventSummary, KeyCode, PropType, RelativeAxisCode};
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::state::{AgentState, Shutdown};

const INPUT_DIR: &str = "/dev/input";
const SCAN_INTERVAL: Duration = Duration::from_secs(3);

/// The last input activity, shared with the rest of the agent. Cheap to update from every event.
pub struct InputActivity {
    origin: Instant,
    /// Milliseconds after `origin` of the last event, plus one (0: no event yet).
    last_ms: AtomicU64,
    devices: AtomicUsize,
    /// `false` once opening a device was refused (not root).
    access: AtomicBool,
}

impl InputActivity {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_ms: AtomicU64::new(0),
            devices: AtomicUsize::new(0),
            access: AtomicBool::new(true),
        }
    }

    pub fn touch(&self) {
        let ms = self.origin.elapsed().as_millis() as u64 + 1;
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    /// Time since the last input, or `None` if there has been none since the agent started.
    pub fn idle_for(&self) -> Option<Duration> {
        match self.last_ms.load(Ordering::Relaxed) {
            0 => None,
            ms => {
                let last = Duration::from_millis(ms - 1);
                Some(self.origin.elapsed().saturating_sub(last))
            }
        }
    }

    /// Time since the last input, counting from the agent's start if there was none yet.
    pub fn idle(&self) -> Duration {
        self.idle_for().unwrap_or_else(|| self.origin.elapsed())
    }

    /// Number of devices followed now.
    pub fn devices(&self) -> usize {
        self.devices.load(Ordering::Relaxed)
    }

    /// Whether the devices can be read (the agent runs as root).
    pub fn has_access(&self) -> bool {
        self.access.load(Ordering::Relaxed)
    }
}

impl Default for InputActivity {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Keyboard,
    /// Mouse, trackpoint, trackball.
    Pointer,
    /// Touchpad, touchscreen, graphics tablet.
    Touch,
    /// Gamepad, joystick.
    Gamepad,
}

/// What a device can do, as far as deciding its kind goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Letter keys: a real keyboard (not power/sleep/brightness buttons).
    pub letters: bool,
    pub relative_xy: bool,
    pub absolute_xy: bool,
    /// Touch, pen or mouse buttons, which a touchpad, touchscreen or tablet has.
    pub touch_or_buttons: bool,
    pub gamepad_buttons: bool,
    pub accelerometer: bool,
}

/// `None`: not something a person uses (switches, power button, accelerometer, audio jacks, …).
pub fn classify(c: &Capabilities) -> Option<DeviceKind> {
    if c.accelerometer {
        None
    } else if c.gamepad_buttons {
        Some(DeviceKind::Gamepad)
    } else if c.letters {
        Some(DeviceKind::Keyboard)
    } else if c.relative_xy {
        Some(DeviceKind::Pointer)
    } else if c.absolute_xy && c.touch_or_buttons {
        Some(DeviceKind::Touch)
    } else {
        None
    }
}

fn capabilities(device: &Device) -> Capabilities {
    let keys = device.supported_keys();
    let has_key = |k: KeyCode| keys.is_some_and(|keys| keys.contains(k));
    let rel = device.supported_relative_axes();
    let abs = device.supported_absolute_axes();
    Capabilities {
        letters: has_key(KeyCode::KEY_A) && has_key(KeyCode::KEY_SPACE),
        relative_xy: rel.is_some_and(|r| {
            r.contains(RelativeAxisCode::REL_X) && r.contains(RelativeAxisCode::REL_Y)
        }),
        absolute_xy: abs.is_some_and(|a| {
            (a.contains(AbsoluteAxisCode::ABS_X) && a.contains(AbsoluteAxisCode::ABS_Y))
                || a.contains(AbsoluteAxisCode::ABS_MT_POSITION_X)
        }),
        touch_or_buttons: has_key(KeyCode::BTN_TOUCH)
            || has_key(KeyCode::BTN_TOOL_PEN)
            || has_key(KeyCode::BTN_LEFT),
        gamepad_buttons: has_key(KeyCode::BTN_SOUTH) || has_key(KeyCode::BTN_TRIGGER),
        accelerometer: device.properties().contains(PropType::ACCELEROMETER),
    }
}

/// Ignores small movements of gamepad sticks: worn sticks drift and would look like constant
/// activity. A change counts when it is at least 1/8 of the axis range away from the value that
/// counted last. Hats and buttons (small ranges) always count.
pub struct AxisFilter {
    ranges: HashMap<u16, (i32, i32)>,
    last: HashMap<u16, i32>,
}

impl AxisFilter {
    pub fn new(ranges: HashMap<u16, (i32, i32)>) -> Self {
        Self {
            ranges,
            last: HashMap::new(),
        }
    }

    pub fn significant(&mut self, axis: u16, value: i32) -> bool {
        let threshold = self
            .ranges
            .get(&axis)
            .map(|(min, max)| ((i64::from(*max) - i64::from(*min)) / 8).max(1))
            .unwrap_or(1);
        match self.last.get(&axis) {
            // the first value is only the resting position
            None => {
                self.last.insert(axis, value);
                false
            }
            Some(last) if (i64::from(value) - i64::from(*last)).abs() >= threshold => {
                self.last.insert(axis, value);
                true
            }
            Some(_) => false,
        }
    }
}

/// Whether an event means a person did something. Only the event type and axis are looked at.
fn counts(kind: DeviceKind, event: EventSummary, sticks: &mut AxisFilter) -> bool {
    match event {
        EventSummary::Key(..) | EventSummary::RelativeAxis(..) => true,
        EventSummary::AbsoluteAxis(_, axis, value) => match kind {
            DeviceKind::Gamepad => sticks.significant(axis.0, value),
            _ => true,
        },
        _ => false,
    }
}

pub async fn run(state: Arc<AgentState>, mut shutdown: Shutdown) -> anyhow::Result<()> {
    let mut scanner = Scanner::default();
    let mut scan = tokio::time::interval(SCAN_INTERVAL);
    loop {
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            _ = scan.tick() => scanner.scan(Path::new(INPUT_DIR), &state),
            Some(ended) = scanner.tasks.join_next(), if !scanner.tasks.is_empty() => {
                if let Ok(path) = ended {
                    scanner.followed.remove(&path);
                    state.input.devices.store(scanner.followed.len(), Ordering::Relaxed);
                }
            }
        }
    }
}

#[derive(Default)]
struct Scanner {
    tasks: JoinSet<PathBuf>,
    followed: HashMap<PathBuf, AbortHandle>,
    /// Devices that are not for people, by path and inode (a replugged device gets a new inode).
    ignored: HashSet<(PathBuf, u64)>,
    warned_no_access: bool,
}

impl Scanner {
    fn scan(&mut self, dir: &Path, state: &Arc<AgentState>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                warn!("cannot list {}: {e}", dir.display());
                return;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_event = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("event"));
            if !is_event || self.followed.contains_key(&path) {
                continue;
            }
            let Ok(inode) = entry.metadata().map(|m| m.ino()) else {
                continue;
            };
            if self.ignored.contains(&(path.clone(), inode)) {
                continue;
            }
            let device = match Device::open(&path) {
                Ok(device) => device,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    if !self.warned_no_access {
                        warn!(
                            "cannot read input devices (the agent needs root): input activity is unknown"
                        );
                        self.warned_no_access = true;
                    }
                    state.input.access.store(false, Ordering::Relaxed);
                    continue;
                }
                Err(e) => {
                    debug!(path = %path.display(), "cannot open: {e}");
                    continue;
                }
            };
            state.input.access.store(true, Ordering::Relaxed);
            let name = device.name().unwrap_or("?").to_owned();
            match classify(&capabilities(&device)) {
                None => {
                    debug!(path = %path.display(), name, "not a device people use, ignored");
                    self.ignored.insert((path, inode));
                }
                Some(kind) => {
                    info!(path = %path.display(), name, ?kind, "following input device");
                    let handle =
                        self.tasks
                            .spawn(follow(path.clone(), device, kind, state.clone()));
                    self.followed.insert(path, handle);
                }
            }
        }
        state
            .input
            .devices
            .store(self.followed.len(), Ordering::Relaxed);
    }
}

/// Reads a device's events until it goes away; returns its path.
async fn follow(
    path: PathBuf,
    device: Device,
    kind: DeviceKind,
    state: Arc<AgentState>,
) -> PathBuf {
    let ranges = device
        .get_absinfo()
        .map(|axes| {
            axes.map(|(axis, info)| (axis.0, (info.minimum(), info.maximum())))
                .collect()
        })
        .unwrap_or_default();
    let mut sticks = AxisFilter::new(ranges);
    let mut events = match device.into_event_stream() {
        Ok(events) => events,
        Err(e) => {
            debug!(path = %path.display(), "cannot read events: {e}");
            return path;
        }
    };
    loop {
        match events.next_event().await {
            Ok(event) => {
                if counts(kind, event.destructure(), &mut sticks) {
                    state.input.touch();
                }
            }
            Err(e) => {
                info!(path = %path.display(), "input device gone: {e}");
                return path;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_kinds() {
        // the devices of the development ThinkPad (/proc/bus/input/devices)
        let keyboard = Capabilities {
            letters: true,
            ..Default::default()
        };
        let trackpoint = Capabilities {
            relative_xy: true,
            touch_or_buttons: true,
            ..Default::default()
        };
        let touchpad = Capabilities {
            absolute_xy: true,
            touch_or_buttons: true,
            ..Default::default()
        };
        let power_button = Capabilities::default();
        let bare_abs = Capabilities {
            absolute_xy: true,
            ..Default::default()
        };
        let gamepad = Capabilities {
            absolute_xy: true,
            gamepad_buttons: true,
            ..Default::default()
        };
        let accelerometer = Capabilities {
            absolute_xy: true,
            accelerometer: true,
            ..Default::default()
        };

        assert_eq!(classify(&keyboard), Some(DeviceKind::Keyboard));
        assert_eq!(classify(&trackpoint), Some(DeviceKind::Pointer));
        assert_eq!(classify(&touchpad), Some(DeviceKind::Touch));
        assert_eq!(classify(&gamepad), Some(DeviceKind::Gamepad));
        assert_eq!(classify(&power_button), None);
        assert_eq!(classify(&bare_abs), None);
        assert_eq!(classify(&accelerometer), None);
    }

    #[test]
    fn stick_drift_is_ignored() {
        let mut f = AxisFilter::new(HashMap::from([(0, (-32768, 32767)), (16, (-1, 1))]));
        assert!(
            !f.significant(0, 100),
            "the first value is the resting position"
        );
        assert!(!f.significant(0, 900), "drift");
        assert!(!f.significant(0, -700), "drift");
        assert!(f.significant(0, 20000), "a real push");
        assert!(
            !f.significant(0, 21000),
            "small change near the last counted value"
        );
        assert!(f.significant(0, 0), "back to the middle");
        // a hat (d-pad) has a range of 3: every change counts
        assert!(!f.significant(16, 0));
        assert!(f.significant(16, 1));
        assert!(f.significant(16, 0));
    }

    #[test]
    fn only_people_events_count() {
        use evdev::{EventType, InputEvent, SynchronizationCode};
        let mut f = AxisFilter::new(HashMap::new());
        let key = InputEvent::new(EventType::KEY.0, KeyCode::KEY_A.0, 1).destructure();
        let syn = InputEvent::new(
            EventType::SYNCHRONIZATION.0,
            SynchronizationCode::SYN_REPORT.0,
            0,
        )
        .destructure();
        let led = InputEvent::new(EventType::LED.0, 0, 1).destructure();
        assert!(counts(DeviceKind::Keyboard, key, &mut f));
        assert!(!counts(DeviceKind::Keyboard, syn, &mut f));
        assert!(!counts(DeviceKind::Keyboard, led, &mut f));
    }

    #[test]
    fn activity_clock() {
        let a = InputActivity::new();
        assert_eq!(a.idle_for(), None);
        a.touch();
        assert!(a.idle_for().is_some_and(|d| d < Duration::from_secs(1)));
    }
}
