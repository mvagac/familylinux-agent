//! D-Bus proxies for systemd-logind (`org.freedesktop.login1`).
//!
//! Reading sessions works without root. Locking and terminating other users' sessions needs root
//! (polkit allows it for root without asking).

use zbus::proxy;
use zbus::zvariant::OwnedObjectPath;

#[proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
pub trait Manager {
    /// `(session id, uid, user name, seat id, object path)` of every session.
    fn list_sessions(&self) -> zbus::Result<Vec<(String, u32, String, String, OwnedObjectPath)>>;

    /// Asks the session's screen locker to lock. Only works if the desktop listens for it
    /// (GNOME, KDE do; a bare sway without swayidle does not).
    fn lock_session(&self, session_id: &str) -> zbus::Result<()>;

    /// The object path of a session.
    fn get_session(&self, session_id: &str) -> zbus::Result<OwnedObjectPath>;

    fn terminate_session(&self, session_id: &str) -> zbus::Result<()>;

    /// Ends every session of the user and kills all their processes.
    fn terminate_user(&self, uid: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    fn session_new(&self, session_id: String, object_path: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    fn session_removed(&self, session_id: String, object_path: OwnedObjectPath)
    -> zbus::Result<()>;

    /// `true` before suspend, `false` after resume.
    #[zbus(signal)]
    fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1"
)]
pub trait Session {
    /// Tells logind whether the session's screen is locked (the session's user or root may).
    fn set_locked_hint(&self, locked: bool) -> zbus::Result<()>;

    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;

    /// `(uid, user object path)`.
    #[zbus(property)]
    fn user(&self) -> zbus::Result<(u32, OwnedObjectPath)>;

    #[zbus(property)]
    fn name(&self) -> zbus::Result<String>;

    /// `x11`, `wayland`, `tty`, `mir` or `unspecified`.
    #[zbus(property, name = "Type")]
    fn kind(&self) -> zbus::Result<String>;

    /// `user`, `user-early`, `user-incomplete`, `greeter`, `lock-screen`, `background`, `manager`, …
    #[zbus(property)]
    fn class(&self) -> zbus::Result<String>;

    /// `(seat id, seat object path)`; the id is empty for sessions without a seat (SSH, cron, …).
    #[zbus(property)]
    fn seat(&self) -> zbus::Result<(String, OwnedObjectPath)>;

    #[zbus(property, name = "TTY")]
    fn tty(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn remote(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn service(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn desktop(&self) -> zbus::Result<String>;

    /// `online`, `active` or `closing`.
    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;

    /// The session is in the foreground of its seat.
    #[zbus(property)]
    fn active(&self) -> zbus::Result<bool>;

    /// Set by the desktop's screen locker (if it does).
    #[zbus(property)]
    fn locked_hint(&self) -> zbus::Result<bool>;

    /// Set by the desktop (if it does).
    #[zbus(property)]
    fn idle_hint(&self) -> zbus::Result<bool>;
}
