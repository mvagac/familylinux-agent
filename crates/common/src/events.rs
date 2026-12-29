//! The details of report events (ADR-019). Each has a code and values, from which the website writes the text in
//! each parent's language (`report.detail.<code>`); the agent also stores the text in the policy's language for
//! `familylinux report` and for readers that do not know the code.

use std::collections::BTreeMap;

use crate::messages::language;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detail {
    /// Lock or logout at the limit: the daily time is used up.
    TimeUsed,
    /// Lock or logout at the limit: outside the allowed hours.
    OutsideHours,
    /// The logout warning at the limit, with the grace period (`1 min`).
    TimeUsedLogoutIn(String),
    OutsideHoursLogoutIn(String),
    /// A session started while out of time was ended.
    LoggedInAgain,
    /// The limit no longer applies (more time was given).
    MoreTime,
    /// A warning: this many minutes left.
    MinutesLeft(u64),
    /// Locked or logged out by a parent.
    ByParent,
    /// Time given (`+30 min`, `-15 min`) by a parent.
    GrantedByParent(String),
    /// Time given with an offline code.
    GrantedWithCode(String),
    /// An app closed: its name and the rule (`app:minecraft`, `category:game`).
    AppClosed {
        app: String,
        rule: String,
    },
    /// An app refused at its start.
    AppNotStarted(String),
    LearningStarted,
    LearningCancelled,
    /// Learning ended: this many names added to the whitelist.
    LearningAdded(usize),
    /// Learning ended: this many names handed to the website for the parent to choose from.
    LearningEnded(usize),
    /// A login refused: the service (`gdm-password`) and why.
    LoginRefused {
        service: String,
        refusal: Refusal,
    },
    LockTestOk,
    LockTestFailed,
    /// Lock mode, but the screen did not lock: logged out instead.
    LockFailed,
    /// A warning for an app rule: its rule and the minutes left.
    AppMinutesLeft {
        rule: String,
        minutes: u64,
    },
    /// A sign of tampering.
    Tamper(Tamper),
}

/// A sign that someone works around the agent (the `tamper` message's `kind` and `args`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tamper {
    /// The agent was killed while the computer kept running; when it had started (`HH:MM`), if known.
    UncleanStop { started: Option<String> },
    /// The clock moved by this many minutes (either way).
    ClockJump { minutes: i64 },
    /// The login check is missing from the PAM configuration.
    PamMissing,
    /// The firewall rules were removed (and restored).
    NftMissing,
    /// The child's session was marked locked (logind's `LockedHint`) while the desktop's screen locker was not
    /// active: screen time would stop counting. The agent cleared the mark. `child`: the child's name.
    FakeLock { child: String },
    /// A child's browser has run for 2 minutes without a report from the browser extension: missing or broken, or a
    /// browser the policies do not reach (a Flatpak, one unpacked into the home folder). `child` and `browser`: names.
    BrowserUnwatched { child: String, browser: String },
}

impl Tamper {
    pub fn kind(&self) -> &'static str {
        match self {
            Tamper::UncleanStop { .. } => "unclean_stop",
            Tamper::ClockJump { .. } => "clock_jump",
            Tamper::PamMissing => "pam_missing",
            Tamper::NftMissing => "nft_missing",
            Tamper::FakeLock { .. } => "fake_lock",
            Tamper::BrowserUnwatched { .. } => "browser_unwatched",
        }
    }

    /// The values of the text, by name (the website's and the emails' translations use the same names).
    pub fn args(&self) -> BTreeMap<String, String> {
        let mut args = BTreeMap::new();
        match self {
            Tamper::UncleanStop {
                started: Some(time),
            } => {
                args.insert("started".to_owned(), time.clone());
            }
            Tamper::ClockJump { minutes } => {
                args.insert("minutes".to_owned(), signed(*minutes));
            }
            Tamper::FakeLock { child } => {
                args.insert("child".to_owned(), child.clone());
            }
            Tamper::BrowserUnwatched { child, browser } => {
                args.insert("child".to_owned(), child.clone());
                args.insert("browser".to_owned(), browser.clone());
            }
            _ => {}
        }
        args
    }

    pub fn text(&self, locale: &str) -> String {
        match (self, language(locale)) {
            (Tamper::UncleanStop { started: Some(t) }, "sk") => {
                format!("FamilyLinux bol zastavený, hoci počítač bežal ďalej (spustený o {t})")
            }
            (Tamper::UncleanStop { started: Some(t) }, "de") => {
                format!(
                    "FamilyLinux wurde gestoppt, während der Computer weiterlief (gestartet um {t})"
                )
            }
            (Tamper::UncleanStop { started: Some(t) }, "es") => {
                format!(
                    "FamilyLinux se detuvo mientras el ordenador seguía encendido (iniciado a las {t})"
                )
            }
            (Tamper::UncleanStop { started: Some(t) }, "fr") => {
                format!(
                    "FamilyLinux a été arrêté alors que l'ordinateur restait allumé (démarré à {t})"
                )
            }
            (Tamper::UncleanStop { started: Some(t) }, _) => {
                format!("FamilyLinux was stopped while the computer kept running (started at {t})")
            }
            (Tamper::UncleanStop { started: None }, "sk") => {
                "FamilyLinux bol zastavený, hoci počítač bežal ďalej".into()
            }
            (Tamper::UncleanStop { started: None }, "de") => {
                "FamilyLinux wurde gestoppt, während der Computer weiterlief".into()
            }
            (Tamper::UncleanStop { started: None }, "es") => {
                "FamilyLinux se detuvo mientras el ordenador seguía encendido".into()
            }
            (Tamper::UncleanStop { started: None }, "fr") => {
                "FamilyLinux a été arrêté alors que l'ordinateur restait allumé".into()
            }
            (Tamper::UncleanStop { started: None }, _) => {
                "FamilyLinux was stopped while the computer kept running".into()
            }
            (Tamper::ClockJump { minutes }, lang) => {
                let m = signed(*minutes);
                match lang {
                    "sk" => format!("hodiny počítača sa posunuli o {m} min"),
                    "de" => format!("die Uhr des Computers wurde um {m} Min. verstellt"),
                    "es" => format!("el reloj del ordenador se movió {m} min"),
                    "fr" => format!("l'horloge de l'ordinateur a été déplacée de {m} min"),
                    _ => format!("the computer's clock moved by {m} min"),
                }
            }
            (Tamper::PamMissing, "sk") => "kontrola pri prihlásení chýba v nastavení PAM".into(),
            (Tamper::PamMissing, "de") => {
                "die Prüfung bei der Anmeldung fehlt in der PAM-Konfiguration".into()
            }
            (Tamper::PamMissing, "es") => {
                "la comprobación al iniciar sesión no está en la configuración de PAM".into()
            }
            (Tamper::PamMissing, "fr") => {
                "la vérification à la connexion manque dans la configuration PAM".into()
            }
            (Tamper::PamMissing, _) => "the login check is not in the PAM configuration".into(),
            (Tamper::NftMissing, "sk") => {
                "pravidlá firewallu boli odstránené; FamilyLinux ich obnovil".into()
            }
            (Tamper::NftMissing, "de") => {
                "die Firewall-Regeln wurden entfernt; FamilyLinux hat sie wiederhergestellt".into()
            }
            (Tamper::NftMissing, "es") => {
                "se quitaron las reglas del cortafuegos; FamilyLinux las restauró".into()
            }
            (Tamper::NftMissing, "fr") => {
                "les règles du pare-feu ont été supprimées ; FamilyLinux les a rétablies".into()
            }
            (Tamper::NftMissing, _) => {
                "the firewall rules were removed; FamilyLinux restored them".into()
            }
            (Tamper::FakeLock { child }, "sk") => format!(
                "relácia {child} bola označená ako zamknutá, hoci obrazovka zamknutá nebola; FamilyLinux to zrušil"
            ),
            (Tamper::FakeLock { child }, "de") => format!(
                "die Sitzung von {child} wurde als gesperrt markiert, obwohl der Bildschirm nicht gesperrt war; \
                 FamilyLinux hat das rückgängig gemacht"
            ),
            (Tamper::FakeLock { child }, "es") => format!(
                "la sesión de {child} se marcó como bloqueada sin que la pantalla lo estuviera; FamilyLinux lo deshizo"
            ),
            (Tamper::FakeLock { child }, "fr") => format!(
                "la session de {child} a été marquée comme verrouillée alors que l'écran ne l'était pas ; \
                 FamilyLinux l'a annulé"
            ),
            (Tamper::FakeLock { child }, _) => format!(
                "{child}'s session was marked as locked while the screen was not; FamilyLinux undid it"
            ),
            (Tamper::BrowserUnwatched { child, browser }, lang) => match lang {
                "sk" => format!("{browser} ({child}) beží bez rozšírenia FamilyLinux"),
                "de" => format!("{browser} ({child}) läuft ohne die FamilyLinux-Erweiterung"),
                "es" => format!("{browser} ({child}) funciona sin la extensión de FamilyLinux"),
                "fr" => format!("{browser} ({child}) fonctionne sans l'extension FamilyLinux"),
                _ => format!("{browser} ({child}) runs without the FamilyLinux extension"),
            },
        }
    }
}

/// `+120`, `-30`.
fn signed(minutes: i64) -> String {
    if minutes >= 0 {
        format!("+{minutes}")
    } else {
        minutes.to_string()
    }
}

/// Why a login is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Outside the allowed hours; today's windows, e.g. `14:00–20:00, 21:00–22:00`.
    OutsideWindows(String),
    /// No window today.
    NoTimeToday,
    /// The daily time is used up.
    NoTimeLeft,
}

impl Refusal {
    /// What the child reads.
    pub fn message(&self, locale: &str) -> String {
        use crate::messages::Message;
        match self {
            Refusal::OutsideWindows(hours) => Message::OutsideWindows(hours).text(locale),
            Refusal::NoTimeToday => Message::NoTimeToday.text(locale),
            Refusal::NoTimeLeft => Message::NoTimeLeft.text(locale),
        }
    }

    fn code(&self) -> &'static str {
        match self {
            Refusal::OutsideWindows(_) => "login-outside-hours",
            Refusal::NoTimeToday => "login-no-time-today",
            Refusal::NoTimeLeft => "login-time-used",
        }
    }
}

/// An event's detail as stored and reported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventText {
    /// In the policy's language.
    pub detail: String,
    /// `None` for free text (a parent's message).
    pub code: Option<String>,
    pub args: BTreeMap<String, String>,
}

impl EventText {
    /// Free text, such as a parent's message: shown as it is.
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            detail: text.into(),
            ..Self::default()
        }
    }
}

impl Detail {
    pub fn code(&self) -> &'static str {
        use Detail::*;
        match self {
            TimeUsed => "time-used",
            OutsideHours => "outside-hours",
            TimeUsedLogoutIn(_) => "time-used-logout-in",
            OutsideHoursLogoutIn(_) => "outside-hours-logout-in",
            LoggedInAgain => "logged-in-again",
            MoreTime => "more-time",
            MinutesLeft(_) => "minutes-left",
            ByParent => "by-parent",
            GrantedByParent(_) => "granted-by-parent",
            GrantedWithCode(_) => "granted-with-code",
            AppClosed { .. } => "app-closed",
            AppNotStarted(_) => "app-not-started",
            LearningStarted => "learning-started",
            LearningCancelled => "learning-cancelled",
            LearningAdded(_) => "learning-added",
            LearningEnded(_) => "learning-ended",
            LoginRefused { refusal, .. } => refusal.code(),
            LockTestOk => "lock-test-ok",
            LockTestFailed => "lock-test-failed",
            LockFailed => "lock-failed",
            AppMinutesLeft { .. } => "app-minutes-left",
            Tamper(_) => "tamper",
        }
    }

    /// The values the text needs, by name (the website's translations use the same names).
    pub fn args(&self) -> BTreeMap<String, String> {
        use Detail::*;
        let pairs: Vec<(&str, String)> = match self {
            TimeUsedLogoutIn(grace) | OutsideHoursLogoutIn(grace) => vec![("grace", grace.clone())],
            MinutesLeft(n) => vec![("minutes", n.to_string())],
            GrantedByParent(time) | GrantedWithCode(time) => vec![("time", time.clone())],
            AppClosed { app, rule } => vec![("app", app.clone()), ("rule", rule.clone())],
            AppNotStarted(app) => vec![("app", app.clone())],
            LearningAdded(n) | LearningEnded(n) => vec![("count", n.to_string())],
            AppMinutesLeft { rule, minutes } => {
                vec![("rule", rule.clone()), ("minutes", minutes.to_string())]
            }
            LoginRefused { service, refusal } => {
                let mut v = vec![("service", service.clone())];
                if let Refusal::OutsideWindows(hours) = refusal {
                    v.push(("hours", hours.clone()));
                }
                v
            }
            Tamper(tamper) => {
                let mut args = tamper.args();
                args.insert("kind".to_owned(), tamper.kind().to_owned());
                return args;
            }
            _ => vec![],
        };
        pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }

    pub fn entry(&self, locale: &str) -> EventText {
        EventText {
            detail: self.text(locale),
            code: Some(self.code().to_owned()),
            args: self.args(),
        }
    }

    pub fn text(&self, locale: &str) -> String {
        use Detail::*;
        let lang = language(locale);
        match (self, lang) {
            (TimeUsed, "sk") => "denný čas sa minul".into(),
            (TimeUsed, "de") => "die Tageszeit ist aufgebraucht".into(),
            (TimeUsed, "es") => "se acabó el tiempo diario".into(),
            (TimeUsed, "fr") => "le temps du jour est écoulé".into(),
            (TimeUsed, _) => "the daily time is used up".into(),

            (OutsideHours, "sk") => "mimo povolených hodín".into(),
            (OutsideHours, "de") => "außerhalb der erlaubten Zeiten".into(),
            (OutsideHours, "es") => "fuera del horario permitido".into(),
            (OutsideHours, "fr") => "en dehors des horaires autorisés".into(),
            (OutsideHours, _) => "outside the allowed hours".into(),

            (TimeUsedLogoutIn(g) | OutsideHoursLogoutIn(g), lang) => {
                let reason = if matches!(self, TimeUsedLogoutIn(_)) {
                    TimeUsed.text(lang)
                } else {
                    OutsideHours.text(lang)
                };
                match lang {
                    "sk" => format!("{reason}; odhlásenie o {g}"),
                    "de" => format!("{reason}; Abmeldung in {g}"),
                    "es" => format!("{reason}; cierre de sesión en {g}"),
                    "fr" => format!("{reason} ; déconnexion dans {g}"),
                    _ => format!("{reason}; logout in {g}"),
                }
            }

            (LoggedInAgain, "sk") => "znova prihlásené bez zostávajúceho času".into(),
            (LoggedInAgain, "de") => "erneut angemeldet, obwohl keine Zeit mehr übrig war".into(),
            (LoggedInAgain, "es") => "volvió a iniciar sesión sin tiempo restante".into(),
            (LoggedInAgain, "fr") => "reconnecté alors qu'il ne restait plus de temps".into(),
            (LoggedInAgain, _) => "logged in again while out of time".into(),

            (MoreTime, "sk") => "pribudol čas".into(),
            (MoreTime, "de") => "es wurde mehr Zeit gegeben".into(),
            (MoreTime, "es") => "se dio más tiempo".into(),
            (MoreTime, "fr") => "du temps a été ajouté".into(),
            (MoreTime, _) => "more time was given".into(),

            (MinutesLeft(n), "sk") => format!("zostáva {n} min"),
            (MinutesLeft(n), "de") => format!("noch {n} Min."),
            (MinutesLeft(n), "es") => format!("quedan {n} min"),
            (MinutesLeft(n), "fr") => format!("encore {n} min"),
            (MinutesLeft(n), _) => format!("{n} min left"),

            (ByParent, "sk") => "rodičom".into(),
            (ByParent, "de") => "von einem Elternteil".into(),
            (ByParent, "es") => "por un padre o una madre".into(),
            (ByParent, "fr") => "par un parent".into(),
            (ByParent, _) => "by a parent".into(),

            (GrantedByParent(t), "sk") => format!("{t} od rodiča"),
            (GrantedByParent(t), "de") => format!("{t} von einem Elternteil"),
            (GrantedByParent(t), "es") => format!("{t} por un padre o una madre"),
            (GrantedByParent(t), "fr") => format!("{t} par un parent"),
            (GrantedByParent(t), _) => format!("{t} by a parent"),

            (GrantedWithCode(t), "sk") => format!("{t} offline kódom"),
            (GrantedWithCode(t), "de") => format!("{t} mit einem Offline-Code"),
            (GrantedWithCode(t), "es") => format!("{t} con un código sin conexión"),
            (GrantedWithCode(t), "fr") => format!("{t} avec un code hors ligne"),
            (GrantedWithCode(t), _) => format!("{t} with an offline code"),

            (AppClosed { app, rule }, _) => format!("{app} ({rule})"),

            (AppNotStarted(app), "sk") => format!("{app} (nespustilo sa)"),
            (AppNotStarted(app), "de") => format!("{app} (nicht gestartet)"),
            (AppNotStarted(app), "es") => format!("{app} (no se inició)"),
            (AppNotStarted(app), "fr") => format!("{app} (non démarré)"),
            (AppNotStarted(app), _) => format!("{app} (did not start)"),

            (LearningStarted, "sk") => "začalo".into(),
            (LearningStarted, "de") => "gestartet".into(),
            (LearningStarted, "es") => "iniciado".into(),
            (LearningStarted, "fr") => "commencé".into(),
            (LearningStarted, _) => "started".into(),

            (LearningCancelled, "sk") => "zrušené".into(),
            (LearningCancelled, "de") => "abgebrochen".into(),
            (LearningCancelled, "es") => "cancelado".into(),
            (LearningCancelled, "fr") => "annulé".into(),
            (LearningCancelled, _) => "cancelled".into(),

            (LearningAdded(n), "sk") => format!("pridané adresy: {n}"),
            (LearningAdded(n), "de") => format!("hinzugefügte Adressen: {n}"),
            (LearningAdded(n), "es") => format!("direcciones añadidas: {n}"),
            (LearningAdded(n), "fr") => format!("adresses ajoutées : {n}"),
            (LearningAdded(n), _) => format!("{n} names added"),

            (LearningEnded(n), "sk") => format!("skončilo, adresy na posúdenie: {n}"),
            (LearningEnded(n), "de") => format!("beendet, Adressen zur Prüfung: {n}"),
            (LearningEnded(n), "es") => format!("terminado, direcciones para revisar: {n}"),
            (LearningEnded(n), "fr") => format!("terminé, adresses à examiner : {n}"),
            (LearningEnded(n), _) => format!("ended, {n} names to review"),

            (LoginRefused { service, refusal }, lang) => {
                format!("{service}: {}", refusal.message(lang))
            }

            (LockTestOk, "sk") => "zamykanie funguje".into(),
            (LockTestOk, "de") => "Sperren funktioniert".into(),
            (LockTestOk, "es") => "el bloqueo funciona".into(),
            (LockTestOk, "fr") => "le verrouillage fonctionne".into(),
            (LockTestOk, _) => "locking works".into(),

            (LockTestFailed, "sk") => "obrazovka sa nezamkla".into(),
            (LockTestFailed, "de") => "der Bildschirm wurde nicht gesperrt".into(),
            (LockTestFailed, "es") => "la pantalla no se bloqueó".into(),
            (LockTestFailed, "fr") => "l'écran ne s'est pas verrouillé".into(),
            (LockTestFailed, _) => "the screen did not lock".into(),

            (LockFailed, "sk") => "obrazovka sa nezamkla, preto odhlásenie".into(),
            (LockFailed, "de") => "der Bildschirm wurde nicht gesperrt, daher abgemeldet".into(),
            (LockFailed, "es") => "la pantalla no se bloqueó; se cerró la sesión".into(),
            (LockFailed, "fr") => "l'écran ne s'est pas verrouillé ; session fermée".into(),
            (LockFailed, _) => "the screen did not lock; logging out instead".into(),

            (AppMinutesLeft { rule, minutes }, lang) => {
                format!("{rule}: {}", MinutesLeft(*minutes).text(lang))
            }

            (Tamper(tamper), _) => tamper.text(locale),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_codes_and_values() {
        let d = Detail::TimeUsedLogoutIn("1 min".into());
        assert_eq!(d.text("en"), "the daily time is used up; logout in 1 min");
        assert_eq!(
            d.text("sk_SK.UTF-8"),
            "denný čas sa minul; odhlásenie o 1 min"
        );
        let e = Detail::LoginRefused {
            service: "gdm-password".into(),
            refusal: Refusal::OutsideWindows("14:00–20:00".into()),
        }
        .entry("de");
        assert_eq!(e.code.as_deref(), Some("login-outside-hours"));
        assert_eq!(e.args["hours"], "14:00–20:00");
        assert_eq!(e.args["service"], "gdm-password");
        assert!(e.detail.starts_with("gdm-password: "));
    }

    #[test]
    fn tamper_codes_and_values() {
        let e = Detail::Tamper(Tamper::ClockJump { minutes: 120 }).entry("sk");
        assert_eq!(e.code.as_deref(), Some("tamper"));
        assert_eq!(e.args["kind"], "clock_jump");
        assert_eq!(e.args["minutes"], "+120");
        assert_eq!(e.detail, "hodiny počítača sa posunuli o +120 min");
        let stop = Tamper::UncleanStop {
            started: Some("10:42".into()),
        };
        assert_eq!(stop.args()["started"], "10:42");
        assert!(Tamper::PamMissing.args().is_empty());
        let fake = Tamper::FakeLock {
            child: "Anna".into(),
        };
        assert_eq!(
            (fake.kind(), fake.args()["child"].as_str()),
            ("fake_lock", "Anna")
        );
        let browser = Tamper::BrowserUnwatched {
            child: "Anna".into(),
            browser: "Firefox ESR".into(),
        };
        assert_eq!(browser.kind(), "browser_unwatched");
        assert_eq!(browser.args()["browser"], "Firefox ESR");
        assert_eq!(
            browser.text("en"),
            "Firefox ESR (Anna) runs without the FamilyLinux extension"
        );
    }

    #[test]
    fn every_language_has_its_own_text() {
        let all = [
            Detail::TimeUsed,
            Detail::OutsideHours,
            Detail::LoggedInAgain,
            Detail::MoreTime,
            Detail::MinutesLeft(5),
            Detail::ByParent,
            Detail::GrantedByParent("+30 min".into()),
            Detail::GrantedWithCode("+30 min".into()),
            Detail::AppNotStarted("Minecraft".into()),
            Detail::LearningStarted,
            Detail::LearningCancelled,
            Detail::LearningAdded(3),
            Detail::LearningEnded(3),
            Detail::LockTestOk,
            Detail::LockTestFailed,
            Detail::LockFailed,
            Detail::Tamper(Tamper::UncleanStop {
                started: Some("10:42".into()),
            }),
            Detail::Tamper(Tamper::UncleanStop { started: None }),
            Detail::Tamper(Tamper::ClockJump { minutes: -30 }),
            Detail::Tamper(Tamper::PamMissing),
            Detail::Tamper(Tamper::NftMissing),
            Detail::Tamper(Tamper::FakeLock {
                child: "Anna".into(),
            }),
            Detail::Tamper(Tamper::BrowserUnwatched {
                child: "Anna".into(),
                browser: "Firefox".into(),
            }),
        ];
        for d in &all {
            let en = d.text("en");
            for lang in ["sk", "de", "es", "fr"] {
                assert_ne!(d.text(lang), en, "{d:?} in {lang}");
            }
        }
    }
}
