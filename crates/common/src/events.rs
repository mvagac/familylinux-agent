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
    /// A sign of tampering: its kind (`unclean_stop`, …) and the technical detail (English).
    Tamper {
        kind: String,
        detail: String,
    },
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
            Tamper { .. } => "tamper",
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
            Tamper { kind, detail } => vec![("kind", kind.clone()), ("detail", detail.clone())],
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

            (Tamper { kind, detail }, _) => format!("{kind}: {detail}"),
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
        ];
        for d in &all {
            let en = d.text("en");
            for lang in ["sk", "de", "es", "fr"] {
                assert_ne!(d.text(lang), en, "{d:?} in {lang}");
            }
        }
    }
}
