//! What the child reads (notifications, refused logins), in the policy's language: `en`, `sk`, `de`, `es`, `fr`
//! (ADR-011). Anything else falls back to English. Durations are written `10 min`, `1 h 30 min` in every language,
//! so no plural rules are needed.

/// The languages the website and the agent speak.
pub const LOCALES: &[&str] = &["en", "sk", "de", "es", "fr"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// Warning title: this many minutes left.
    MinutesLeft(u64),
    /// Warning text when the limit action is logout.
    SaveYourWork,
    /// Warning text when the limit action is lock.
    ScreenWillLock,
    /// Title at the limit.
    TimeIsOver,
    /// Text at the limit (logout mode), with the grace period (`1 min`).
    LogoutIn(&'a str),
    /// Text at the limit (lock mode).
    ScreenLocked,
    /// Login refused outside the windows; today's windows, e.g. `14:00–20:00, 21:00–22:00`.
    OutsideWindows(&'a str),
    /// Login refused: no window today.
    NoTimeToday,
    /// Login refused: the quota is used up.
    NoTimeLeft,
    /// Login refused: the agent does not answer and the policy says fail closed.
    AgentDown,
    /// An app the parent blocked was closed.
    AppBlocked(&'a str),
    /// An app was closed: its daily time is used up.
    AppTimeUp(&'a str),
    /// Warning: this many minutes left today for the app (or its category).
    AppMinutesLeft(&'a str, u64),
    /// The title of a message a parent sends (`familylinux message`).
    FromParent,
    /// The button on notifications and the window's title: entering an offline code (`familylinux code`).
    EnterCode,
    /// The window: the time left today (`25 min`).
    TimeLeftToday(&'a str),
    /// The window: no limit today.
    NoLimitToday,
    /// The window: the account is not a child's (no limits).
    NotAChild,
    /// The window, above the field.
    CodePrompt,
    /// A code was accepted: this much more time today (`+30 min`).
    CodeAccepted(&'a str),
    /// A code was refused: wrong, already used or too old.
    CodeWrong,
    /// Five wrong codes in 15 minutes.
    CodeTooMany,
    /// A code typed on a computer that is not connected to the website (no secret).
    CodeNeedsWebsite,
    /// A code typed on a computer without rules.
    CodeNoRules,
    /// The tray icon's tooltip, under the time left.
    TrayHint,
}

/// The language to use for a locale like `sk`, `sk_SK.UTF-8` or `de-AT`.
pub fn language(locale: &str) -> &'static str {
    let code = locale.get(..2).unwrap_or("").to_ascii_lowercase();
    LOCALES
        .iter()
        .find(|l| **l == code)
        .copied()
        .unwrap_or("en")
}

impl Message<'_> {
    pub fn text(&self, locale: &str) -> String {
        use Message::*;
        let lang = language(locale);
        match (self, lang) {
            (MinutesLeft(n), "sk") => format!("Zostávajúci čas na počítači: {n} min"),
            (MinutesLeft(n), "de") => format!("Verbleibende Bildschirmzeit: {n} Min."),
            (MinutesLeft(n), "es") => format!("Tiempo de pantalla restante: {n} min"),
            (MinutesLeft(n), "fr") => format!("Temps d'écran restant : {n} min"),
            (MinutesLeft(n), _) => format!("{n} min of computer time left"),

            (SaveYourWork, "sk") => "Ulož si prácu, potom ťa počítač odhlási.".into(),
            (SaveYourWork, "de") => "Speichere deine Arbeit, danach wirst du abgemeldet.".into(),
            (SaveYourWork, "es") => "Guarda tu trabajo: después se cerrará tu sesión.".into(),
            (SaveYourWork, "fr") => "Enregistre ton travail : ensuite, ta session sera fermée.".into(),
            (SaveYourWork, _) => "Save your work: you will be logged out then.".into(),

            (ScreenWillLock, "sk") => "Potom sa obrazovka zamkne.".into(),
            (ScreenWillLock, "de") => "Danach wird der Bildschirm gesperrt.".into(),
            (ScreenWillLock, "es") => "Después se bloqueará la pantalla.".into(),
            (ScreenWillLock, "fr") => "Ensuite, l'écran sera verrouillé.".into(),
            (ScreenWillLock, _) => "The screen will be locked then.".into(),

            (TimeIsOver, "sk") => "Čas na počítači skončil".into(),
            (TimeIsOver, "de") => "Die Bildschirmzeit ist vorbei".into(),
            (TimeIsOver, "es") => "Se acabó el tiempo de pantalla".into(),
            (TimeIsOver, "fr") => "Le temps d'écran est terminé".into(),
            (TimeIsOver, _) => "Computer time is over".into(),

            (LogoutIn(d), "sk") => format!("O {d} ťa počítač odhlási."),
            (LogoutIn(d), "de") => format!("In {d} wirst du abgemeldet."),
            (LogoutIn(d), "es") => format!("Tu sesión se cerrará en {d}."),
            (LogoutIn(d), "fr") => format!("Ta session sera fermée dans {d}."),
            (LogoutIn(d), _) => format!("You will be logged out in {d}."),

            (ScreenLocked, "sk") => "Obrazovka je zamknutá.".into(),
            (ScreenLocked, "de") => "Der Bildschirm ist gesperrt.".into(),
            (ScreenLocked, "es") => "La pantalla está bloqueada.".into(),
            (ScreenLocked, "fr") => "L'écran est verrouillé.".into(),
            (ScreenLocked, _) => "The screen is locked.".into(),

            (OutsideWindows(w), "sk") => format!("Teraz nie je povolený čas na počítači. Dnes: {w}."),
            (OutsideWindows(w), "de") => {
                format!("Außerhalb der erlaubten Bildschirmzeit. Heute: {w}.")
            }
            (OutsideWindows(w), "es") => format!("Fuera del horario permitido. Hoy: {w}."),
            (OutsideWindows(w), "fr") => {
                format!("En dehors des horaires autorisés. Aujourd'hui : {w}.")
            }
            (OutsideWindows(w), _) => format!("Outside the allowed computer time. Today: {w}."),

            (NoTimeToday, "sk") => "Dnes nie je povolený čas na počítači.".into(),
            (NoTimeToday, "de") => "Heute gibt es keine Bildschirmzeit.".into(),
            (NoTimeToday, "es") => "Hoy no hay tiempo de pantalla.".into(),
            (NoTimeToday, "fr") => "Pas de temps d'écran aujourd'hui.".into(),
            (NoTimeToday, _) => "No computer time today.".into(),

            (NoTimeLeft, "sk") => "Dnešný čas na počítači sa minul.".into(),
            (NoTimeLeft, "de") => "Die Bildschirmzeit für heute ist aufgebraucht.".into(),
            (NoTimeLeft, "es") => "Hoy ya no te queda tiempo de pantalla.".into(),
            (NoTimeLeft, "fr") => "Le temps d'écran d'aujourd'hui est épuisé.".into(),
            (NoTimeLeft, _) => "No computer time left today.".into(),

            (AgentDown, "sk") => {
                "FamilyLinux teraz nevie overiť tvoj čas na počítači. Popýtaj rodiča.".into()
            }
            (AgentDown, "de") => {
                "FamilyLinux kann deine Bildschirmzeit gerade nicht prüfen. Frag deine Eltern.".into()
            }
            (AgentDown, "es") => {
                "FamilyLinux no puede comprobar tu tiempo de pantalla ahora. Pregunta a tus padres."
                    .into()
            }
            (AgentDown, "fr") => {
                "FamilyLinux ne peut pas vérifier ton temps d'écran maintenant. Demande à tes parents."
                    .into()
            }
            (AgentDown, _) => {
                "FamilyLinux cannot check your computer time right now. Ask a parent.".into()
            }

            (AppBlocked(a), "sk") => format!("Aplikácia {a} nie je povolená"),
            (AppBlocked(a), "de") => format!("{a} ist nicht erlaubt"),
            (AppBlocked(a), "es") => format!("{a} no está permitido"),
            (AppBlocked(a), "fr") => format!("{a} n'est pas autorisé"),
            (AppBlocked(a), _) => format!("{a} is not allowed"),

            (AppTimeUp(a), "sk") => format!("Dnešný čas pre aplikáciu {a} sa minul"),
            (AppTimeUp(a), "de") => format!("Die Zeit für {a} ist für heute aufgebraucht"),
            (AppTimeUp(a), "es") => format!("Hoy ya no queda tiempo para {a}"),
            (AppTimeUp(a), "fr") => format!("Plus de temps pour {a} aujourd'hui"),
            (AppTimeUp(a), _) => format!("No more time for {a} today"),

            (AppMinutesLeft(a, n), "sk") => format!("{a}: dnes zostáva {n} min"),
            (AppMinutesLeft(a, n), "de") => format!("{a}: heute noch {n} Min."),
            (AppMinutesLeft(a, n), "es") => format!("{a}: tiempo restante hoy: {n} min"),
            (AppMinutesLeft(a, n), "fr") => format!("{a} : encore {n} min aujourd'hui"),
            (AppMinutesLeft(a, n), _) => format!("{a}: {n} min left today"),

            (FromParent, "sk") => "Správa od rodiča".into(),
            (FromParent, "de") => "Nachricht von deinen Eltern".into(),
            (FromParent, "es") => "Mensaje de tus padres".into(),
            (FromParent, "fr") => "Message de tes parents".into(),
            (FromParent, _) => "Message from your parent".into(),
            (TrayHint, "sk") => "Kliknutím zadáš kód od rodiča.".into(),
            (TrayHint, "de") => "Klicke, um einen Code von deinen Eltern einzugeben.".into(),
            (TrayHint, "es") => "Haz clic para introducir un código de tus padres.".into(),
            (TrayHint, "fr") => "Clique pour saisir un code de tes parents.".into(),
            (TrayHint, _) => "Click to enter a code from a parent.".into(),
            (EnterCode, "sk") => "Zadať kód".into(),
            (EnterCode, "de") => "Code eingeben".into(),
            (EnterCode, "es") => "Introducir un código".into(),
            (EnterCode, "fr") => "Saisir un code".into(),
            (EnterCode, _) => "Enter a code".into(),
            (TimeLeftToday(d), "sk") => format!("Dnešný zostávajúci čas na počítači: {d}"),
            (TimeLeftToday(d), "de") => format!("Bildschirmzeit heute noch: {d}"),
            (TimeLeftToday(d), "es") => format!("Tiempo de pantalla que te queda hoy: {d}"),
            (TimeLeftToday(d), "fr") => format!("Temps d'écran restant aujourd'hui : {d}"),
            (TimeLeftToday(d), _) => format!("Computer time left today: {d}"),
            (NoLimitToday, "sk") => "Dnes nemáš časový limit.".into(),
            (NoLimitToday, "de") => "Heute hast du kein Zeitlimit.".into(),
            (NoLimitToday, "es") => "Hoy no tienes límite de tiempo.".into(),
            (NoLimitToday, "fr") => "Pas de limite de temps aujourd'hui.".into(),
            (NoLimitToday, _) => "No time limit today.".into(),
            (NotAChild, "sk") => "Tento účet nemá žiadne obmedzenia FamilyLinux.".into(),
            (NotAChild, "de") => "Dieses Konto hat keine FamilyLinux-Beschränkungen.".into(),
            (NotAChild, "es") => "Esta cuenta no tiene límites de FamilyLinux.".into(),
            (NotAChild, "fr") => "Ce compte n'a pas de limites FamilyLinux.".into(),
            (NotAChild, _) => "This account has no FamilyLinux limits.".into(),
            (CodePrompt, "sk") => "Kód od rodiča (napríklad 30-123456):".into(),
            (CodePrompt, "de") => "Code von deinen Eltern (zum Beispiel 30-123456):".into(),
            (CodePrompt, "es") => "Código de tus padres (por ejemplo 30-123456):".into(),
            (CodePrompt, "fr") => "Code de tes parents (par exemple 30-123456) :".into(),
            (CodePrompt, _) => "Code from a parent (for example 30-123456):".into(),
            (CodeAccepted(d), "sk") => format!("Kód platí: {d} na dnes."),
            (CodeAccepted(d), "de") => format!("Der Code gilt: {d} für heute."),
            (CodeAccepted(d), "es") => format!("Código válido: {d} para hoy."),
            (CodeAccepted(d), "fr") => format!("Code accepté : {d} pour aujourd'hui."),
            (CodeAccepted(d), _) => format!("Code accepted: {d} today."),
            (CodeWrong, "sk") => {
                "Tento kód neplatí (je nesprávny, už použitý alebo starší ako 10 minút).".into()
            }
            (CodeWrong, "de") => {
                "Dieser Code gilt nicht (falsch, schon benutzt oder älter als 10 Minuten).".into()
            }
            (CodeWrong, "es") => {
                "Este código no vale (es incorrecto, ya se usó o tiene más de 10 minutos).".into()
            }
            (CodeWrong, "fr") => {
                "Ce code ne marche pas (faux, déjà utilisé ou vieux de plus de 10 minutes).".into()
            }
            (CodeWrong, _) => {
                "This code does not work (wrong, already used, or older than 10 minutes).".into()
            }
            (CodeTooMany, "sk") => "Priveľa nesprávnych kódov: počkaj 15 minút.".into(),
            (CodeTooMany, "de") => "Zu viele falsche Codes: warte 15 Minuten.".into(),
            (CodeTooMany, "es") => "Demasiados códigos incorrectos: espera 15 minutos.".into(),
            (CodeTooMany, "fr") => "Trop de codes faux : attends 15 minutes.".into(),
            (CodeTooMany, _) => "Too many wrong codes: wait 15 minutes.".into(),
            (CodeNeedsWebsite, "sk") => {
                "Kódy fungujú len na počítači pripojenom k webu FamilyLinux.".into()
            }
            (CodeNeedsWebsite, "de") => {
                "Codes funktionieren nur auf einem Computer, der mit der FamilyLinux-Website verbunden ist."
                    .into()
            }
            (CodeNeedsWebsite, "es") => {
                "Los códigos solo funcionan en un ordenador conectado al sitio web de FamilyLinux.".into()
            }
            (CodeNeedsWebsite, "fr") => {
                "Les codes ne marchent que sur un ordinateur relié au site FamilyLinux.".into()
            }
            (CodeNeedsWebsite, _) => {
                "Codes work only on a computer connected to the FamilyLinux website.".into()
            }
            (CodeNoRules, "sk") => "Na tomto počítači nie sú žiadne pravidlá.".into(),
            (CodeNoRules, "de") => "Auf diesem Computer gibt es keine Regeln.".into(),
            (CodeNoRules, "es") => "Este ordenador no tiene reglas.".into(),
            (CodeNoRules, "fr") => "Il n'y a pas de règles sur cet ordinateur.".into(),
            (CodeNoRules, _) => "There are no rules on this computer.".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Message<'static>> {
        use Message::*;
        vec![
            MinutesLeft(5),
            SaveYourWork,
            ScreenWillLock,
            TimeIsOver,
            LogoutIn("1 min"),
            ScreenLocked,
            OutsideWindows("14:00–20:00"),
            NoTimeToday,
            NoTimeLeft,
            AgentDown,
            AppBlocked("Roblox"),
            AppTimeUp("Minecraft"),
            AppMinutesLeft("Minecraft", 5),
            FromParent,
            EnterCode,
            TimeLeftToday("25 min"),
            NoLimitToday,
            NotAChild,
            CodePrompt,
            CodeAccepted("+30 min"),
            CodeWrong,
            CodeTooMany,
            CodeNeedsWebsite,
            CodeNoRules,
            TrayHint,
        ]
    }

    #[test]
    fn every_message_in_every_language() {
        for message in all() {
            let english = message.text("en");
            for lang in &LOCALES[1..] {
                let text = message.text(lang);
                assert!(!text.is_empty());
                assert_ne!(text, english, "{message:?} is not translated to {lang}");
            }
        }
    }

    #[test]
    fn values_are_kept() {
        for lang in LOCALES {
            assert!(Message::MinutesLeft(7).text(lang).contains('7'), "{lang}");
            assert!(
                Message::LogoutIn("1 min").text(lang).contains("1 min"),
                "{lang}"
            );
            assert!(
                Message::CodeAccepted("+30 min")
                    .text(lang)
                    .contains("+30 min")
            );
            assert!(
                Message::TimeLeftToday("25 min")
                    .text(lang)
                    .contains("25 min")
            );
            assert!(
                Message::OutsideWindows("14:00–20:00")
                    .text(lang)
                    .contains("14:00–20:00"),
                "{lang}"
            );
        }
    }

    #[test]
    fn languages() {
        assert_eq!(language("sk"), "sk");
        assert_eq!(language("sk_SK.UTF-8"), "sk");
        assert_eq!(language("DE-at"), "de");
        assert_eq!(language("cs"), "en");
        assert_eq!(language(""), "en");
        assert_eq!(Message::TimeIsOver.text("pl"), "Computer time is over");
    }
}
