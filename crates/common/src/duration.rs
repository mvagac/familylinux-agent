//! Durations as people write them on the command line (`2h`, `1h30m`, `45m`, `-30m`) and as they are shown.

/// Parses `2h`, `1h30m`, `90m`, `45s` or a bare number of minutes; a leading `-` makes it negative.
pub fn parse(text: &str) -> Result<i64, String> {
    let invalid = || format!("invalid duration {text:?}, expected e.g. 2h, 1h30m, 45m");
    let s = text.trim();
    let (sign, s) = match s.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, s.strip_prefix('+').unwrap_or(s)),
    };
    if s.is_empty() {
        return Err(invalid());
    }
    if let Ok(minutes) = s.parse::<i64>() {
        return minutes.checked_mul(60 * sign).ok_or_else(invalid);
    }
    let (mut total, mut number) = (0i64, String::new());
    for c in s.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let unit = match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return Err(invalid()),
        };
        let n: i64 = number.parse().map_err(|_| invalid())?;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(invalid)?;
        number.clear();
    }
    if !number.is_empty() {
        return Err(invalid());
    }
    Ok(total * sign)
}

/// `45 s`, `5 min`, `1 h 30 min`.
pub fn format(seconds: u64) -> String {
    let (h, m) = (seconds / 3600, seconds % 3600 / 60);
    match (h, m) {
        (0, 0) => format!("{seconds} s"),
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// Like [`format`], with a sign.
pub fn format_signed(seconds: i64) -> String {
    let sign = if seconds < 0 { "-" } else { "+" };
    format!("{sign}{}", format(seconds.unsigned_abs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        assert_eq!(parse("2h"), Ok(7200));
        assert_eq!(parse("1h30m"), Ok(5400));
        assert_eq!(parse("45m"), Ok(2700));
        assert_eq!(parse("90"), Ok(5400));
        assert_eq!(parse("30s"), Ok(30));
        assert_eq!(parse("-30m"), Ok(-1800));
        assert_eq!(parse("+15m"), Ok(900));
        for bad in ["", "h", "2x", "1h30", "-", "1.5h"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn formatting() {
        assert_eq!(format(45), "45 s");
        assert_eq!(format(300), "5 min");
        assert_eq!(format(7200), "2 h");
        assert_eq!(format(5400), "1 h 30 min");
        assert_eq!(format_signed(-1800), "-30 min");
        assert_eq!(format_signed(900), "+15 min");
    }
}
