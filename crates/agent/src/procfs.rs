//! Reading processes from `/proc`. Parsers are separate functions so they can be tested on samples.

use std::path::{Path, PathBuf};

/// What the agent needs to know about a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    /// Real uid.
    pub uid: u32,
    /// Start time in clock ticks after boot; with the pid it identifies a process (pids are reused).
    pub start: u64,
    pub comm: String,
    /// `None` when unreadable (another user's process without root, kernel threads).
    pub exe: Option<PathBuf>,
    pub cmdline: Vec<String>,
    /// The cgroup v2 path, e.g. `/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-123.scope`.
    pub cgroup: String,
}

/// Reads one process. Fails if it has exited meanwhile.
pub fn read(proc_root: &Path, pid: u32) -> std::io::Result<ProcInfo> {
    let dir = proc_root.join(pid.to_string());
    let invalid = |what: &str| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{what} of {pid}"))
    };
    let stat = std::fs::read_to_string(dir.join("stat"))?;
    let (comm, ppid, start) = parse_stat(&stat).ok_or_else(|| invalid("stat"))?;
    let status = std::fs::read_to_string(dir.join("status"))?;
    let uid = parse_status_uid(&status).ok_or_else(|| invalid("status"))?;
    let cmdline = std::fs::read(dir.join("cmdline"))
        .map(|b| parse_cmdline(&b))
        .unwrap_or_default();
    let cgroup = std::fs::read_to_string(dir.join("cgroup"))
        .map(|c| parse_cgroup(&c))
        .unwrap_or_default();
    let exe = std::fs::read_link(dir.join("exe")).ok().map(clean_exe);
    Ok(ProcInfo {
        pid,
        ppid,
        uid,
        start,
        comm,
        exe,
        cmdline,
        cgroup,
    })
}

/// The pids in `/proc`.
pub fn list_pids(proc_root: &Path) -> Vec<u32> {
    std::fs::read_dir(proc_root)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// `(comm, ppid, start time)` from `/proc/<pid>/stat`. The comm is in parentheses and may itself
/// contain spaces and parentheses, so it ends at the *last* `)`.
pub fn parse_stat(stat: &str) -> Option<(String, u32, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_owned();
    let fields: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    // fields after the comm: [0] state (field 3), [1] ppid (field 4), …, [19] starttime (field 22)
    let ppid = fields.get(1)?.parse().ok()?;
    let start = fields.get(19)?.parse().ok()?;
    Some((comm, ppid, start))
}

/// The real uid from `/proc/<pid>/status` (`Uid: real effective saved fs`).
/// The real uid of a process, from its `status`.
pub fn uid_of(pid: u32) -> Option<u32> {
    parse_status_uid(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
}

pub fn parse_status_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

/// The cgroup v2 path (the `0::` line).
pub fn parse_cgroup(cgroup: &str) -> String {
    cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or_default()
        .to_owned()
}

/// The kernel adds ` (deleted)` when the binary was replaced, e.g. by an update.
fn clean_exe(exe: PathBuf) -> PathBuf {
    match exe.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(s) => PathBuf::from(s),
        None => exe,
    }
}

/// The real uid of this process (the owner of `/proc/self`).
pub fn own_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_odd_comm() {
        let stat = "1234 (Web Content (x)) S 1000 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 30 0 987654 1000 200";
        assert_eq!(
            parse_stat(stat),
            Some(("Web Content (x)".into(), 1000, 987654))
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn status_uid() {
        let status = "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\n";
        assert_eq!(parse_status_uid(status), Some(1001));
        assert_eq!(parse_status_uid("Name:\tx\n"), None);
    }

    #[test]
    fn cmdline() {
        assert_eq!(
            parse_cmdline(b"java\0-jar\0/home/kid/.minecraft/launcher.jar\0"),
            vec!["java", "-jar", "/home/kid/.minecraft/launcher.jar"]
        );
        assert!(parse_cmdline(b"").is_empty());
    }

    #[test]
    fn cgroup_v2() {
        assert_eq!(
            parse_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"),
            "/user.slice/user-1000.slice/session-2.scope"
        );
    }

    #[test]
    fn deleted_exe() {
        assert_eq!(
            clean_exe("/usr/bin/firefox (deleted)".into()),
            PathBuf::from("/usr/bin/firefox")
        );
    }

    #[test]
    fn reads_this_process() {
        let me = read(Path::new("/proc"), std::process::id()).expect("own process");
        assert_eq!(me.pid, std::process::id());
        assert!(me.exe.is_some());
        assert!(!me.cmdline.is_empty());
    }
}
