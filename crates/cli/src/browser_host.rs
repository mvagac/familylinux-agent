//! `familylinux browser-host`: the native messaging host of the FamilyLinux browser extension
//! (docs/browser-extension.md). The browser starts it as the child (through `/usr/lib/familylinux/browser-host`)
//! and talks to it over stdin/stdout: each message is a 32-bit length in the machine's byte order, then that much
//! JSON. The host passes each report to the agent (`IpcRequest::Browser`) and returns the agent's answer, so the
//! agent learns who asks from the socket, not from the extension.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

use familylinux_common::ipc::{IpcRequest, IpcResponse};
use serde::{Deserialize, Serialize};

/// The most the extension may send at once (a report of a few hundred open tabs is a few KB).
const MAX_MESSAGE: usize = 1024 * 1024;
/// The agent answers at once; a host that waits longer only delays the extension.
const AGENT_TIMEOUT: Duration = Duration::from_secs(5);

/// From the extension.
#[derive(Debug, Deserialize)]
struct Report {
    active: Option<String>,
    #[serde(default)]
    open: Vec<String>,
}

/// To the extension.
#[derive(Debug, Default, Serialize)]
struct Answer {
    blocked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Serves the browser until it closes stdin (the extension disconnected or the browser ended).
pub fn run(socket: &Path) -> anyhow::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(message) = read_message(&mut input)? {
        let answer = match serde_json::from_slice::<Report>(&message) {
            Ok(report) => ask_agent(socket, report),
            Err(e) => Answer {
                error: Some(format!("invalid message: {e}")),
                ..Answer::default()
            },
        };
        write_message(&mut output, &serde_json::to_vec(&answer)?)?;
    }
    Ok(())
}

fn ask_agent(socket: &Path, report: Report) -> Answer {
    let request = IpcRequest::Browser {
        active: report.active,
        open: report.open,
    };
    match crate::ask_within(socket, &request, AGENT_TIMEOUT) {
        Ok(IpcResponse::Browser { blocked }) => Answer {
            blocked,
            error: None,
        },
        Ok(IpcResponse::Error { message, .. }) => Answer {
            error: Some(message),
            ..Answer::default()
        },
        Ok(other) => Answer {
            error: Some(format!("unexpected answer from the agent: {other:?}")),
            ..Answer::default()
        },
        Err(e) => Answer {
            error: Some(format!("{e:#}")),
            ..Answer::default()
        },
    }
}

/// One message, or `None` at the end of the input.
fn read_message(input: &mut impl Read) -> anyhow::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match input.read_exact(&mut length) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let length = u32::from_ne_bytes(length) as usize;
    anyhow::ensure!(length <= MAX_MESSAGE, "message too long ({length} bytes)");
    let mut message = vec![0u8; length];
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

fn write_message(output: &mut impl Write, message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len()).map_err(io::Error::other)?;
    output.write_all(&length.to_ne_bytes())?;
    output.write_all(message)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(json: &str) -> Vec<u8> {
        let mut bytes = (json.len() as u32).to_ne_bytes().to_vec();
        bytes.extend_from_slice(json.as_bytes());
        bytes
    }

    #[test]
    fn messages_are_read_one_by_one() {
        let mut input = framed(r#"{"active":"a.org"}"#);
        input.extend(framed(r#"{"active":null,"open":["b.org"]}"#));
        let mut input = input.as_slice();
        let first = read_message(&mut input).expect("read").expect("first");
        let report: Report = serde_json::from_slice(&first).expect("json");
        assert_eq!(report.active.as_deref(), Some("a.org"));
        assert!(report.open.is_empty());
        let second = read_message(&mut input).expect("read").expect("second");
        let report: Report = serde_json::from_slice(&second).expect("json");
        assert_eq!(report.open, ["b.org"]);
        assert!(read_message(&mut input).expect("end").is_none());
    }

    #[test]
    fn a_too_long_message_is_refused() {
        let mut input = ((MAX_MESSAGE + 1) as u32).to_ne_bytes().to_vec();
        input.extend_from_slice(b"{}");
        assert!(read_message(&mut input.as_slice()).is_err());
    }

    #[test]
    fn an_answer_is_framed() {
        let mut out = Vec::new();
        write_message(&mut out, br#"{"blocked":[]}"#).expect("write");
        assert_eq!(out, framed(r#"{"blocked":[]}"#));
    }

    #[test]
    fn without_an_agent_the_extension_gets_an_error() {
        let answer = ask_agent(
            Path::new("/nonexistent/agent.sock"),
            Report {
                active: None,
                open: vec![],
            },
        );
        assert!(answer.blocked.is_empty());
        assert!(
            answer
                .error
                .expect("error")
                .contains("cannot reach the agent")
        );
    }
}
