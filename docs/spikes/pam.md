# Spike: refusing logins outside the computer time (phase 0)

Branch `spike/pam`. Code:
- `agent/crates/common/src/login.rs`: the decision;
- `familylinux pam-check` (hidden) in `agent/crates/cli/src/main.rs`;
- `LoginCheck` in `agent/crates/agent/src/ipc.rs`;
- `agent/packaging/pam-config`: the `pam-auth-update` profile.

## What was built
- **The PAM lines** (Debian/Ubuntu: `pam-auth-update` profile, added to `common-account`):
  ```
  account [success=ignore default=1] pam_succeed_if.so quiet user ingroup familylinux-child
  account required                   pam_exec.so quiet stdout /usr/bin/familylinux pam-check
  ```
  - **Only members of `familylinux-child` reach FamilyLinux.** For everyone else the next line is skipped, so a bug,
    a missing binary or a crash can never lock out a parent or root. (With `pam_exec` alone this would be a real
    risk: any non-zero exit, a crash included, refuses the login.) The agent will manage the group's members
    (`child add`, the server's policy).
  - `common-account` is included by lightdm, gdm, sddm, login, sshd and su. It is also used by `cron`,
    `systemd-user` (the user's service manager), `sudo` and others, which are never refused (`login::NOT_A_LOGIN`).
    Refusing `systemd-user` would break a session half-way.
- **`familylinux pam-check`** reads the PAM items from the environment (`PAM_TYPE`, `PAM_USER`, `PAM_SERVICE`). It
  acts only in the account stage, and lets root and unknown users in. It asks the agent (`LoginCheck`, root
  only, 3 s timeout). Exit 0 allows the login; exit 1 refuses it, and stdout is shown to the user (option
  `stdout`).
- **The agent decides:** not a child → allowed; outside every time window today → refused, with today's windows in
  the message. The remaining quota will be added by the accountant (phase 1).
- **The agent does not answer:** the helper reads the policy file itself. A child with `failClosed` (the default)
  is refused ("FamilyLinux cannot check your computer time right now. Ask a parent."); otherwise the time windows
  decide. With no readable policy, members of the child group are refused and everyone else is let in.
- The `.deb` ships the profile in `/usr/share/pam-configs/familylinux`. It is inactive until
  `pam-auth-update --enable familylinux`, because there are no maintainer scripts yet.

## Results (2026-12-24)
**Without root:** the helper was run with PAM environment variables, against a dev agent whose policy makes the
developer's account a child with a time window already over:

| Case | Result |
|---|---|
| child, `lightdm`, outside the window | refused: "Outside the allowed computer time. Today: 06:00–07:00." |
| child, `cron` / `systemd-user` / the auth stage | allowed |
| `root`; an unknown user | allowed |
| agent stopped, `failClosed: true` | refused: "FamilyLinux cannot check your computer time right now. Ask a parent." (`cron` still allowed) |
| agent stopped, `failClosed: false` | the policy file decides: refused outside the window, allowed inside it |

**Real PAM** (`pamtester` with a separate service, `agent/dev/test-pam.sh`, run by the user as root):

| Case | Result |
|---|---|
| In the checked group, agent running, outside the window | refused: `System error` + "Outside the allowed computer time. Today: 00:00–00:01." (21 ms) |
| Not in the checked group | allowed without running the helper (7 ms) |
| Agent stopped, `failClosed` | refused: "FamilyLinux cannot check your computer time right now. Ask a parent." (12 ms) |

The message reaches the PAM application through the conversation (`stdout` option). `pam_exec` refuses with
`PAM_SYSTEM_ERR`, though, so a display manager may say "system error" or a generic failure next to it, or
instead of it. Checking that is part of the manual plan below; a small PAM module of our own would return
`PAM_PERM_DENIED` if the wording turns out to be bad.

## Not tested yet: manual plan per display manager
Needs a test child account in `familylinux-child` and the profile enabled (`sudo pam-auth-update --enable familylinux`).
Outside the child's window, try:
1. **The display manager** (LightDM on the dev machine; GDM, SDDM): is the login refused? Is our message shown,
   or only a generic failure?
2. **A TTY** (`login`): refused, with the message?
3. **`su - child`** from a parent: refused (expected); **`ssh child@localhost`**: refused.
4. **Autologin** (`lightdm-autologin`, GDM autologin): refused? What does the user see?
5. **Unlocking the screen:** screen lockers usually run only the auth stage, so the account check is not run there.
   An unlocked session outside the window is ended by the enforcer (phase 1), not by PAM.
6. Inside the window: logins work, and nothing is slower.
7. Stop the agent: the child is refused, the parent can still log in.

## Consequences
- The child group is required: `child add` and the server's policy put the child's accounts into it, and the
  agent's self-check repairs it.
- Messages are English only for now; translate them with the policy's locale.
- Other distributions: Fedora uses `authselect` and Arch edits `/etc/pam.d/system-login`. Each needs its own way
  to add the same two lines.
