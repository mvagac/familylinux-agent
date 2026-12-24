//! User accounts and groups from `/etc/passwd` and `/etc/group`. Local accounts only: children are local users
//! (NSS/LDAP accounts are out of scope).

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

pub fn accounts() -> Vec<Account> {
    std::fs::read_to_string("/etc/passwd")
        .map(|text| parse(&text))
        .unwrap_or_default()
}

pub fn by_uid(uid: u32) -> Option<Account> {
    accounts().into_iter().find(|a| a.uid == uid)
}

pub fn by_name(name: &str) -> Option<Account> {
    accounts().into_iter().find(|a| a.name == name)
}

/// Whether the account is in the group (as its primary group or as a member).
pub fn in_group(account: &Account, group: &str) -> bool {
    std::fs::read_to_string("/etc/group")
        .map(|text| group_contains(&text, group, account))
        .unwrap_or(false)
}

fn group_contains(text: &str, group: &str, account: &Account) -> bool {
    text.lines().any(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        fields.first() == Some(&group)
            && (fields.get(2).and_then(|g| g.parse::<u32>().ok()) == Some(account.gid)
                || fields
                    .get(3)
                    .is_some_and(|members| members.split(',').any(|m| m == account.name)))
    })
}

fn parse(text: &str) -> Vec<Account> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            Some(Account {
                name: (*fields.first()?).to_owned(),
                uid: fields.get(2)?.parse().ok()?,
                gid: fields.get(3)?.parse().ok()?,
                home: PathBuf::from(fields.get(5)?),
            })
        })
        .filter(|a| !a.name.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        let anna = Account {
            name: "anna".into(),
            uid: 1001,
            gid: 1001,
            home: "/home/anna".into(),
        };
        let text = "familylinux-child:x:990:anna,ben\nanna:x:1001:\nother:x:5:ben\n";
        assert!(group_contains(text, "familylinux-child", &anna));
        assert!(group_contains(text, "anna", &anna));
        assert!(!group_contains(text, "other", &anna));
        assert!(!group_contains(text, "missing", &anna));
    }

    #[test]
    fn parses_passwd() {
        let text = "root:x:0:0:root:/root:/bin/bash\n\
                    # comment\n\
                    broken:x:abc:1::/x:/bin/sh\n\
                    anna:x:1001:1001:Anna,,,:/home/anna:/bin/bash\n";
        let accounts = parse(text);
        assert_eq!(accounts.len(), 2);
        assert_eq!(
            accounts[1],
            Account {
                name: "anna".into(),
                uid: 1001,
                gid: 1001,
                home: "/home/anna".into()
            }
        );
    }
}
