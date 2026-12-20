//! Linux: a systemd user service, and the certificate in each profile's NSS database.

use std::path::{Path, PathBuf};

use super::{Action, Plan};

/// The NSS nickname of the bridge certificate.
const NICK: &str = "thunderbridge (local)";

pub fn unit(exe: &Path, args: &[String]) -> String {
    let mut cmd = format!("{} serve", quote(&exe.display().to_string()));
    for a in args {
        cmd.push(' ');
        cmd.push_str(&quote(a));
    }
    format!(
        "[Unit]\n\
         Description=thunderbridge ProtonMail bridge\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         ExecStart={cmd}\n\
         Restart=on-failure\n\
         RestartSec=5\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// systemd quoting for one ExecStart word.
fn quote(s: &str) -> String {
    if !s.is_empty() && !s.contains([' ', '"', '\\', '\'', '$', '%']) {
        return s.to_string();
    }
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "$$")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

pub fn service_plan(exe: &Path, args: &[String], config_dir: &Path) -> Plan {
    let path = config_dir.join("systemd/user/thunderbridge.service");
    Plan {
        actions: vec![
            Action::Write {
                path,
                contents: unit(exe, args),
            },
            Action::run("systemctl", &["--user", "daemon-reload"]),
            Action::run("systemctl", &["--user", "enable", "--now", "thunderbridge"]),
        ],
        notes: vec![
            "If the service was already running, restart it to apply changes:\n  \
             systemctl --user restart thunderbridge"
                .into(),
            "Status: systemctl --user status thunderbridge\n\
             Logs:   journalctl --user -u thunderbridge -f"
                .into(),
        ],
    }
}

/// Imports the certificate into each profile's NSS store (`cert9.db`) with CA and peer
/// SSL trust. Thunderbird's account wizard rejects a self-signed certificate outright
/// instead of offering an exception, so this is the reliable fix.
pub fn trust_plan(der: &Path, profiles: &[PathBuf]) -> Plan {
    let mut actions = Vec::new();
    for p in profiles {
        let db = format!("sql:{}", p.display());
        actions.push(Action::run("certutil", &["-D", "-d", &db, "-n", NICK]).may_fail());
        actions.push(
            Action::run(
                "certutil",
                &["-A", "-d", &db, "-n", NICK, "-t", "CP,,", "-i"],
            )
            .arg(der),
        );
    }
    Plan {
        actions,
        notes: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_quotes_arguments() {
        let u = unit(
            Path::new("/home/a b/.local/bin/thunderbridge"),
            &["alice".into(), "--tls".into()],
        );
        assert!(
            u.contains("ExecStart=\"/home/a b/.local/bin/thunderbridge\" serve alice --tls\n"),
            "{u}"
        );
        assert!(unit(Path::new("/x"), &[]).contains("ExecStart=/x serve\n"));
        assert_eq!(quote("100%"), "\"100%%\"");
    }

    #[test]
    fn trust_runs_certutil_per_profile() {
        let plan = trust_plan(
            Path::new("/c/tls-cert.der"),
            &[PathBuf::from("/p/one"), PathBuf::from("/p/two")],
        );
        assert_eq!(plan.actions.len(), 4);
        let Action::Run {
            program,
            args,
            may_fail,
        } = &plan.actions[3]
        else {
            panic!()
        };
        assert_eq!(program, "certutil");
        assert!(!may_fail);
        assert_eq!(args[2], "sql:/p/two");
        assert_eq!(args.last().unwrap(), "/c/tls-cert.der");
    }
}
