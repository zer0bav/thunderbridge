//! macOS: a launchd agent, and the certificate in the login keychain, which Thunderbird
//! reads once `security.enterprise_roots.enabled` is set.

use std::path::{Path, PathBuf};

use super::{Action, Plan, enterprise_roots};

pub const LABEL: &str = "io.github.zer0bav.thunderbridge";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn plist(exe: &Path, args: &[String], log: &Path) -> String {
    let mut prog = String::new();
    let words = [exe.display().to_string(), "serve".to_string()]
        .into_iter()
        .chain(args.iter().cloned());
    for w in words {
        prog.push_str(&format!("        <string>{}</string>\n", xml_escape(&w)));
    }
    let log = xml_escape(&log.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{prog}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#
    )
}

pub fn service_plan(exe: &Path, args: &[String], home: &Path, uid: &str) -> Plan {
    let path = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let log = home.join("Library/Logs/thunderbridge.log");
    let domain = format!("gui/{uid}");
    Plan {
        actions: vec![
            Action::Write {
                path: path.clone(),
                contents: plist(exe, args, &log),
            },
            // Unload an older copy first; it is fine if there is none.
            Action::run("launchctl", &["bootout", &format!("{domain}/{LABEL}")]).may_fail(),
            Action::run("launchctl", &["bootstrap", &domain]).arg(&path),
        ],
        notes: vec![format!(
            "Status: launchctl print {domain}/{LABEL}\nLogs:   {}",
            log.display()
        )],
    }
}

pub fn trust_plan(der: &Path, home: &Path, profiles: &[PathBuf]) -> Plan {
    let keychain = home.join("Library/Keychains/login.keychain-db");
    let mut actions = vec![
        Action::run(
            "security",
            &["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"],
        )
        .arg(&keychain)
        .arg(der),
    ];
    actions.extend(enterprise_roots(profiles));
    Plan {
        actions,
        notes: vec!["macOS asks for your password to change the trust settings.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_lists_every_argument() {
        let p = plist(
            Path::new("/Applications/tb & co/thunderbridge"),
            &["--tls".into()],
            Path::new("/Users/a/Library/Logs/thunderbridge.log"),
        );
        assert!(p.contains(
            "        <string>/Applications/tb &amp; co/thunderbridge</string>\n        \
             <string>serve</string>\n        <string>--tls</string>\n    </array>"
        ));
        assert!(p.contains(&format!("<string>{LABEL}</string>")));
    }

    #[test]
    fn service_bootstraps_into_the_gui_domain() {
        let plan = service_plan(Path::new("/bin/tb"), &[], Path::new("/Users/a"), "501");
        let Action::Run { args, .. } = &plan.actions[2] else {
            panic!()
        };
        assert_eq!(args[1], "gui/501");
        // Compared as paths: `join` uses `\` on Windows, where this test runs too.
        assert_eq!(
            Path::new(&args[2]),
            Path::new("/Users/a")
                .join("Library/LaunchAgents/io.github.zer0bav.thunderbridge.plist")
        );
    }

    #[test]
    fn trust_sets_enterprise_roots_per_profile() {
        let plan = trust_plan(
            Path::new("/c.der"),
            Path::new("/Users/a"),
            &[PathBuf::from(
                "/Users/a/Library/Thunderbird/Profiles/x.default",
            )],
        );
        assert_eq!(plan.actions.len(), 2);
        assert!(matches!(&plan.actions[1], Action::AppendLine { path, .. }
            if path.ends_with("x.default/user.js")));
    }
}
