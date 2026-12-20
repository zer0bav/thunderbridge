//! Windows: a scheduled task that starts at logon, and the certificate in the user's
//! Root store, which Thunderbird reads once `security.enterprise_roots.enabled` is set.

use std::path::{Path, PathBuf};

use super::{Action, Plan, enterprise_roots};

pub const TASK: &str = "thunderbridge";

/// The command line the task runs, quoted for `schtasks /TR`.
pub fn task_command(exe: &Path, args: &[String]) -> String {
    let mut cmd = format!("\"{}\" serve", exe.display());
    for a in args {
        if a.contains([' ', '"']) {
            cmd.push_str(&format!(" \"{}\"", a.replace('"', "\\\"")));
        } else {
            cmd.push(' ');
            cmd.push_str(a);
        }
    }
    cmd
}

pub fn service_plan(exe: &Path, args: &[String]) -> Plan {
    let tr = task_command(exe, args);
    Plan {
        actions: vec![
            Action::run(
                "schtasks",
                &[
                    "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", TASK, "/TR", &tr,
                ],
            ),
            Action::run("schtasks", &["/Run", "/TN", TASK]),
        ],
        notes: vec![format!(
            "Status: schtasks /Query /TN {TASK}\nStop:   schtasks /End /TN {TASK}"
        )],
    }
}

pub fn trust_plan(der: &Path, profiles: &[PathBuf]) -> Plan {
    let mut actions = vec![Action::run("certutil", &["-user", "-addstore", "Root"]).arg(der)];
    actions.extend(enterprise_roots(profiles));
    Plan {
        actions,
        notes: vec!["Windows asks you to confirm adding the certificate.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_command_quotes() {
        assert_eq!(
            task_command(
                Path::new(r"C:\Program Files\thunderbridge\thunderbridge.exe"),
                &["alice".into(), "--tls".into()]
            ),
            r#""C:\Program Files\thunderbridge\thunderbridge.exe" serve alice --tls"#
        );
    }

    #[test]
    fn trust_uses_the_user_root_store() {
        let plan = trust_plan(Path::new(r"C:\c.der"), &[]);
        let Action::Run { program, args, .. } = &plan.actions[0] else {
            panic!()
        };
        assert_eq!(program, "certutil");
        assert_eq!(args[..3], ["-user", "-addstore", "Root"]);
    }
}
