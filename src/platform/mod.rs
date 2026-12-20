//! What differs between Linux, macOS and Windows: running the bridge at login, and
//! trusting its self-signed certificate in the mail client.
//!
//! Each operation is first built as a [`Plan`] (files to write, commands to run), which
//! `--dry-run` prints and the command otherwise applies. The plan builders for every OS
//! compile everywhere, so their output is tested on any machine.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

// Every OS's plan builders compile everywhere (and are tested everywhere); only the
// current OS's are called.
#[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
pub mod linux;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub mod macos;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub mod windows;

/// One step of a [`Plan`].
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Create or replace a file.
    Write { path: PathBuf, contents: String },
    /// Add a line to a file unless the file already has it.
    #[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
    AppendLine { path: PathBuf, line: String },
    /// Run a program; with `may_fail`, a failure is ignored (cleanup of an old install).
    Run {
        program: String,
        args: Vec<OsString>,
        may_fail: bool,
    },
}

impl Action {
    fn run(program: &str, args: &[&str]) -> Self {
        Action::Run {
            program: program.to_string(),
            args: args.iter().map(OsString::from).collect(),
            may_fail: false,
        }
    }

    fn may_fail(mut self) -> Self {
        if let Action::Run { may_fail, .. } = &mut self {
            *may_fail = true;
        }
        self
    }

    fn arg(mut self, a: impl Into<OsString>) -> Self {
        if let Action::Run { args, .. } = &mut self {
            args.push(a.into());
        }
        self
    }
}

/// Steps to carry out, and what to tell the user afterwards.
#[derive(Debug, Default)]
pub struct Plan {
    pub actions: Vec<Action>,
    pub notes: Vec<String>,
}

impl Plan {
    /// Prints what [`Plan::apply`] would do.
    pub fn print(&self) {
        for a in &self.actions {
            match a {
                Action::Write { path, contents } => {
                    println!("would write {}:", path.display());
                    for l in contents.lines() {
                        println!("    {l}");
                    }
                }
                Action::AppendLine { path, line } => {
                    println!("would add to {} (if missing): {line}", path.display());
                }
                Action::Run {
                    program,
                    args,
                    may_fail,
                } => {
                    let args: Vec<String> = args
                        .iter()
                        .map(|a| a.to_string_lossy().into_owned())
                        .collect();
                    let tail = if *may_fail {
                        "   (failure ignored)"
                    } else {
                        ""
                    };
                    println!("would run: {program} {}{tail}", args.join(" "));
                }
            }
        }
    }

    /// Carries out every step, stopping at the first that fails.
    pub fn apply(&self) -> anyhow::Result<()> {
        for a in &self.actions {
            match a {
                Action::Write { path, contents } => {
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    std::fs::write(path, contents)?;
                    println!("✓ wrote {}", path.display());
                }
                Action::AppendLine { path, line } => {
                    let old = std::fs::read_to_string(path).unwrap_or_default();
                    if old.lines().any(|l| l.trim() == line.trim()) {
                        continue;
                    }
                    let mut new = old;
                    if !new.is_empty() && !new.ends_with('\n') {
                        new.push('\n');
                    }
                    new.push_str(line);
                    new.push('\n');
                    std::fs::write(path, new)?;
                    println!("✓ updated {}", path.display());
                }
                Action::Run {
                    program,
                    args,
                    may_fail,
                } => {
                    let out = std::process::Command::new(program).args(args).output();
                    let ok = matches!(&out, Ok(o) if o.status.success());
                    if !ok && !may_fail {
                        let why = match out {
                            Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                            Err(e) => e.to_string(),
                        };
                        anyhow::bail!("`{program}` failed: {why}");
                    }
                }
            }
        }
        Ok(())
    }
}

/// The plan that runs `exe serve <args>` at login on this OS.
pub fn service_plan(exe: &Path, args: &[String]) -> anyhow::Result<Plan> {
    #[cfg(target_os = "macos")]
    return Ok(macos::service_plan(exe, args, &home()?, &current_uid()?));
    #[cfg(target_os = "windows")]
    return Ok(windows::service_plan(exe, args));
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    return Ok(linux::service_plan(exe, args, &config_dir()?));
}

/// The plan that makes Thunderbird trust the certificate (`der`, a DER file).
pub fn trust_plan(der: &Path, profiles: &[PathBuf]) -> anyhow::Result<Plan> {
    #[cfg(target_os = "macos")]
    return Ok(macos::trust_plan(der, &home()?, profiles));
    #[cfg(target_os = "windows")]
    return Ok(windows::trust_plan(der, profiles));
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    return Ok(linux::trust_plan(der, profiles));
}

/// Lines that make Thunderbird trust certificates from the OS store (macOS Keychain,
/// Windows certificate store).
#[cfg_attr(not(any(target_os = "macos", target_os = "windows")), allow(dead_code))]
fn enterprise_roots(profiles: &[PathBuf]) -> Vec<Action> {
    profiles
        .iter()
        .map(|p| Action::AppendLine {
            path: p.join("user.js"),
            line: r#"user_pref("security.enterprise_roots.enabled", true);"#.to_string(),
        })
        .collect()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn home() -> anyhow::Result<PathBuf> {
    Ok(directories::BaseDirs::new()
        .ok_or_else(|| anyhow::anyhow!("home directory not found"))?
        .home_dir()
        .to_path_buf())
}

#[cfg_attr(any(target_os = "macos", target_os = "windows"), allow(dead_code))]
fn config_dir() -> anyhow::Result<PathBuf> {
    Ok(directories::BaseDirs::new()
        .ok_or_else(|| anyhow::anyhow!("home directory not found"))?
        .config_dir()
        .to_path_buf())
}

#[cfg(target_os = "macos")]
fn current_uid() -> anyhow::Result<String> {
    let out = std::process::Command::new("id").arg("-u").output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Where Thunderbird keeps its profiles on this OS.
fn profile_roots() -> Vec<PathBuf> {
    let Some(dirs) = directories::BaseDirs::new() else {
        return Vec::new();
    };
    let home = dirs.home_dir();
    if cfg!(target_os = "macos") {
        vec![home.join("Library/Thunderbird/Profiles")]
    } else if cfg!(target_os = "windows") {
        // %APPDATA%\Thunderbird\Profiles
        vec![dirs.config_dir().join("Thunderbird").join("Profiles")]
    } else {
        vec![
            home.join(".thunderbird"),
            home.join(".config/thunderbird"),
            home.join(".var/app/org.mozilla.Thunderbird/.thunderbird"),
            home.join("snap/thunderbird/common/.thunderbird"),
        ]
    }
}

/// Thunderbird profile directories (any directory with a `prefs.js`).
pub fn thunderbird_profiles() -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    for root in profile_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() && path.join("prefs.js").exists() {
                profiles.push(path);
            }
        }
    }
    profiles.sort();
    profiles
}

/// The places [`thunderbird_profiles`] looks, for error messages.
pub fn profile_roots_text() -> String {
    profile_roots()
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Best-effort check for a running Thunderbird; false when it cannot tell.
pub fn thunderbird_running() -> bool {
    if cfg!(target_os = "windows") {
        std::process::Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq thunderbird.exe", "/NH"])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .to_ascii_lowercase()
                    .contains("thunderbird.exe")
            })
            .unwrap_or(false)
    } else if cfg!(target_os = "linux") {
        // /proc/<pid>/comm, no external tool needed.
        std::fs::read_dir("/proc")
            .map(|d| {
                d.flatten().any(|e| {
                    std::fs::read_to_string(e.path().join("comm"))
                        .is_ok_and(|c| matches!(c.trim(), "thunderbird" | "thunderbird-bin"))
                })
            })
            .unwrap_or(false)
    } else {
        std::process::Command::new("pgrep")
            .args(["-x", "thunderbird"])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tb-platform-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn append_line_is_idempotent() {
        let dir = tmp("append");
        let path = dir.join("user.js");
        std::fs::write(&path, "user_pref(\"a\", 1);").unwrap();
        let plan = Plan {
            actions: enterprise_roots(std::slice::from_ref(&dir)),
            notes: vec![],
        };
        plan.apply().unwrap();
        plan.apply().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "user_pref(\"a\", 1);\nuser_pref(\"security.enterprise_roots.enabled\", true);\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failing_commands_stop_unless_allowed() {
        let missing = "thunderbridge-no-such-program";
        let soft = Plan {
            actions: vec![Action::run(missing, &[]).may_fail()],
            notes: vec![],
        };
        assert!(soft.apply().is_ok());
        let hard = Plan {
            actions: vec![Action::run(missing, &[])],
            notes: vec![],
        };
        assert!(hard.apply().is_err());
    }
}
