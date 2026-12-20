//! thunderbridge — a local bridge that connects a ProtonMail account to Thunderbird.
//!
//! The `auth` command logs in via SRP, clears the `9001` human-verification wall with
//! a CAPTCHA (browser) or an email/sms code, stores the session encrypted on disk, and
//! prints the bridge password to enter into Thunderbird.

mod backend;
mod imap;
mod mime;
mod platform;
mod proton;
mod session;
mod smtp;
mod store;
#[cfg(test)]
mod testutil;
mod tls;
mod uidmap;

use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};

use proton::client::ApiError;
use proton::{Client, humanverify};

#[derive(Parser)]
#[command(
    name = "thunderbridge",
    version,
    about = "ProtonMail ↔ Thunderbird bridge"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to a ProtonMail account and save the session.
    Auth {
        /// ProtonMail username (the part before @ in the email).
        username: String,
    },
    /// List saved sessions.
    Status,
    /// Remove a saved session.
    Logout { username: String },
    /// Start only the IMAP server.
    Imap {
        /// Accounts to serve (default: every saved session).
        usernames: Vec<String>,
        #[command(flatten)]
        listen: Listen,
    },
    /// Start only the SMTP server.
    Smtp {
        /// Accounts to serve (default: every saved session).
        usernames: Vec<String>,
        #[command(flatten)]
        listen: Listen,
    },
    /// Run IMAP + SMTP together (plaintext + optional TLS ports).
    Serve {
        /// Accounts to serve (default: every saved session).
        usernames: Vec<String>,
        #[command(flatten)]
        listen: Listen,
    },
    /// Run the bridge against an in-memory demo mailbox: no Proton account needed.
    /// Log in with any username and the password "demo".
    Demo {
        #[command(flatten)]
        listen: Listen,
    },
    /// Run the bridge at login: a systemd user service (Linux), a launchd agent (macOS)
    /// or a scheduled task (Windows).
    InstallService {
        /// Accounts to serve (default: every saved session at start-up).
        usernames: Vec<String>,
        /// Also open TLS ports.
        #[arg(long)]
        tls: bool,
        /// Print what would be done, change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Trust the bridge's self-signed TLS certificate in Thunderbird, so the SSL/TLS
    /// ports connect without a certificate error. Quit Thunderbird first.
    #[command(alias = "trust-thunderbird")]
    Trust {
        /// Print what would be done, change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// First-time setup: log in, trust the certificate, run the bridge at login, and
    /// print the mail client settings.
    Setup {
        /// ProtonMail username (asked for when missing).
        username: Option<String>,
        /// Skip installing the login service.
        #[arg(long)]
        no_service: bool,
    },
    /// Write a PEM copy of the self-signed TLS certificate (to trust in other clients).
    ExportCert {
        /// Output path for the PEM file (default: next to the DER cert).
        #[arg(long)]
        out: Option<String>,
    },
}

/// Listener options shared by `serve`, `imap`, `smtp` and `demo`.
#[derive(Args, Clone)]
struct Listen {
    /// Address to listen on. Anything other than a loopback address serves TLS ports only.
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,
    #[arg(long, default_value_t = 1143)]
    imap_port: u16,
    #[arg(long, default_value_t = 1025)]
    smtp_port: u16,
    /// Also open TLS (self-signed) ports.
    #[arg(long)]
    tls: bool,
    #[arg(long, default_value_t = 1993)]
    imaps_port: u16,
    #[arg(long, default_value_t = 1465)]
    smtps_port: u16,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Auth { username } => cmd_auth(&username).await,
        Command::Status => cmd_status(),
        Command::Logout { username } => cmd_logout(&username),
        Command::Imap { usernames, listen } => run_proton(usernames, listen, true, false).await,
        Command::Smtp { usernames, listen } => run_proton(usernames, listen, false, true).await,
        Command::Serve { usernames, listen } => run_proton(usernames, listen, true, true).await,
        Command::Demo { listen } => cmd_demo(listen).await,
        Command::InstallService {
            usernames,
            tls,
            dry_run,
        } => cmd_install_service(&usernames, tls, dry_run),
        Command::Trust { dry_run } => cmd_trust(dry_run),
        Command::Setup {
            username,
            no_service,
        } => cmd_setup(username, no_service).await,
        Command::ExportCert { out } => cmd_export_cert(out),
    };
    if let Err(e) = result {
        eprintln!("\nerror: {e}");
        std::process::exit(1);
    }
}

/// Installs the login service for this OS.
fn cmd_install_service(usernames: &[String], tls: bool, dry_run: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let mut args = usernames.to_vec();
    if tls {
        args.push("--tls".into());
    }
    let plan = platform::service_plan(&exe, &args)?;
    if dry_run {
        plan.print();
        return Ok(());
    }
    plan.apply()?;
    println!("✓ thunderbridge now starts at login.");
    for n in &plan.notes {
        println!("\n{n}");
    }
    println!(
        "\nThe service runs this binary ({}). After you replace it, restart the service.",
        exe.display()
    );
    Ok(())
}

/// Trusts the self-signed TLS certificate for every local Thunderbird profile.
fn cmd_trust(dry_run: bool) -> anyhow::Result<()> {
    let profiles = platform::thunderbird_profiles();
    let no_profile = format!(
        "no Thunderbird profile found (looked in {}). Start Thunderbird once so it creates \
         a profile, then re-run.",
        platform::profile_roots_text()
    );
    if dry_run {
        let cert =
            tls::cert_der_location().ok_or_else(|| anyhow::anyhow!("no config directory"))?;
        platform::trust_plan(&cert, &profiles)?.print();
        if profiles.is_empty() {
            println!("note: {no_profile}");
        }
        return Ok(());
    }
    if profiles.is_empty() {
        anyhow::bail!(no_profile);
    }
    let cert = tls::cert_der_path()?;
    let plan = platform::trust_plan(&cert, &profiles)?;
    if cfg!(target_os = "linux") && !certutil_available() {
        anyhow::bail!(
            "`certutil` not found — install the NSS tools and re-run:\n  \
             Arch: sudo pacman -S nss   Debian/Ubuntu: sudo apt install libnss3-tools   Fedora: sudo dnf install nss-tools"
        );
    }
    if platform::thunderbird_running() {
        println!(
            "⚠  Thunderbird looks like it is running. Quit it completely first, or it may overwrite this change."
        );
    }
    for n in &plan.notes {
        println!("{n}");
    }
    plan.apply()?;
    println!(
        "✓ Trusted for {} Thunderbird profile(s). Use the TLS ports:\n  \
         IMAP 127.0.0.1:1993 (SSL/TLS)   SMTP 127.0.0.1:1465 (SSL/TLS)",
        profiles.len()
    );
    Ok(())
}

/// `auth`, `trust` and `install-service` in one go, then the client settings.
async fn cmd_setup(username: Option<String>, no_service: bool) -> anyhow::Result<()> {
    let username = match username {
        Some(u) => u,
        None => prompt_line("ProtonMail username: ")?,
    };
    if username.is_empty() {
        anyhow::bail!("no username given");
    }

    println!("\n[1/3] Log in");
    if store::list_usernames()?.contains(&username) {
        println!(
            "A session for {username} is already saved; keeping it (use `thunderbridge auth \
             {username}` to log in again and get a new bridge password)."
        );
    } else {
        cmd_auth(&username).await?;
    }

    println!("\n[2/3] Trust the TLS certificate");
    if let Err(e) = cmd_trust(false) {
        println!("⚠  skipped: {e}");
        println!("   You can run `thunderbridge trust` later, or use the plain ports.");
    }

    println!("\n[3/3] Run at login");
    if no_service {
        println!("skipped (--no-service). Start the bridge with: thunderbridge serve --tls");
    } else if let Err(e) = cmd_install_service(&[], true, false) {
        println!("⚠  could not install the service: {e}");
        println!("   Start the bridge with: thunderbridge serve --tls");
    }

    println!("\nMail client settings:");
    println!("  IMAP  127.0.0.1  port 1993  SSL/TLS   (or 1143 STARTTLS)");
    println!("  SMTP  127.0.0.1  port 1465  SSL/TLS   (or 1025 STARTTLS)");
    println!("  Username  {username}");
    println!("  Password  the bridge password printed when you logged in");
    Ok(())
}

/// Writes a PEM copy of the self-signed certificate for trusting in other mail clients.
fn cmd_export_cert(out: Option<String>) -> anyhow::Result<()> {
    let der_path = tls::cert_der_path()?;
    let out_path = match out {
        Some(p) => std::path::PathBuf::from(p),
        None => der_path.with_file_name("tls-cert.pem"),
    };
    std::fs::write(&out_path, tls::cert_pem()?)?;
    println!("✓ PEM certificate written: {}", out_path.display());
    println!("  (DER original:           {})", der_path.display());
    println!(
        "\nImport it as a trusted certificate in your mail client to use the TLS ports without a warning.\n\
         Thunderbird: `thunderbridge trust` does this automatically."
    );
    Ok(())
}

/// Whether the NSS `certutil` binary is available on PATH.
fn certutil_available() -> bool {
    std::process::Command::new("certutil")
        .arg("-H")
        .output()
        .is_ok()
}

/// Serves the stored Proton sessions of `usernames` (all of them when empty).
async fn run_proton(
    mut usernames: Vec<String>,
    listen: Listen,
    imap: bool,
    smtp: bool,
) -> anyhow::Result<()> {
    let saved = store::list_usernames()?;
    if usernames.is_empty() {
        usernames = saved;
        usernames.sort();
    } else if let Some(u) = usernames.iter().find(|u| !saved.contains(u)) {
        anyhow::bail!("no saved session for {u}: run `thunderbridge auth {u}` first");
    }
    if usernames.is_empty() {
        anyhow::bail!("no saved session: run `thunderbridge auth <username>` first");
    }
    // A single account takes over the UID map of releases that served only one.
    let claim_legacy = usernames.len() == 1;
    let backend = Arc::new(backend::proton::ProtonBackend::new(usernames));
    eprintln!("thunderbridge: serving {}", backend.usernames().join(", "));
    let uids = move |user: &str| uidmap::UidStore::load_for(user, claim_legacy);
    run_servers(backend, uids, listen, imap, smtp).await
}

/// Serves an in-memory demo mailbox.
async fn cmd_demo(listen: Listen) -> anyhow::Result<()> {
    let backend = Arc::new(backend::memory::MemoryBackend::demo());
    let (imap, smtp) = if listen.tls && !listen.bind.is_loopback() {
        (listen.imaps_port, listen.smtps_port)
    } else {
        (listen.imap_port, listen.smtp_port)
    };
    println!("thunderbridge demo: an in-memory mailbox, no Proton account involved.\n");
    println!("  IMAP      {}:{imap}", listen.bind);
    println!("  SMTP      {}:{smtp}", listen.bind);
    println!("  Username  {}", backend::memory::DEMO_ADDRESS);
    println!("  Password  {}\n", backend::memory::DEMO_PASSWORD);
    println!(
        "Send a message to {} to see it arrive.",
        backend::memory::DEMO_ADDRESS
    );
    run_servers(
        backend,
        |_| uidmap::UidStore::in_memory(),
        listen,
        true,
        true,
    )
    .await
}

/// Runs the requested IMAP/SMTP listeners (plaintext + optional TLS) on one shared backend
/// until the first one fails.
async fn run_servers<B: backend::Backend>(
    backend: Arc<B>,
    uids: impl Fn(&str) -> uidmap::UidStore + Send + Sync + 'static,
    listen: Listen,
    imap: bool,
    smtp: bool,
) -> anyhow::Result<()> {
    let loopback = listen.bind.is_loopback();
    if !loopback && !listen.tls {
        anyhow::bail!(
            "--bind {} is not a loopback address: add --tls (only the TLS ports are opened there)",
            listen.bind
        );
    }
    let bind = |port: u16| tokio::net::TcpListener::bind((listen.bind, port));
    let acceptor = if listen.tls {
        Some(tls::acceptor()?)
    } else {
        None
    };
    // The plaintext ports (loopback only) offer STARTTLS when a certificate is loaded.
    let plain = match &acceptor {
        Some(acc) => tls::Mode::StartTls(acc.clone()),
        None => tls::Mode::Plain,
    };
    let imap_server = imap::Hub::new(backend.clone(), uids);
    let mut tasks = tokio::task::JoinSet::new();
    if imap {
        if loopback {
            let l = bind(listen.imap_port).await?;
            tasks.spawn(imap::serve(imap_server.clone(), l, plain.clone()));
        }
        if let Some(acc) = &acceptor {
            let l = bind(listen.imaps_port).await?;
            tasks.spawn(imap::serve(
                imap_server.clone(),
                l,
                tls::Mode::Implicit(acc.clone()),
            ));
        }
    }
    if smtp {
        if loopback {
            let l = bind(listen.smtp_port).await?;
            tasks.spawn(smtp::serve(backend.clone(), l, plain.clone()));
        }
        if let Some(acc) = &acceptor {
            let l = bind(listen.smtps_port).await?;
            tasks.spawn(smtp::serve(
                backend.clone(),
                l,
                tls::Mode::Implicit(acc.clone()),
            ));
        }
    }
    // Stop on the first listener that exits.
    match tasks.join_next().await {
        Some(res) => res?,
        None => Ok(()),
    }
}

fn prompt_line(label: &str) -> anyhow::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

async fn cmd_auth(username: &str) -> anyhow::Result<()> {
    let mut client = Client::new()?;

    let password = rpassword::prompt_password("Password: ")?;

    // Prepare the SRP proof.
    let prepared = client.prepare_auth(username, &password).await?;

    // Send /auth; on 9001, resolve human-verification and retry once.
    let auth = match client.submit_auth(&prepared, None).await {
        Ok(auth) => auth,
        Err(ApiError::HumanVerification(hv)) => {
            let headers = humanverify::resolve(&client, &hv).await?;
            client.submit_auth(&prepared, Some(&headers)).await?
        }
        Err(e) => return Err(e.into()),
    };

    // Second factor (TOTP).
    if auth.two_factor.enabled != 0 {
        if auth.two_factor.totp != 1 {
            anyhow::bail!("only TOTP 2FA is supported");
        }
        let code = prompt_line("2FA TOTP code: ")?;
        client.auth_totp(&code).await?;
    }

    // Mailbox password: the login password in single-password mode, asked separately
    // in two-password mode.
    let mailbox_password = if auth.password_mode == 1 {
        password.clone()
    } else {
        rpassword::prompt_password("Mailbox password: ")?
    };

    // Fetch the key salts (needed to unlock keys later); if it fails, still save the session.
    let mut session = store::CachedSession::from_auth(&auth, password.clone(), mailbox_password);
    match client.get_json::<serde_json::Value>("/keys/salts").await {
        Ok(v) => session.key_salts = v,
        Err(e) => eprintln!("warning: could not fetch key salts ({e}); will retry later"),
    }

    let bridge_password = store::encrypt_and_save(username, &session)?;

    println!("\n✓ Login successful. Session saved encrypted.");
    println!("\n  Bridge password (enter this in Thunderbird, NOT your real Proton password):");
    println!("      {bridge_password}");
    println!("\n  Thunderbird settings (once the servers are running):");
    println!("      IMAP  127.0.0.1:1143   user: {username}   password: bridge password");
    println!("      SMTP  127.0.0.1:1025   user: {username}   password: bridge password");
    Ok(())
}

fn cmd_status() -> anyhow::Result<()> {
    let users = store::list_usernames()?;
    if users.is_empty() {
        println!("No saved sessions.");
    } else {
        println!("Saved sessions:");
        for u in users {
            println!("  - {u}");
        }
    }
    Ok(())
}

fn cmd_logout(username: &str) -> anyhow::Result<()> {
    if store::remove(username)? {
        println!("Session removed: {username}");
    } else {
        println!("No such session: {username}");
    }
    Ok(())
}
