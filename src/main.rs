mod activity;
mod browser;
mod correlate;
mod defender;
mod eventlog;
mod linux;
mod macos;
mod ntfs;
mod output;
mod prefetch;
mod recycle_bin;
mod registry;
mod shell;
mod shimcache;
mod srum;
mod stores;
mod tasks;
mod time;
mod windows;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "vamparser",
    version,
    about = "Parse collected Windows, Linux and macOS forensic artifacts"
)]
struct Cli {
    /// Emit a machine-readable completion record.
    #[arg(long, global = true)]
    json: bool,
    /// Read the assessment supplied by VampHunt on stdin.
    #[arg(long, global = true, hide = true)]
    context_stdin: bool,
    /// Resolve Linux timestamps and socket addresses from this extracted host.
    #[arg(long, global = true, conflicts_with = "context_stdin")]
    linux_root: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read Mac recent files, Finder history, Spotlight metadata or a collected Trash directory.
    MacosFiles {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Mac Wi-Fi, DHCP, interface, network usage or System Profiler records.
    MacosNetwork {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read collected Mac Terminal history, access settings or system logs.
    MacosAccess {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Mac installation history, receipts, application policy and TCC records.
    MacosApps {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Mac browser, quarantine, KnowledgeC or Biome activity.
    MacosWeb {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read launchd settings, login items or Background Task Management records.
    MacosStartup {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a Mac log archive, collected var/db, tracev3 file or log show JSON export.
    MacosUnified {
        input: PathBuf,
        /// Look for matching .timesync files inside this collection, including detached clocks.
        #[arg(long)]
        collection: Option<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read an extracted .fseventsd directory or a single filesystem event journal.
    MacosFsevents {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read macOS version, host or login window preferences.
    MacosSystem {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a macOS local directory user or group property list.
    MacosAccounts {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read macOS utmpx sessions or OpenBSM login and file events.
    MacosLogins {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Compare local clocks, dated logs and socket addresses in extracted Linux collections.
    LinuxContext {
        input: PathBuf,
        #[arg(long, hide = true)]
        inventory_stdin: bool,
    },
    /// Decode a saved wtmp, btmp, utmp or lastlog file.
    LinuxSessions {
        input: PathBuf,
        #[arg(long,value_parser=["little","big"])]
        byte_order: Option<String>,
        #[arg(long,value_parser=["32","64"],help="Known timestamp width in bits")]
        time_bits: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read one extracted proc directory and match saved socket descriptors.
    LinuxProcesses {
        input: PathBuf,
        #[arg(long,value_parser=["little","big"])]
        byte_order: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Docker config.v2.json, hostconfig.json or docker-inspect.json.
    LinuxContainer {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Docker JSON or local, Kubernetes CRI or Podman k8s-file logs and gzip rotations.
    LinuxContainerLog {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read saved loader, kernel module or XDG autostart records.
    LinuxPersistence {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Inspect an authorized_keys, sudoers or shell startup file without executing it.
    LinuxAccess {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read one dpkg, APT history, DNF RPM, Yum or pacman transaction log.
    LinuxPackages {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read collected hosts, resolv.conf, UFW or /proc/net socket records.
    LinuxNetwork {
        input: PathBuf,
        /// Known byte order of a detached /proc/net snapshot.
        #[arg(long,value_parser=["little","big"])]
        byte_order: Option<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a GTK recent-files list or a desktop Trash metadata file.
    LinuxFiles {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read one native systemd journal file from a Linux collection.
    LinuxJournal {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Group records from an audit log and any named sibling rotations.
    LinuxAudit {
        input: PathBuf,
        /// Another rotation in the same directory. Repeat for each file.
        #[arg(long = "rotation")]
        rotations: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Inspect a saved Bash or Zsh history file.
    LinuxHistory {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read system or user crontabs. Use --user for a detached user crontab.
    LinuxCron {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        user: Option<String>,
    },
    /// Read a systemd service, timer or unit-specific drop-in.
    LinuxUnit {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read os-release, hostname, passwd or group from a collected Linux host.
    LinuxSystem {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read SSH and sudo logs, including journalctl JSON with container identities.
    LinuxAuth {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read an extracted Windows Search index, Windows.edb or Windows.db.
    WindowsSearch {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Windows Timeline activities and available clipboard entries.
    Timeline {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a Program Compatibility Assistant launch dictionary or general log.
    Pca {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a Windows Error Reporting file.
    Wer {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read WMI event subscriptions from OBJECTS.DATA and its companion files.
    Wmi {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read an extracted NTFS $LogFile transaction journal.
    NtfsLog {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a Windows Defender DetectionHistory file.
    DefenderHistory {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse a collected Chromium History or Firefox places.sqlite database.
    BrowserHistory {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read a saved PSReadLine history file without running any commands.
    PowershellHistory {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Read Task Scheduler XML definitions from a file or collection.
    ScheduledTasks {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse one .pf file or every .pf below a directory.
    Prefetch {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse $I metadata and correlate it with neighboring $R content.
    RecycleBin {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse a raw AppCompatCache value exported from SYSTEM.
    Shimcache {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse an extracted NTFS $MFT file.
    Mft {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value = "C:")]
        volume: String,
        /// VampHunt disk import log for verifying nonresident Zone.Identifier streams.
        #[arg(long)]
        zone_manifest: Option<PathBuf>,
    },
    /// Parse an extracted NTFS $UsnJrnl:$J stream.
    Usn {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Optional extracted $MFT from this volume and collection for snapshot paths.
        #[arg(long)]
        mft: Option<PathBuf>,
        #[arg(long, default_value = "C:")]
        volume: String,
    },
    /// Parse .lnk files below a file or directory.
    Lnk {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse Automatic and Custom Destinations Jump Lists.
    JumpLists {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse one EVTX file or a directory tree of logs.
    Evtx {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse an offline Windows Registry hive into normalized SQLite rows.
    Registry {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse an offline Amcache.hve into normalized inventory rows.
    Amcache {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Extract and parse AppCompatCache directly from an offline SYSTEM hive.
    ShimcacheHive {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Parse every table and column from an SRUDB.dat ESE database.
    Srum {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Correlate parser-produced MFT and USN databases and reconstruct paths.
    Correlate {
        #[arg(long)]
        mft: PathBuf,
        #[arg(long)]
        usn: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Command::LinuxContext {
        input,
        inventory_stdin,
    } = &cli.command
    {
        return linux::context::discover(input, *inventory_stdin);
    }
    let ctx = if let Some(root) = &cli.linux_root {
        let input = match &cli.command {
            Command::LinuxAuth { input, .. }
            | Command::LinuxSessions { input, .. }
            | Command::LinuxProcesses { input, .. }
            | Command::LinuxNetwork { input, .. }
            | Command::LinuxFiles { input, .. }
            | Command::LinuxPackages { input, .. } => input,
            _ => anyhow::bail!(
                "Use --linux-root with linux-auth, linux-network, linux-files, linux-sessions, linux-processes or linux-packages"
            ),
        };
        linux::context::for_input(root, input)?
    } else {
        linux::context::ContextData::load(cli.context_stdin)?
    };
    let parser = match &cli.command {
        Command::LinuxContext { .. } => unreachable!(),
        Command::MacosFiles { .. } => "macos-files",
        Command::MacosNetwork { .. } => "macos-network",
        Command::MacosAccess { .. } => "macos-access",
        Command::MacosApps { .. } => "macos-apps",
        Command::MacosWeb { .. } => "macos-web",
        Command::MacosStartup { .. } => "macos-startup",
        Command::MacosUnified { .. } => "macos-unified",
        Command::MacosFsevents { .. } => "macos-fsevents",
        Command::MacosSystem { .. } => "macos-system",
        Command::MacosAccounts { .. } => "macos-accounts",
        Command::MacosLogins { .. } => "macos-logins",
        Command::LinuxPackages { .. } => "linux-packages",
        Command::LinuxSessions { .. } => "linux-sessions",
        Command::LinuxContainer { .. } => "linux-container",
        Command::LinuxContainerLog { .. } => "linux-container-log",
        Command::LinuxPersistence { .. } => "linux-persistence",
        Command::LinuxAccess { .. } => "linux-access",
        Command::LinuxProcesses { .. } => "linux-processes",
        Command::LinuxNetwork { .. } => "linux-network",
        Command::LinuxFiles { .. } => "linux-files",
        Command::LinuxJournal { .. } => "linux-journal",
        Command::LinuxAudit { .. } => "linux-audit",
        Command::LinuxHistory { .. } => "linux-history",
        Command::LinuxCron { .. } => "linux-cron",
        Command::LinuxUnit { .. } => "linux-unit",
        Command::LinuxSystem { .. } => "linux-system",
        Command::LinuxAuth { .. } => "linux-auth",
        Command::WindowsSearch { .. } => "windows-search",
        Command::Timeline { .. } => "timeline",
        Command::Pca { .. } => "pca",
        Command::Wer { .. } => "wer",
        Command::Wmi { .. } => "wmi",
        Command::NtfsLog { .. } => "ntfs-log",
        Command::DefenderHistory { .. } => "defender-history",
        Command::BrowserHistory { .. } => "browser-history",
        Command::PowershellHistory { .. } => "powershell-history",
        Command::ScheduledTasks { .. } => "scheduled-tasks",
        Command::Prefetch { .. } => "prefetch",
        Command::RecycleBin { .. } => "recycle-bin",
        Command::Shimcache { .. } => "shimcache",
        Command::Mft { .. } => "mft",
        Command::Usn { .. } => "usn",
        Command::Lnk { .. } => "lnk",
        Command::JumpLists { .. } => "jump-lists",
        Command::Evtx { .. } => "evtx",
        Command::Registry { .. } => "registry",
        Command::Amcache { .. } => "amcache",
        Command::ShimcacheHive { .. } => "shimcache-hive",
        Command::Srum { .. } => "srum",
        Command::Correlate { .. } => "correlate",
    };
    let output = match &cli.command {
        Command::LinuxContext { .. } => unreachable!(),
        Command::MacosFiles { output, .. }
        | Command::MacosNetwork { output, .. }
        | Command::MacosAccess { output, .. }
        | Command::MacosApps { output, .. }
        | Command::MacosWeb { output, .. }
        | Command::MacosStartup { output, .. }
        | Command::MacosUnified { output, .. }
        | Command::MacosFsevents { output, .. }
        | Command::MacosSystem { output, .. }
        | Command::MacosAccounts { output, .. }
        | Command::MacosLogins { output, .. }
        | Command::LinuxPackages { output, .. }
        | Command::LinuxSessions { output, .. }
        | Command::LinuxContainer { output, .. }
        | Command::LinuxContainerLog { output, .. }
        | Command::LinuxPersistence { output, .. }
        | Command::LinuxAccess { output, .. }
        | Command::LinuxProcesses { output, .. }
        | Command::LinuxNetwork { output, .. }
        | Command::LinuxFiles { output, .. }
        | Command::LinuxJournal { output, .. }
        | Command::LinuxAudit { output, .. }
        | Command::LinuxHistory { output, .. }
        | Command::LinuxCron { output, .. }
        | Command::LinuxUnit { output, .. }
        | Command::LinuxSystem { output, .. }
        | Command::LinuxAuth { output, .. }
        | Command::WindowsSearch { output, .. }
        | Command::Timeline { output, .. }
        | Command::Pca { output, .. }
        | Command::Wer { output, .. }
        | Command::Wmi { output, .. }
        | Command::NtfsLog { output, .. }
        | Command::DefenderHistory { output, .. }
        | Command::BrowserHistory { output, .. }
        | Command::PowershellHistory { output, .. }
        | Command::ScheduledTasks { output, .. }
        | Command::Prefetch { output, .. }
        | Command::RecycleBin { output, .. }
        | Command::Shimcache { output, .. }
        | Command::Mft { output, .. }
        | Command::Usn { output, .. }
        | Command::Lnk { output, .. }
        | Command::JumpLists { output, .. }
        | Command::Evtx { output, .. }
        | Command::Registry { output, .. }
        | Command::Amcache { output, .. }
        | Command::ShimcacheHive { output, .. }
        | Command::Srum { output, .. }
        | Command::Correlate { output, .. } => output.display().to_string(),
    };
    let count = match cli.command {
        Command::LinuxContext { .. } => unreachable!(),
        Command::MacosUnified {
            input,
            output,
            collection,
        } => macos::activity::unified(&input, &output, collection.as_deref())?,
        Command::MacosFsevents { input, output } => macos::activity::fsevents(&input, &output)?,
        Command::MacosSystem { input, output } => macos::system(&input, &output)?,
        Command::MacosAccounts { input, output } => macos::accounts(&input, &output)?,
        Command::MacosFiles { input, output } => macos::files::parse(&input, &output)?,
        Command::MacosNetwork { input, output } => macos::network::parse(&input, &output)?,
        Command::MacosAccess { input, output } => macos::access::parse(&input, &output)?,
        Command::MacosApps { input, output } => macos::apps::parse(&input, &output)?,
        Command::MacosWeb { input, output } => macos::web::parse(&input, &output)?,
        Command::MacosStartup { input, output } => macos::startup::parse(&input, &output)?,
        Command::MacosLogins { input, output } => macos::logins(&input, &output)?,
        Command::LinuxPackages { input, output } => linux::packages(&input, &output, &ctx)?,
        Command::LinuxSessions {
            input,
            output,
            byte_order,
            time_bits,
        } => linux::sessions(
            &input,
            &output,
            byte_order.as_deref().or(ctx.order()),
            time_bits.as_deref(),
        )?,
        Command::LinuxProcesses {
            input,
            output,
            byte_order,
        } => linux::processes(&input, &output, byte_order.as_deref().or(ctx.order()))?,
        Command::LinuxContainer { input, output } => linux::container(&input, &output)?,
        Command::LinuxContainerLog { input, output } => linux::container_log(&input, &output)?,
        Command::LinuxPersistence { input, output } => linux::persistence(&input, &output)?,
        Command::LinuxAccess { input, output } => linux::access(&input, &output)?,
        Command::LinuxNetwork {
            input,
            output,
            byte_order,
        } => linux::network(&input, &output, &ctx, byte_order.as_deref())?,
        Command::LinuxFiles { input, output } => linux::files(&input, &output, &ctx)?,
        Command::LinuxJournal { input, output } => linux::journal(&input, &output)?,
        Command::LinuxAudit {
            input,
            rotations,
            output,
        } => linux::audit(&input, &rotations, &output)?,
        Command::LinuxHistory { input, output } => linux::history(&input, &output)?,
        Command::LinuxCron {
            input,
            output,
            user,
        } => linux::cron(&input, &output, user.as_deref())?,
        Command::LinuxUnit { input, output } => linux::unit(&input, &output)?,
        Command::LinuxSystem { input, output } => linux::system(&input, &output)?,
        Command::LinuxAuth { input, output } => linux::auth(&input, &output, &ctx)?,
        Command::WindowsSearch { input, output } => activity::index(&input, &output)?,
        Command::Timeline { input, output } => activity::timeline(&input, &output)?,
        Command::Pca { input, output } => activity::pca(&input, &output)?,
        Command::Wer { input, output } => activity::wer(&input, &output)?,
        Command::Wmi { input, output } => stores::subscriptions(&input, &output)?,
        Command::NtfsLog { input, output } => stores::transactions(&input, &output)?,
        Command::DefenderHistory { input, output } => defender::run(&input, &output)?,
        Command::BrowserHistory { input, output } => browser::run(&input, &output)?,
        Command::PowershellHistory { input, output } => windows::history(&input, &output)?,
        Command::ScheduledTasks { input, output } => tasks::run(&input, &output)?,
        Command::Prefetch { input, output } => prefetch::run(&input, &output)?,
        Command::RecycleBin { input, output } => recycle_bin::run(&input, &output)?,
        Command::Shimcache { input, output } => shimcache::run(&input, &output)?,
        Command::Mft {
            input,
            output,
            volume,
            zone_manifest,
        } => ntfs::parse_mft(&input, &output, &volume, zone_manifest.as_deref())?,
        Command::Usn {
            input,
            output,
            volume,
            mft,
        } => match mft {
            Some(path) => ntfs::parse_usn_with_mft(&input, &output, &volume, Some(&path))?,
            None => ntfs::parse_usn(&input, &output, &volume)?,
        },
        Command::Lnk { input, output } => shell::parse_links(&input, &output)?,
        Command::JumpLists { input, output } => shell::parse_jump_lists(&input, &output)?,
        Command::Evtx { input, output } => eventlog::run(&input, &output)?,
        Command::Registry { input, output } => registry::run(&input, &output, false)?,
        Command::Amcache { input, output } => registry::run(&input, &output, true)?,
        Command::ShimcacheHive { input, output } => registry::shimcache_hive(&input, &output)?,
        Command::Srum { input, output } => srum::run(&input, &output)?,
        Command::Correlate { mft, usn, output } => correlate::run(&mft, &usn, &output)?,
    };
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "type": "complete",
                "parser": parser,
                "parsed": count,
                "output": output
            })
        );
    } else {
        println!("Parsed {count} record(s)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_machine_readable_output_flag() {
        let cli = Cli::try_parse_from([
            "vamparser",
            "--json",
            "mft",
            "evidence.mft",
            "--output",
            "mft.db",
        ])
        .unwrap();
        assert!(cli.json);
    }
}
