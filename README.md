# Vamparser

Vamparser reads collected Windows, Linux and macOS evidence and writes SQLite databases for offline investigation.

[Download for Windows x64](https://github.com/nullvamp/Vamparser/releases/latest) · [Windows evidence](WINDOWS_COVERAGE.md) · [Linux evidence](LINUX_COVERAGE.md) · [macOS evidence](MACOS_COVERAGE.md)

It does not collect data from a live computer and does not require administrator rights for normal offline parsing.

For a Linux collection, run `vamparser.exe linux-context 'D:\Evidence'` to see which host clocks and socket addresses can be resolved. Use `--linux-root 'D:\Evidence'` when parsing the individual files to apply those checks. See [Linux evidence](LINUX_COVERAGE.md) for examples and limits.

For a Mac collection, see [macOS evidence](MACOS_COVERAGE.md) for the expected paths, example commands and limits on login history, startup records, browser activity, network use and external devices.

## Supported artifacts

| Artifact | Command | Input |
| --- | --- | --- |
| Mac file activity | `macos-files` | Recent items, Finder history, Spotlight shortcuts and indexes, CoreSpotlight, Trash folders and Put Back metadata |
| Mac networks and devices | `macos-network` | Wi-Fi history, interface records, DHCP leases, netusage.sqlite or System Profiler USB and storage JSON |
| Mac Terminal and remote access | `macos-access` | Shell history, Terminal sessions, SSH settings and public keys, sudo and system logs |
| Mac installations and permissions | `macos-apps` | Install history, package receipts and file lists, installer logs, app bundles, Gatekeeper, XProtect and privacy permissions |
| Mac browser and app activity | `macos-web` | Safari, Chromium and Firefox visits and downloads, Launch Services quarantine, KnowledgeC, Biome and supporting site metadata |
| Mac startup settings | `macos-startup` | LaunchAgents, LaunchDaemons, launch overrides, a login items plist or a background task archive |
| Mac Unified Logs | `macos-unified` | A .logarchive folder, collected var/db directory, tracev3 file or JSON export |
| Mac filesystem activity | `macos-fsevents` | An extracted .fseventsd directory or a single journal |
| Mac version, host and login settings | `macos-system` | SystemVersion.plist, SystemConfiguration preferences.plist or com.apple.loginwindow.plist |
| Mac local users and groups | `macos-accounts` | Local directory user or group plist |
| Mac audit and session records | `macos-logins` | OpenBSM audit trail or Darwin utmpx |
| Linux login records | `linux-sessions` | wtmp, utmp, btmp or lastlog, including gzip rotations |
| Linux processes, sockets and container membership | `linux-processes` | Extracted proc tree with saved process status or stat files, optional cgroups and descriptors |
| Docker configuration and bind mounts | `linux-container` | One config.v2.json, hostconfig.json or docker-inspect.json |
| Container logs | `linux-container-log` | Docker JSON or local, Kubernetes CRI or Podman k8s-file log, optionally gzip-compressed |
| Linux startup and kernel modules | `linux-persistence` | Desktop autostart, ld.so.preload, static module list or proc/modules |
| Linux access settings | `linux-access` | SSH authorized keys, sudoers or a supported startup file |
| Linux host and accounts | `linux-system` | One `os-release`, `hostname`, `passwd` or `group` file |
| Bash and Zsh history | `linux-history` | A saved history file, optionally gzip-compressed |
| Cron schedules | `linux-cron` | A system crontab, cron.d file or user crontab |
| Systemd configuration | `linux-unit` | A service, timer or unit-specific drop-in |
| Systemd journal | `linux-journal` | A native binary journal, including archived files |
| Linux package logs | `linux-packages` | APT history, dpkg, DNF RPM, Yum or pacman log |
| Linux network records | `linux-network` | UFW log, hosts, resolv.conf or a saved TCP or UDP socket table |
| Desktop file activity | `linux-files` | One recently-used.xbel or .trashinfo file |
| Linux audit | `linux-audit` | One audit log, plus optional `--rotation` files from the same directory. Supports plain text and gzip |
| SSH and sudo | `linux-auth` | One `auth.log`, `secure`, rotated log or line-delimited journal JSON export, optionally gzip-compressed |
| Windows Event Logs | `evtx` | One `.evtx` file or a directory |
| Windows Search index | `windows-search` | `Windows.edb` or `Windows.db` |
| Timeline activity and clipboard history | `timeline` | `ActivitiesCache.db` |
| Program Compatibility Assistant | `pca` | `PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt` or `PcaGeneralDb1.txt` |
| Windows Error Reporting | `wer` | `Report.wer` |
| WMI subscription filters, consumers and bindings | `wmi` | `OBJECTS.DATA` with `INDEX.BTR` and one or more mapping files |
| NTFS transaction records | `ntfs-log` | An extracted `$LogFile` |
| Registry values, UserAssist, BAM, DAM, ShellBags, recent files, file dialogs, RDP history, services and USB devices | `registry` | An offline hive and its adjacent transaction logs, if collected |
| Microsoft Defender history | `defender-history` | One version 1 DetectionHistory record |
| Scheduled tasks | `scheduled-tasks` | Task Scheduler XML file or a directory of definitions |
| PowerShell command history | `powershell-history` | A PSReadLine history file |
| Browser history | `browser-history` | Chromium History, Firefox places.sqlite or supported cookie, cache, session and storage metadata |
| Amcache | `amcache` | `Amcache.hve` |
| Shimcache | `shimcache-hive` | An offline `SYSTEM` hive |
| Raw Shimcache data | `shimcache` | Exported `AppCompatCache` bytes |
| Prefetch | `prefetch` | One `.pf` file or a directory |
| NTFS Master File Table | `mft` | An extracted `$MFT` file |
| USN Journal | `usn` | An extracted `$UsnJrnl:$J` stream |
| MFT and USN correlation | `correlate` | Databases created by the two commands above |
| SRUM | `srum` | `SRUDB.dat` |
| Recycle Bin | `recycle-bin` | A collected `$Recycle.Bin` directory |
| Windows shortcuts | `lnk` | One `.lnk` file or a directory |
| Jump Lists | `jump-lists` | Automatic or Custom Destinations files |

See [Windows coverage](WINDOWS_COVERAGE.md) and [Linux coverage](LINUX_COVERAGE.md) for decoded fields and known limits.

## Build

Install Rust, clone the repository, and run:

```powershell
rustup show
cargo build --release --locked
```

The executable is created at:

```text
target\release\vamparser.exe
```

## Examples

Parse a directory of Windows Event Logs:

```powershell
vamparser.exe evtx "D:\Evidence\Windows\System32\winevt\Logs" --output "D:\Cases\INC-001\PROCESSED\evtx.db"
```

Read a collected user profile and the host's scheduled tasks. Use fresh output paths outside the evidence directory.

```powershell
$profileDir = 'D:\Evidence\Users\Mira\AppData'
vamparser.exe browser-history "$profileDir\Local\Google\Chrome\User Data\Default\History" -o chrome.db
vamparser.exe browser-history "$profileDir\Roaming\Mozilla\Firefox\Profiles\demo.default\places.sqlite" -o firefox.db
vamparser.exe powershell-history "$profileDir\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -o history.db
vamparser.exe scheduled-tasks 'D:\Evidence\Windows\System32\Tasks' -o tasks.db
vamparser.exe registry 'D:\Evidence\Users\Mira\NTUSER.DAT' -o user.db
vamparser.exe registry "$profileDir\Local\Microsoft\Windows\UsrClass.dat" -o classes.db
vamparser.exe registry 'D:\Evidence\Windows\System32\config\SYSTEM' -o system.db
vamparser.exe registry 'D:\Evidence\Windows\System32\config\SOFTWARE' -o software.db
vamparser.exe wmi 'D:\Evidence\Windows\System32\wbem\Repository\OBJECTS.DATA' -o subscriptions.db
vamparser.exe windows-search 'D:\Evidence\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb' -o indexed.db
vamparser.exe timeline 'D:\Evidence\ActivitiesCache.db' -o timeline.db
vamparser.exe pca 'D:\Evidence\Windows\appcompat\pca\PcaAppLaunchDic.txt' -o launches.db
vamparser.exe wer 'D:\Evidence\Report.wer' -o errors.db
vamparser.exe ntfs-log 'D:\Evidence\$LogFile' -o transactions.db
$records = 'D:\Evidence\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory'
Get-ChildItem -LiteralPath $records -File -Recurse | ForEach-Object {
    vamparser.exe defender-history $_.FullName -o "defender-$($_.Name).db"
}
```

Use a separate, new database for each hive. Preserve adjacent `.LOG1` and `.LOG2` files with their original names. For a hive with pending writes, the parser tries to apply matching modern transactions in memory. Check `registry_recovery` for the result and any warnings. Keep the original hive and logs for review.

Keep browser journals beside the collected database. See [Browser recovery](MACOS_COVERAGE.md#browser-recovery) for earlier history, site references and the limits of each result. The parser copies the database and adjacent `-wal` or `-journal` files to a temporary folder before opening SQLite. It reads commands and task definitions as text and never executes them.

Keep `INDEX.BTR` and all available `MAPPING1.MAP` through `MAPPING3.MAP` files with `OBJECTS.DATA`. Keep any adjacent `-wal` file with a SQLite Search or Timeline database. Use a new output filename for each input. Review `wmi_problems`, `ntfs_log_problems` or `activity_problems` when the parser reports a warning. These readers use [Sootmark libraries](SOOTMARK-LICENSE.txt).

Search index entries describe indexed items. To look for File Explorer queries, parse the user's NTUSER.DAT and filter `registry_history` for `explorer_search`. Treat `timeline_activity.clipboard_items` as sensitive. It can contain readable clipboard text.

Parse Prefetch files:

```powershell
vamparser.exe prefetch "D:\Evidence\Windows\Prefetch" --output "D:\Cases\INC-001\PROCESSED\prefetch.db"
```

Parse file history from the same volume and acquisition. Use the original drive letter, or `--volume=` when it is unknown. Omitting the option keeps the command line default of `C:`.

```powershell
vamparser.exe mft 'D:\Evidence\$MFT' --output mft.db --volume C:
vamparser.exe usn 'D:\Evidence\$J' --output usn.db --volume C: --mft 'D:\Evidence\$MFT'
vamparser.exe correlate --mft mft.db --usn usn.db --output mft-usn.db
```

The optional `usn --mft` argument takes a raw MFT. It uses the journal name and matching parent references to build a path for each V2 change. The parent folders come from the collected snapshot and may have changed since the event. Without an MFT, the journal still parses normally.

The MFT parser keeps seven fractional digits for Standard Information and File Name times. Join `mft_zone_identifiers.stream_rowid` to `mft_data_attributes.rowid` for the zone ID, download and referrer URLs, decoded text and read status. The parser reads resident streams directly. For a VampHunt disk import, `mft --zone-manifest` accepts the matching `AUDIT/Disk-*.files.jsonl` file to verify a separately extracted stream against its volume, record, attribute ID, size and SHA-256.

The separate `correlate` command takes two SQLite databases. Its path describes the primary MFT name. Check `mft_file_names` for other names and `journal_paths` for the name recorded during a change. See [Windows coverage](WINDOWS_COVERAGE.md) for limits.

Run `vamparser.exe --help` or `vamparser.exe <command> --help` for the complete command list.

## Output and evidence handling

- Source evidence is opened read-only.
- Parser results are written to SQLite.
- Database writes use transactions and parameters.
- Parsed timestamps are normalized to UTC where the artifact provides enough information.
- Damaged or unsupported data may be skipped or reported rather than guessed.

Keep output databases outside the evidence directory. Hash source evidence before analysis and retain the acquisition details with the case.

## Validation

[Validation results](VALIDATION.md) distinguish generated fixtures, public event logs and an earlier Windows collection. Check important findings against the source and a second reader.
