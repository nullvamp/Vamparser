# macOS evidence

Vamparser reads files from an extracted collection. Keep the original folders together and use a separate directory for each Mac. The examples use PowerShell and write a new database for each input.

```powershell
$mac = 'D:\Evidence\Studio'
.\vamparser.exe macos-system "$mac\System\Library\CoreServices\SystemVersion.plist" -o version.db
.\vamparser.exe macos-system "$mac\Library\Preferences\SystemConfiguration\preferences.plist" -o host.db
.\vamparser.exe macos-accounts "$mac\private\var\db\dslocal\nodes\Default\users\dana.plist" -o dana.db
.\vamparser.exe macos-accounts "$mac\private\var\db\dslocal\nodes\Default\groups\admin.plist" -o admin.db
.\vamparser.exe macos-logins "$mac\private\var\run\utmpx" -o sessions.db
.\vamparser.exe macos-logins "$mac\private\var\audit\20261220000000.20261220010000" -o audit.db
```

All three commands write `macos_records`. Use `source_path` and `source_locator` to find a property or byte offset. When a time is available, `time_utc` holds UTC and `original_time` retains the source value in text form. An undated setting does not get a file modification time.

## What the records mean

- The system version, build and computer names describe the captured installation. `Library/Preferences/com.apple.loginwindow.plist` can name the last user and the configured automatic login user. These preferences alone cannot establish a successful login.
- Local user and group files can be XML or binary property lists up to 16 MiB. The parser reads the first short name, real name, IDs, home folder, shell and hidden flag. It records group entries by short name and directory UUID separately. It does not export password hashes or password hints.
- `accountPolicyData` and older `passwordpolicyoptions` may include creation, password change, last login and last failed login times. A failed login count does not establish a sequence of separate attempts.
- A Darwin `utmpx` file records session state. A login process, a user session and an ended process have different meanings. A blank remote host stays blank. An empty slot has no assigned user or time.
- OpenBSM support covers local, login window and SSH sign-ins, local and login window sign-outs, and authentication checks. A missing return token leaves the result unknown. The audit user identifies the session associated with the action and may differ from the account being authenticated. The parser skips free-form message text.
- The audit parser also saves supported file operations with up to two paths, the first available file ID, audit and effective user IDs, process ID, session ID and return status. It recognizes creates, removals, truncations, renames, permission and owner changes, directory operations and selected opens for writing. An open can succeed without a write. A missing return token leaves the outcome unknown.
- Audit records must have a matching length and trailer. Unknown tokens cause that record to be skipped. Invalid framing, an incomplete final record or a record larger than 1 MiB stops the audit read. Check parser warnings before assessing coverage.

## Unified Logs

```powershell
.\vamparser.exe macos-unified "$mac\private\var\db" --collection "$mac" -o native.db
.\vamparser.exe macos-unified 'D:\Evidence\Studio.logarchive' -o archive.db
.\vamparser.exe macos-unified 'D:\Evidence\review.ndjson' -o export.db
```

Give the parser the collected `var/db` folder to use both `diagnostics` and `uuidtext`. An extracted log archive can include Persist, Special, Signpost, LiveData, HighVolume, timesync, UUID-named strings and shared cache files. By default a single trace is read in isolation. Use `--collection` to search an enclosing folder for detached .timesync files. The scan skips unrelated log archives and other var/db trees. A clock must match the boot UUID and timebase. The parser records the paths and SHA-256 hashes in `macos_clock_files`. A mismatch between boot times or conflicting values at one tick blocks conversion. The clock budget is 128 MiB per job. Keep the archive intact whenever possible.

The native reader uses [sootmark-unifiedlog](https://github.com/Sootmark/unifiedlog). The boot UUID selects the clock data. With no matching clock, the raw ticks stay available and UTC is blank. A usable header gives a separate `estimated_utc` based on the header time and elapsed ticks. Later system clock adjustments can make this estimate inaccurate. The UTC column uses microseconds. The original value retains the calculated Unix nanoseconds. JSON arrays and newline-delimited exports from `log show` retain their timestamp strings. Only timestamps with explicit offsets become UTC.

Messages can be redacted or missing. For a missing oversize reference, the parser retries other traces from the same boot in the selected log store. The decoder checks the process identifiers and message reference. `message_source` identifies the supplying trace. Conflicting answers, a missing format or an exhausted retry budget leave the message unresolved. The retry budget is 512 MiB of combined trace reads per affected file. Each trace is limited to 64 MiB, each clock file to 16 MiB and each strings file to 256 MiB, with a 512 MiB strings budget per trace. The record locator identifies the decoder output entry within a file, or the line or item in an export.

## Filesystem journals

```powershell
.\vamparser.exe macos-fsevents "$mac\.fseventsd" -o changes.db
```

The parser reads 1SLD, 2SLD and 3SLD blocks, including concatenated gzip members. It retains the recorded path, event sequence number, raw flag bits, change descriptions, file ID where present and the additional signed v3 value. A block or expanded member may be up to 64 MiB. Complete records before a damaged tail remain available with a warning. The locator gives the member number and expanded byte offset.

FSEvents alone cannot identify the user, process or exact event time. A rename flag can describe a move. Multiple paths with one file ID require review in the context of the captured volume. The parser preserves unknown flag bits and original path bytes when UTF-8 decoding is lossy.

After recovering messages, `macos-unified` also writes `macos_launchd`. Join `activity_row` to `macos_activity.rowid` for the original message, source file, boot, process and time. The extra table preserves the service label, launch domain, domain UID when available, child PID and the program name and reason when recorded. A running state and a successful spawn can refer to the same start. Counting these rows will overstate the number of launches.

The parser accepts explicit success and running records from PID 1 at `/sbin/launchd` with a structured system, gui or user identity. It skips incomplete and redacted identities, proxy starts, pending requests and mismatched child IDs. Other log formats remain available as ordinary messages.

Both commands write `macos_activity` and a per-file summary in `macos_activity_files`. Review warnings and unresolved counts when assessing coverage. Inputs must already be extracted and accessible.

## Startup and login items

```powershell
.\vamparser.exe macos-startup "$mac\Users\dana\Library\LaunchAgents" -o agents.db
.\vamparser.exe macos-startup "$mac\Library\LaunchDaemons" -o daemons.db
.\vamparser.exe macos-startup "$mac\private\var\db\com.apple.xpc.launchd" -o overrides.db
.\vamparser.exe macos-startup "$mac\private\var\db\com.apple.backgroundtaskmanagement\BackgroundItems-v9.btm" -o tasks.db
.\vamparser.exe macos-startup "$mac\Users\dana\Library\Preferences\com.apple.loginitems.plist" -o login-items.db
```

Use the filename from the collection. The version in a background task filename varies. The older user file is under `Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm`. A single job plist also works. For a background item with a relative Contents URL the parser looks up its parent in the same user's list. Only one matching app with an absolute bundle path can supply the base. The parser preserves `container` and `recorded_url` and rejects parent directory traversal. It does not open the target. A directory job reads only the immediate plist files in a launch directory or the disabled settings in the launchd database directory.

The `macos_startup` table retains the source file, property or item number, account information, target, argument list, launch conditions and available state flags. The arguments are a JSON array. The program field uses Program, then BundleProgram, then the first argument. A relative target stays relative. A saved Disabled flag, a domain override and the background task's permission are separate observations. The system parser also reads LoginHook and LogoutHook from login window preferences.

Each input is limited to 16 MiB. Archive expansion has a separate size and depth limit. The parser reads supported bookmark paths and classic version 2 alias path tags without following them. Unsupported targets stay blank. A damaged file in a directory appears in `startup_files` alongside readable files. An archive that cannot be decoded fails the job. These records describe configuration and carry no execution timestamp.

## Browser history, downloads and app activity

Use one input file per output database. Preserve the folders under each user's Library, including profile directories. Keep an adjacent SQLite WAL or rollback journal with its database. SQLite opens only a temporary copy.

~~~powershell
$lib = Join-Path $mac 'Users\dana\Library'
.\vamparser.exe macos-web "$lib\Safari\History.db" -o safari.db
.\vamparser.exe macos-web "$lib\Safari\Downloads.plist" -o safari-downloads.db
.\vamparser.exe macos-web "$lib\Application Support\Google\Chrome\Default\History" -o chrome.db
.\vamparser.exe macos-web "$lib\Application Support\Firefox\Profiles\demo.default-release\places.sqlite" -o firefox.db
.\vamparser.exe macos-web "$lib\Preferences\com.apple.LaunchServices.QuarantineEventsV2" -o quarantine.db
.\vamparser.exe macos-web "$lib\Application Support\Knowledge\knowledgeC.db" -o usage.db
~~~

Each row in **macos_web** carries the original file and row identifier or plist index. A loose file has no inferred account. A download can have separate start and finish times. Firefox destination annotations retain their own timestamp. An annotation can survive a visit and cannot establish when the transfer began.

* **Safari** records visits and download entries separately, including profile histories under Safari/Profiles, load results, redirect references, destinations and byte counts where available. The legacy History.plist format is outside this reader.
* **Chromium** includes Chrome, Edge, Brave and Chromium profiles. Redirects are kept in chain order on one download row. Visit source and duration, download state, browser open flag and referring page depend on the schema. Early downloads can use Unix seconds and a single URL. Newer databases use microseconds since 1601.
* **Firefox** includes visits, bookmarks and destination annotations with their available metadata. A remote file URI stays in the recorded field without becoming a local path.
* **Launch Services** keeps the quarantine agent, bundle, event identifier, data URL and origin page separately. A quarantine record alone cannot establish execution or identify a local file by name.
* **KnowledgeC** includes /app/usage and /app/inFocus with bundle and source device when available. These streams may reflect synced activity. Check the source device against Biome where available.

Format references include [Hindsight's Chromium reader](https://github.com/RyanDFIR/hindsight/blob/main/pyhindsight/browsers/chrome.py), [mac_apt Safari](https://github.com/ydkhatri/mac_apt/blob/master/plugins/safari.py), [mac_apt quarantine](https://github.com/ydkhatri/mac_apt/blob/master/plugins/quarantine.py) and [APOLLO app usage](https://github.com/mac4n6/APOLLO/blob/master/modules/knowledge_app_usage.txt).

## Browser recovery

Keep the original directory structure and adjacent SQLite journals. Point `macos-web` at the main file, for example `History`, `places.sqlite` or `History.db`. The Chromium and Firefox history checks also run under `browser-history`.

* Current visits and downloads stay in their original result tables. Check `browser_context` for earlier visits and Chromium downloads. Each recovered row includes a locator for the older database view or WAL commit. Vamparser checks the WAL header, salts, frame checksums and commit boundaries. It verifies rollback page numbers and checksums and checks reconstructed databases with SQLite. A record that disappeared between views may have changed, expired or been removed. Its original time does not tell you when that happened.
* A Safari tombstone records a removal marker. A domain in a free page or an unused part of a page has no reliable visit time. Look for the original records before drawing conclusions about that site.
* Cookie creation metadata, cache keys, session entries and storage origins can show a site reference. The parser leaves out cookie values, storage contents and response bodies. Supported inputs include Chromium and Firefox cookie databases, Safari Cookies.binarycookies, CFURL Cache.db, Chromium simple cache entries, Safari LastSession.plist, Firefox session data including JSONLZ4, Chromium SNSS markers, Firefox webappsstore.sqlite and uncompressed Chromium LevelDB origin markers. Background requests can leave the same traces.
* Keep Biome App.InFocus and App.WebUsage segments under their local or remote device directories. The reader checks SEGB v1 and v2 records and extracts known fields. Include Biome/sync/sync.db for DevicePeer identifiers and the local device flag. A missing device ID leaves the source unresolved.
* `browser_capture` keeps the account, collection, snapshot and relative input path for comparison. `browser_issues` lists skipped or damaged data. Raw disk images and native backup containers need to be extracted first.

Historical replay uses a temporary copy. It accepts a main database up to 1 GiB and sidecars up to 128 MiB each. It checks up to 64 intermediate commits, with a lower count for large files. The free space scan checks up to 256 MiB and 2,000 distinct domains. Binary session, storage, cookie and Biome inputs have a 64 MiB per-file limit. Missing or overwritten pages cannot be reconstructed from a site reference. These checks cannot establish private browsing.

Format references include [SQLite file formats](https://sqlite.org/fileformat.html#walformat), [CCL's SEGB reader](https://github.com/cclgroupltd/ccl-segb) and [iLEAPP's Biome web usage reader](https://github.com/abrignoni/iLEAPP/blob/main/scripts/artifacts/biomeAppWebUsage.py).

## Installations and permissions

Use `macos-apps` on extracted files. Keep the directory layout so that records from different users and volumes stay separate. For example, in PowerShell

```powershell
$mac = 'C:\Evidence\Studio-Mac'
.\vamparser.exe macos-apps "$mac\Library\Receipts\InstallHistory.plist" -o installs.db
.\vamparser.exe macos-apps "$mac\private\var\log\install.log.0.bz2" -o log.db
.\vamparser.exe macos-apps "$mac\private\var\db\receipts" -o receipts.db
.\vamparser.exe macos-apps "$mac\Applications\Viewer.app\Contents\Info.plist" -o viewer.db
.\vamparser.exe macos-apps "$mac\Users\dana\Library\Application Support\com.apple.TCC\TCC.db" -o permissions.db
.\vamparser.exe macos-apps "$mac\private\var\db\SystemPolicyConfiguration\ExecPolicy" -o policy.db
.\vamparser.exe macos-apps "$mac\private\var\protected\xprotect\db\XPdb" -o behavior.db
```

The `macos_apps` table has one row per observation. Use `source_path` and `source_locator` to find the original record. Review `app_issues` for unreadable files and skipped records.

- A history item may cover several packages. The `package_ids` field retains the list. A receipts folder lets the parser pair each .bom file with the matching .plist before resolving package paths. Directories are omitted from file lists. A listed path can change after installation.
- The installer reader accepts plain, gzip and bzip2 files. A log line without a year or time zone keeps its original date text. A transaction ends within the current file. A receipt write alone cannot establish success.
- The privacy database can be under a user's Library or the system Library. Keep adjacent SQLite journals. The parser reads a working copy and records the decision and last change. An allowed entry cannot prove use.
- The policy reader supports the assessment cache and provenance tables. The separate `.LastGKReject` file can retain the last rejection. An empty file dictionary contains no rejection.
- XProtect behavior records and `XProtect_*.diag` diagnostics are distinct. The time on a diagnostic filename is local. A missing UTC offset leaves the normalized timestamp empty. Use `macos-unified` for supported Gatekeeper and XProtect Remediator messages. The `macos_security_log` table points to the original log rows.

Format references include the [BOMStore layout](https://github.com/indygreg/apple-platform-rs/blob/main/apple-bom/src/format.rs), [mac_apt TCC reader](https://github.com/ydkhatri/mac_apt/blob/master/plugins/tcc.py) and [mac_apt XProtect reader](https://github.com/ydkhatri/mac_apt/blob/master/plugins/xprotect.py).

## Terminal and remote access

Run one job per extracted file. Keeping the original paths preserves each account and its Mac.

```powershell
$mac = 'C:\Evidence\Studio-Mac'
.\vamparser.exe macos-access "$mac\Users\dana\.zsh_history" -o history.db
.\vamparser.exe macos-access "$mac\Users\dana\.ssh\authorized_keys" -o keys.db
.\vamparser.exe macos-access "$mac\private\etc\ssh\sshd_config" -o server.db
.\vamparser.exe macos-access "$mac\private\etc\sudoers" -o policy.db
.\vamparser.exe macos-access "$mac\private\var\log\system.log.0.gz" -o log.db
```

- Bash timestamp markers and extended Zsh records provide Unix times. A command without a timestamp stays undated. The `command` column in `macos_access` contains the saved text and can include private arguments. Keep the database with the evidence.
- Terminal session files under `.zsh_sessions` and `.bash_sessions` retain the session identifier. A `.history` snapshot can repeat commands from earlier windows. A `.historynew` file may contain newer entries. A supported `.session` restoration line supplies a saved timestamp. File modification times do not establish session boundaries.
- The parser reads supported public keys and option names from authorized_keys and fingerprints from known_hosts. A hidden name stays hidden. A known host entry can be added without a login. The parser skips private key files, never runs commands and never follows configuration includes.
- SSH server directives, literal shell startup paths and simple sudoers entries describe saved settings. Aliases, exclusions and complex policies require the original file for interpretation. A sudo log records the requested program and target account when available. An accepted request cannot establish a program's exit status.
- For SSH, sudo and Screen Sharing use system.log, numbered gzip rotations or the existing `macos-unified` command. Supported Unified Log messages get a `macos_access` entry linked by `activity_row`. The original message remains available in `macos_activity`. Legacy dates without a year and offset stay local.

References include [mac_apt Terminal sessions](https://github.com/ydkhatri/mac_apt/wiki/TERMSESSIONS), [OpenSSH server configuration](https://man.openbsd.org/sshd_config), [sudoers log entries](https://github.com/sudo-project/sudo/blob/main/docs/sudoers.man.in) and [Screen Sharing authentication](https://www.macforensics.app/en/artifacts/screen-sharing-ard).

## Network and external device records

Keep the directory structure of each extracted Mac. Run one command per source and choose a new output file each time.

```powershell
$mac = 'D:\Evidence\Mac'
.\vamparser.exe macos-network "$mac\Library\Preferences\com.apple.wifi.known-networks.plist" -o wifi.db
.\vamparser.exe macos-network "$mac\Library\Preferences\SystemConfiguration\com.apple.airport.preferences.plist" -o airport.db
.\vamparser.exe macos-network "$mac\Library\Preferences\SystemConfiguration\NetworkInterfaces.plist" -o interfaces.db
.\vamparser.exe macos-network "$mac\private\var\db\dhcpclient\leases\en0-1,02_00_00_00_00_09" -o lease.db
.\vamparser.exe macos-network "$mac\private\var\networkd\db\netusage.sqlite" -o counters.db
.\vamparser.exe macos-network "$mac\hardware.json" -o devices.db
```

- The Wi-Fi reader distinguishes saved entries, discoveries, joins and access point history. Compare SSIDs using the original bytes in `ssid_hex`. A saved entry may have synced from elsewhere.
- Use the actual lease filename. Hardware addresses can change. The reader leaves packet data out of the result. Keep the network usage database with any matching WAL or rollback journal. Older collections may have the database directly under `var/networkd`. A process counter covers a period of time and cannot identify an individual file or destination.
- An existing System Profiler JSON export may contain `SPUSBDataType`, `SPUSBHostDataType` or `SPStorageDataType`. Use the original report with the USB and storage sections together when possible. The parser records mount points and device details as captured. It never opens those paths. JSON files are limited to 64 MiB and property lists to 16 MiB.
- The existing `macos-unified` and `macos-fsevents` commands add a `macos_network` row for supported kernel USB mass storage identifiers, successful Disk Arbitration mounts and unmounts, or mount flags under /Volumes. The `activity_row` column points to the original record. A disk number does not identify a physical device across boots. Redacted messages and other log formats may lack enough detail to classify.

See the mac_apt references for [Wi-Fi fields](https://github.com/ydkhatri/mac_apt/blob/master/plugins/airport_preferences.py), [DHCP and interface records](https://github.com/ydkhatri/mac_apt/blob/master/plugins/networking.py) and [network usage](https://github.com/ydkhatri/mac_apt/blob/master/plugins/netusage.py). The device checks follow [Apple's USB identifier format](https://github.com/opensource-apple/IOUSBFamily/blob/master/IOUSBFamily/Classes/IOUSBInterface.cpp) and [Disk Arbitration mount records](https://eclecticlight.co/2023/03/24/how-does-an-apple-silicon-mac-mount-a-thunderbolt-disk/).

## Recent items, Finder, Trash and Spotlight

Keep user files under their original home directory. Supply one file or Trash directory per job.

```powershell
$homeDir = 'D:\Evidence\Mac\Users\dana'
.\vamparser.exe macos-files "$homeDir\Library\Application Support\com.apple.sharedfilelist\com.apple.LSSharedFileList.RecentDocuments.sfl3" -o recent.db
.\vamparser.exe macos-files "$homeDir\Library\Preferences\com.apple.finder.plist" -o finder.db
.\vamparser.exe macos-files "$homeDir\Library\Application Support\com.apple.spotlight.Shortcuts" -o shortcuts.db
.\vamparser.exe macos-files "$homeDir\.Trash" -o trash.db
.\vamparser.exe macos-files 'D:\Evidence\Mac\.Spotlight-V100\Store-V2\11111111-2222-3333-4444-555555555555\store.db' -o index.db
```

- `macos_files` retains each source path and record locator. Supported shared lists include SFL2, SFL3 and SFL4 archives using the items array. Broken bookmarks keep their available names. List position does not give an open time. Finder and file dialog locations, search terms, older recent items and Spotlight shortcuts come from the corresponding property lists. See mac_apt's [recent items](https://github.com/ydkhatri/mac_apt/blob/master/plugins/recentitems.py) and [Spotlight shortcuts](https://github.com/ydkhatri/mac_apt/blob/master/plugins/spotlightshortcuts.py) for the field names.
- The Trash reader inventories regular files under `.Trash` or a numeric `.Trashes` subfolder. It reads the root [Finder Put Back records](https://docs.rs/atlas-dsstore/latest/atlas_dsstore/) from `.DS_Store`. It retains the recorded parent and name separately. Both are required for a direct original path. Descendants of a recorded folder have an inferred path. A missing file may reflect incomplete collection. No deletion time is inferred.
- The [Spotlight reader](https://docs.rs/sootmark-spotlight/0.1.0/spotlight/) accepts 8tsd stores, including `.store.db`. Keep the matching dbStr map files beside each database. The size limits are 512 MiB per store and 768 MiB including maps. Each item produces one event. Its time source is the latest use when available, followed in order by download, addition, modification, creation or index update. The source row retains the other decoded dates. A store with missing maps can retain IDs and timestamps without resolved paths. Full-text postings, journal replay and carving are outside this reader's scope.
