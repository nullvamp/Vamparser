# Linux evidence in Vamparser 0.13.1

Run the Windows executable against extracted files. Use a new database for each input.

## Containers and startup files

```powershell
.\vamparser.exe linux-container 'D:\Evidence\Host1\docker-inspect.json' -o containers.db
.\vamparser.exe linux-container-log 'D:\Evidence\Host1\var\log\pods\lab_ui_ab12\frontend\0.log' -o frontend.db
.\vamparser.exe linux-persistence 'D:\Evidence\Host1\etc\ld.so.preload' -o preload.db
.\vamparser.exe linux-persistence 'D:\Evidence\Host1\proc\modules' -o loaded.db
```

- Preserve `var/lib/docker/containers/<full ID>/`. Parse `config.v2.json` and `hostconfig.json` separately, or save a [Docker inspect](https://docs.docker.com/reference/api/engine/version/v1.47/) object or array as `docker-inspect.json`. For matching with captured processes, put the export in the host root. The JSON limit is 32 MiB. The parser reads selected settings and bind paths. It omits environment lists, command arguments and labels. Missing host settings stay unknown.
- Use `linux-container-log` on [Docker JSON logs](https://docs.docker.com/engine/logging/drivers/json-file/) named `<full ID>-json.log` or [Kubernetes logs](https://kubernetes.io/docs/concepts/cluster-administration/logging/) kept under `var/log/pods/<namespace>_<pod>_<uid>/<container>/` or `var/log/containers/<pod>_<namespace>_<container>-<full ID>.log`. Supply regular files, including numbered or dated rotations. Preserve the original hierarchy. A pod UID alone cannot identify a particular container instance.
- The reader preserves each [CRI record](https://github.com/kubernetes/design-proposals-archive/blob/main/node/kubelet-cri-logging.md), including its P or F marker, original time, stream, message and line number. Messages may contain private data. Damaged gzip streams fail the job. Malformed text records are counted and skipped. A file without a valid record fails. The limits are 1 MiB per line and 4 GiB expanded.
- Include [proc/PID/cgroup](https://man7.org/linux/man-pages/man5/proc_pid_cgroup.5.html) alongside a valid process snapshot. Supported paths include `/docker/<id>` and systemd scope names starting with `docker-`, `cri-containerd-`, `crio-` or `libpod-`. Conflicting or abbreviated IDs cannot establish membership. The parser never queries a running container.
- Use `linux-persistence` for [ld.so.preload](https://man7.org/linux/man-pages/man8/ld.so.8.html), [desktop autostart](https://specifications.freedesktop.org/autostart/latest/) entries, `etc/modules`, `modules-load.d/*.conf` and saved [proc/modules](https://man7.org/linux/man-pages/man5/proc_modules.5.html). The desktop reader extracts a literal program and retains conditions. It does not evaluate commands or resolve desktop overrides. Static module lists and the observed module state have different record types.

### Recovery and cross-checks in 0.13.1

- Docker inspect arrays keep the original object numbers. An incomplete object can provide a name, image or settings even when the state is unavailable. Unreadable elements are counted. If the JSON syntax breaks, parsing stops after the last intact object. IDs that contradict the parent directory are rejected. A missing ID in a standalone inspect export remains unknown.
- The [Docker local driver](https://github.com/moby/moby/blob/master/daemon/logger/local/local.go) reader checks both lengths around each protocol buffer. Use `linux-container-log` on `<full ID>/local-logs/container.log` or a rotation. The source includes the frame number, offset in the expanded file and original nanoseconds. Frames are limited to 1 MiB. A broken boundary in a plain file ends recovery. A damaged compressed stream fails the job. Binary payloads without usable UTF-8 are skipped.
- Read [Podman k8s-file](https://github.com/containers/conmon/blob/main/src/ctr_logging.c) logs under `overlay-containers/<id>/userdata/ctr.log` or `vfs-containers/<id>/userdata/ctr.log`. Containerd and CRI-O output in the Kubernetes CRI format uses the pod or container file paths above.
- The original CRI lines stay in place. When a final line follows partial lines, the final row also stores the assembled text and the exact contributing line numbers. Joining is limited to one file, one stream, 256 records and 1 MiB. A malformed line, missing time, reversed clock or exceeded limit interrupts the chain. An incomplete tail stays partial. Docker local partial metadata is preserved separately.
- A readable message with an invalid or missing time stays undated. Check `linux_log_recovery` for counts and `linux_container_recovery` for incomplete metadata, skipped objects and damaged export tails. `linux_log_signature` holds a comparison digest only for Kubernetes files with at least two valid dated lines and no unmatched partial records.
- The native journal reader and the `linux-auth` journalctl JSON reader preserve [structured container fields](https://docs.docker.com/engine/logging/drivers/journald/) in `linux_journal_containers`. The full ID is required. When present the 12-character ID must agree. Free text never supplies an ID.

## System and activity records

```powershell
.\vamparser.exe linux-system 'D:\Evidence\etc\passwd' -o accounts.db
.\vamparser.exe linux-auth 'D:\Evidence\var\log\auth.log.2.gz' -o auth-2.db
.\vamparser.exe linux-auth 'D:\Evidence\journal.jsonl' -o journal.db
.\vamparser.exe linux-journal 'D:\Evidence\system.journal' -o system-journal.db
.\vamparser.exe linux-audit 'D:\Evidence\var\log\audit\audit.log' --rotation 'D:\Evidence\var\log\audit\audit.log.1.gz' -o audit.db
.\vamparser.exe linux-history 'D:\Evidence\home\mira\.bash_history' -o history.db
.\vamparser.exe linux-cron 'D:\Evidence\etc\crontab' -o cron.db
.\vamparser.exe linux-cron 'D:\Evidence\exports\mira' --user mira -o mira.db
.\vamparser.exe linux-unit 'D:\Evidence\etc\systemd\system\review.timer' -o timer.db
```

## Check a host before parsing

Keep the original directory structure under a separate folder for each host. The first command prints JSON. The second uses the same checks to recover supported times. Use `--linux-root` with `linux-auth`, `linux-packages`, `linux-network`, `linux-files`, `linux-sessions` or `linux-processes`.

```powershell
.\vamparser.exe linux-context 'D:\Evidence\Host1'
.\vamparser.exe linux-auth 'D:\Evidence\Host1\var\log\auth.log' --linux-root 'D:\Evidence\Host1' -o host1-auth.db
.\vamparser.exe linux-network 'D:\Evidence\Host1\proc\net\tcp' --linux-root 'D:\Evidence\Host1' -o host1-tcp.db
```

- The clock check compares [localtime](https://man7.org/linux/man-pages/man5/localtime.5.html) and `etc/timezone` with timestamped records. It matches SSH and firewall events to [journal entries](https://man7.org/linux/man-pages/man7/systemd.journal-fields.7.html) and checks audit identifiers against dated messages. Repeated copies of a log entry cannot establish a match series.
- A missing year requires a unique dated match within a series of at least three distinct times on one host and day. An inferred numeric offset is valid only within the matching interval. A configured timezone can convert a full local date using historical rules. Ambiguous and nonexistent local times stay unresolved. The source timestamp and `time_basis` are available for inspection.
- The byte order check uses CPU information and [ELF headers](https://man7.org/linux/man-pages/man5/elf.5.html) together with saved addresses, network settings and firewall records. It compares both IPv4 and IPv6 readings. For a detached socket file with independently known byte order, pass `--byte-order little` or `--byte-order big` to `linux-network`.
- Each check returns Confirmed, Inferred, Conflicting or Unknown. Only the first two can fill missing values. Explicit timestamps retain priority. Incomplete reads and size limits can prevent a result, including a native journal over 256 MiB or a log over 500,000 rows. The check also limits comparisons to 30,000 distinct event keys and 16,384 address entries per set. These limits affect inference only. The original evidence stays untouched.

## Sessions, processes and access settings

```powershell
.\vamparser.exe linux-sessions 'D:\Evidence\Host1\var\log\wtmp' --linux-root 'D:\Evidence\Host1' -o sessions.db
.\vamparser.exe linux-sessions 'D:\Evidence\Host1\var\log\lastlog' --linux-root 'D:\Evidence\Host1' -o last-login.db
.\vamparser.exe linux-processes 'D:\Evidence\Host1\proc' --linux-root 'D:\Evidence\Host1' -o processes.db
.\vamparser.exe linux-access 'D:\Evidence\Host1\home\mira\.ssh\authorized_keys' -o keys.db
.\vamparser.exe linux-access 'D:\Evidence\Host1\etc\sudoers' -o sudo.db
.\vamparser.exe linux-access 'D:\Evidence\Host1\home\mira\.bashrc' -o startup.db
```

### Login records

The reader supports little- and big-endian glibc [utmp and wtmp](https://man7.org/linux/man-pages/man5/utmp.5.html) records of 384 and 400 bytes, btmp failures and [lastlog](https://man7.org/linux/man-pages/man8/lastlog.8.html) records of 292 and 296 bytes. The UID comes from the lastlog slot number. Empty slots are skipped. These are legacy binary layouts. SQLite wtmpdb and lastlog2 are outside this reader.

Use `--time-bits 32` or `--time-bits 64` to specify a known timestamp width. Use `--byte-order little` or `--byte-order big` only with independent evidence. The host checks can compare consistent uncompressed login records up to 64 MiB with CPU, ELF and address evidence. If lastlog byte order remains ambiguous, the reader retains the slot data without assigning a time. Malformed or truncated files can fail the job. The expanded size limit is 4 GiB.

`linux_sessions` stores byte offsets in the expanded file. Matching wtmp login and logout records must have the same terminal and PID, compatible fields and ordered times within one file. A boot, shutdown or clock reset clears the pairing history. The logout row preserves its original fields separately from the matched login details. A session snapshot describes the saved file at collection time.

### Processes and network sockets

Keep a separate `proc` directory for each collection. The reader accepts [status](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) and [stat](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) under numeric PID directories. In `linux_processes`, recorded start ticks are relative to boot. The parser leaves wall-clock times empty. If both files exist, their PID, name and available parent IDs must agree.

Save link targets as plain text in `proc/PID/exe` and `proc/PID/fd/NUMBER`. The parser never follows filesystem links. A saved [socket descriptor](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html) must match exactly one nonzero inode in the same snapshot's `net/tcp`, `tcp6`, `udp` or `udp6` tables. Each matching descriptor has a separate `linux_sockets` row. A socket can be shared across processes. Missing descriptors, network namespaces and changes during collection can limit or distort attribution. The reader skips command lines and environment variables.

### SSH keys, sudoers and shell startup

- [Authorized keys](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT) produce SHA-256 fingerprints of the decoded public key and option names. The reader checks the structure of common OpenSSH RSA, DSS, Ed25519, ECDSA and security key records. It skips certificates and omits key blobs, comments and option values. The profile name comes from the path.
- [Sudoers](https://man7.org/linux/man-pages/man5/sudoers.5.html) supports a single principal and host per line, simple run-as specifications and literal command lists including PASSWD and NOPASSWD changes. Negated, continued or complex entries can be skipped. Aliases and included files are never expanded. A row describes a declaration. Verify effective privileges against the complete configuration.
- [Shell startup](https://man7.org/linux/man-pages/man1/bash.1.html) records direct absolute program paths and files referenced by `source` or `.` in selected profile, Bash and Zsh files. Variables, control flow and embedded shell text are not evaluated. A reference alone cannot establish that a program ran.

## Package changes

```powershell
.\vamparser.exe linux-packages 'D:\Evidence\var\log\apt\history.log.1.gz' -o apt.db
.\vamparser.exe linux-network 'D:\Evidence\proc\net\tcp6' -o tcp6.db
.\vamparser.exe linux-files 'D:\Evidence\home\mira\.local\share\recently-used.xbel' -o recent.db
```

Use the original filenames. The three commands publish a new database only after parsing succeeds. Plain or gzip package and firewall logs use the same size limits as authentication logs. Each table records the source path and line number. When the timestamp lacks a year or UTC offset, review the original time.

`linux_packages` reads selected English records in [dpkg.log](https://man7.org/linux/man-pages/man1/dpkg.1.html), APT history.log, dnf.rpm.log, yum.log and pacman.log. It stores package, architecture and available versions. APT records share the start line of their transaction. Check for an error or missing end marker. APT command lines are omitted. Logs can overlap, and historical changes alone cannot establish which packages are installed today.

## Network records

`linux_network` separates [host aliases](https://man7.org/linux/man-pages/man5/hosts.5.html), [DNS configuration](https://man7.org/linux/man-pages/man5/resolv.conf.5.html), [UFW](https://wiki.ubuntu.com/UFW) kernel log decisions and [socket snapshots](https://docs.kernel.org/networking/proc_net_tcp.html). For UFW, source and destination follow the packet. For tcp, tcp6, udp and udp6, they mean local and peer. The parser saves the raw values and both byte orders in `address_interpretations`. If the order is unresolved, addresses that depend on it stay null. A listener has no known start time. Use the inode and a matching process snapshot to investigate ownership. A firewall decision alone cannot establish a completed connection.

## Desktop files and audit paths

`linux_files` accepts local file URIs in a [GTK recent-file list](https://docs.gtk.org/glib/struct.BookmarkFile.html) up to 32 MiB and individual [Trash metadata files](https://specifications.freedesktop.org/trash/latest/) up to 1 MiB. Decoded paths are never opened. Relative paths stay relative. A profile is inferred from the home directory when available. The first listed application is retained without its command. Added and modified times describe the bookmark. Only an explicit visit time can date a recent-file event. A Trash record describes a move to Trash and can survive restoration.

For a successful audit system call, a named CREATE or DELETE path yields `audit_path_create` or `audit_path_delete`. A group with both roles yields `audit_path_change`. The first affected path is displayed. Inspect all PATH records for additional names. Execution events and access denials keep their own classifications.

## Systemd journals and Linux audit logs

`linux-journal` reads a single [binary journal](https://systemd.io/JOURNAL_FILE_FORMAT/) using [sdjournal](JOURNAL-LICENSES.txt). Allow enough temporary space for one copy of that file. The reader supports regular and compact journals with LZ4, XZ or Zstandard compression. If the index fails, the file is cut short or the entry count disagrees with the header, the parser tries to rebuild the index on the temporary copy. Recovery requires a recognizable journal header and complete entry objects with readable fields. The parser does not verify journal seals or reconstruct missing bytes.

Recovered rows have `recovered=1` and the original byte offset in `source_offset`. Use the offset and sequence number to check the source. The entry number is relative to the rebuilt index. The `journal_recovery` table records the reason, header count and actual count. Even if these counts agree, review the source for omissions. If recovery finds no readable entries the job fails.

Each `linux_journal` row has a one-based entry number, sequence number, boot ID, original clock values and UTC time. Use the sequence number and boot ID to locate the original entry. The row keeps selected fields and the first readable text message. Sudo messages and binary message contents are omitted. For those entries check the byte count and original file.

`linux-audit` groups [audit records](https://man7.org/linux/man-pages/man8/ausearch.8.html) by node, original timestamp and serial across the supplied files. Repeat `--rotation` for additional numbered, dated or compressed rotations from the same host and directory. A single file argument still reads only that file. Each `linux_audit` row includes the record types, first and last lines and selected fields with their exact source line numbers in `records`. Other events can occur between those lines. Arguments and process titles are omitted. The audit login UID and current UID stay separate.

Execution requires an EXECVE record and a SYSCALL record with an explicit outcome. Missing or conflicting system call records leave the outcome unknown. Each entry in `records` identifies its file and local line number. Use `spans_files` to find joined events and `linux_audit_files` to check all inputs. For records without a node, keep logs from different hosts in separate directories. A group exceeding 4,096 records or 8 MiB of selected fields stops the job.

## Saved commands and schedules

The three activity readers write `linux_activity`. Source line numbers start at one. Preserve the original files. The database can contain full commands and sensitive arguments. The parser reads text and never launches the programs mentioned in a collection.

- [Bash history](https://man7.org/linux/man-pages/man1/bash.1.html) uses numeric timestamp markers to separate entries. [Zsh extended history](https://zsh.sourceforge.io/Doc/Release/Options.html#History) supplies an epoch and a duration. Undated commands remain undated. The reader recognizes trailing backslash continuations. Plain history can lose multiline boundaries. A profile name comes from the home directory path. A saved command cannot establish who typed it or whether it succeeded.
- [Cron](https://manpages.debian.org/bookworm/cron/crontab.5.en.html) accepts five standard fields and common shortcuts including `@reboot`. System entries include the account. User entries take it from the spool filename or `--user`. Use that option on detached user files. Comment and environment lines are skipped. Data after the first unescaped percent is excluded. Schedules remain expressions without invented execution dates.
- [Systemd services](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) retain supported Exec directives and an explicit User when present. [Timers](https://man7.org/linux/man-pages/man5/systemd.timer.5.html) retain schedules and explicit or default targets. Each file is parsed independently. Empty assignments reset earlier entries in that file. Drop-ins stay separate. Review the full set together before deciding which configuration applied.
- Program matching uses a literal first word. It does not expand variables or follow shell wrappers. Check the journal and audit logs separately for runtime activity.

## Host and accounts

The `linux_system` table records the source path, line and type. The [release file](https://man7.org/linux/man-pages/man5/os-release.5.html) contributes its distribution ID, name and version when present. Its line points to the ID. The hostname file supplies a separate observation. Keep hosts in separate directories.

The [account file](https://man7.org/linux/man-pages/man5/passwd.5.html) supplies login name, UID, primary GID, home and shell. The [group file](https://man7.org/linux/man-pages/man5/group.5.html) supplies group name, GID and explicit members. A user can have a primary group without appearing on that group's member list. Password fields, personal comments and shadow files are excluded. A listed account may be disabled.

## Authentication

The `linux_auth` table contains selected OpenSSH accepted and failed decisions and selected [sudo command decisions](https://man7.org/linux/man-pages/man5/sudoers.5.html). Rows retain the input line number, process, account, original time and available host, PID, address, port, method, target user and program. Command arguments are omitted. A decision alone cannot confirm that a session opened or a command finished.

- Text logs use a traditional syslog prefix or a timestamp with a UTC offset, then hostname and process. The parser recognizes standard English OpenSSH and sudo messages. [Traditional syslog](https://www.rfc-editor.org/rfc/rfc3164.html#section-4.1.2) lacks a year and offset. Its UTC field stays empty without a supported dated match.
- For [journal exports](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html), use one JSON object per line. The parser reads `__REALTIME_TIMESTAMP` as microseconds and prefers `_COMM` over `SYSLOG_IDENTIFIER`. Multiline JSON and array-valued messages are unsupported. Use `linux-journal` for binary files.
- Plain and gzip logs are read in chunks. A line over 1 MiB, a damaged gzip stream or more than 4 GiB of expanded input aborts the job. System files have a 64 MiB input limit. Skipped unrelated or malformed lines are counted. A log with no supported decisions can yield zero events.
- Preserve the original files for review. Source line numbers count from one in the decompressed text. A log can record a remote system's messages. A hostname alone does not prove where a file was collected.
