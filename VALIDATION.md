# Validation report

## Vamparser 0.23.0 - 2026-12-22

Run `cargo test --test macos_files` to check Trash metadata, nested paths, damaged records, safe file URLs, search text and invalid archives. To run the extra Spotlight test, use the [Plaso fixtures packaged for sootmark-spotlight](https://github.com/Sootmark/spotlight/tree/main/tests/fixtures/plaso). Copy them to a test directory, expand the two gzipped 10.13 files in place and expand `859631-store.db.gz` to `CoreSpotlight/store.db`. Set `VAMPARSER_SPOTLIGHT_FIXTURES` to that directory and run `cargo test --test macos_files -- --ignored`.

The release parser read 1,848 CoreSpotlight items and three items in each of four volume indexes. The LICENSE file had ID 20 in the 10.13 pair and ID 18 in the 12 pair. Removing the maps from the macOS 12 test retained the three IDs with a warning and no paths. The source hashes stayed unchanged.

## Vamparser 0.22.0 - 2026-12-22

Run `cargo test --test macos_network` for generated Wi-Fi records with raw SSIDs, incomplete schemas, committed WAL data, nested USB inventory, missing timestamps and unsuccessful disk operations. The tests compare source bytes, preserve the original WAL and reject an unrelated JSON document. The VampHunt sample also exercises legacy and modern Wi-Fi formats, DHCP, interface matching, route counters and FSEvents. The [System Profiler storage example](https://forum.bigfix.com/t/macos-spsoftwaredatatype-fun-with-json/51411) produced three APFS volume rows. One volume had USB transport and a mount point under /Volumes. The nested [USB inventory example](https://learn.microsoft.com/en-sg/answers/questions/1665974/get-all-drives-in-mac) produced five USB device entries and one mounted FAT16 volume. Neither source changed. Other validation used synthetic files.

## Vamparser 0.21.0 - 2026-12-22

Run `cargo test --test macos_access` for the generated Mac inputs. The tests cover user and root histories, multiline entries, session markers, authorized key fingerprints, hidden host names, conditional server settings, sudo tags, explicit UTC offsets and compressed logs. They compare input bytes before and after each run. The integrated VampHunt sample covers the same services in Unified Log JSON.

## Vamparser 0.20.0 - 2026-12-22

Run `cargo test --test macos_apps`. The tests check both TCC schemas, committed WAL data, unchanged evidence bytes, gzip and bzip2 installer rotations, incomplete dates, damaged receipts, multi-package history, Gatekeeper results and XProtect behavior. The test for an empty rejection record expects zero events.

The Windows release read seven entries and 20 package identifiers from the [Plaso install history sample](https://github.com/log2timeline/plaso/blob/main/tests/parsers/plist_plugins/install_history.py). Its first OS X entry was dated 2013-11-12 02:59:35 UTC. The `python-applications.bom` sample from apple-bom 0.3 produced 37 files and one symbolic link. Neither input changed. The TCC, ExecPolicy and XProtect checks used generated records. More macOS versions may have different database columns or messages.

## Vamparser 0.19.0 - 2026-12-22

Run `cargo test --test browser_recovery` for SQLite commit boundaries, stale WAL frames, an intact and a truncated rollback journal, free space, removal markers, metadata filtering, device identity and synthetic SEGB v1 and v2 streams. The rollback test checks the original files byte for byte and verifies that a rolled back visit appears once.

A second check used a temporary copy of Plaso's Chrome History file. The test removed one visit, added and removed another between commits, then saved a third. Hindsight 2026.11 and Vamparser both returned 69 current visits with the WAL present. Vamparser reported the two earlier visits separately, with their source locators. After a checkpoint and WAL truncation, both readers still returned 69 current visits and Vamparser reported no earlier visits. The input hashes matched before and after each run.

The Safari fixture returned 25 visits and 6 separate removal markers, matching the source tables. Generated Safari and Firefox histories each yielded one earlier visit. A Chromium test recovered one earlier download. Synthetic CFURL, Firefox storage and cookies, Safari binary cookies, Safari sessions and Chromium session commands retained the expected domain and omitted the control string. The 100,000-visit test returned 100,000 current rows with a matching input hash. An additional test made 79 changes to one visit. The parser kept the latest value, the base record and 64 intermediate states, and logged the limit. Native Apple Biome captures still need independent verification.

## Vamparser 0.18.0 - 2026-12-22

Run `cargo test --test macos_web` for committed WAL rows, ordered redirects, missing Safari fields, fractional plist dates, early Chromium timestamps and Firefox destination URIs.

The Windows build was checked against [Plaso's browser and quarantine fixtures](https://github.com/log2timeline/plaso/tree/main/test_data). Safari produced 25 visits and 4 downloads. Chrome produced 69 visits, 2 downloads and 3 search records. Firefox produced 1 visit and 91 bookmarks. The Launch Services database produced 14 quarantine records. Selected UTC times matched the reference tests. The input hashes were unchanged.

[Hindsight 2026.11](https://pypi.org/project/pyhindsight/) and Vamparser produced the same URLs and UTC times for all 69 visits and both downloads from the Chrome fixture. A second test used two synthetic downloads with out-of-order redirect rows. Both readers reported one result per download and the same final URLs. A separate 100,000-visit test checked the number of unique source references, SQLite integrity and the original database hash.

## Vamparser 0.17.1 - 2026-12-22

105 tests passed. One optional test was skipped. Across five native archives the new parser preserved all 10,081 activity rows from the previous release, including their original row IDs. A [Monterey log sample](https://github.com/Sootmark/unifiedlog/tree/94edc049177f433de621d509c54d3e0131ce17a9/tests) produced 1,666 messages. Of these, 35 reported a successful launch and 34 reported a running service in supported domains. Both records may describe the same launch.

The Windows build read the following public test files.

- [Plaso's legacy file](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/test_data/backgrounditems.btm) returned the expected iTunesHelper path.
- [macos-loginitems version 4](https://github.com/puffyCid/macos-loginitems/blob/75658db42a9adab87e9be6ef7d0e30d91d35fa7d/tests/test_data/BackgroundItems-v4.btm) returned the Syncthing app path and two daemon records.
- [BTMParser version 13](https://github.com/hewigovens/BTMParser/blob/14d5a6ed816a11d674d965061e48df12f1d5328a/Tests/BTMParserTests/Resources/BackgroundItems-v13.btm) resolved both 1Password login items. The launcher matched the reference developer, team, type and disposition.
- [Kipimo's synthetic version 16](https://github.com/piedol/kipimo/blob/93003c628e28604a48b8270ee18e8a5ba96ff478/crates/startup/tests/fixtures/btm-v16-synthetic.btm) resolved Sync Launcher inside its parent app and the relative Notes agent plist. Separate tests reject duplicate parents, another user's parent and an encoded parent traversal.

## Vamparser 0.17.0 - 2026-12-22

102 tests passed. One optional test was skipped. New tests cover launchd argument boundaries, a damaged neighboring file, user overrides, aliases, a background task store with several roots, cyclic references and an older login item with a bookmark and parent reference.

The Windows release read the [Plaso login item sample](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/test_data/backgrounditems.btm). It returned one item at `/Applications/iTunes.app/Contents/MacOS/iTunesHelper.app`, matching the [reference test](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/tests/parsers/plist_plugins/macos_background_items.py). Tests for the newer per-user background task store use constructed records.

## Vamparser 0.16.0 - 2026-12-22

98 tests passed. One optional test was skipped. Two new tests exercise matching, unrelated and conflicting clocks, an estimated time, a message split between traces, mismatched boot and process IDs and contradictory message data.

The release parser produced the same 10,081 rows on the five archives below. Each clock-derived time agreed with the reference within one microsecond. Three High Sierra entries still lack their oversize data. The Apple and Mandiant reference outputs both mark these entries as missing. A separate test using only trace headers for timing was off by as much as 109 seconds on the Monterey archive. Header estimates stay separate from UTC.

## Vamparser 0.15.0 - 2026-12-22

96 tests passed. One optional test was skipped. The new tests cover native traces, clock matching, JSON exports, filesystem journal versions, damaged data and recovery of complete records.

The release parser returned 10,081 records across five [Sootmark test collections](https://github.com/Sootmark/unifiedlog/tree/94edc049177f433de621d509c54d3e0131ce17a9/tests). The counts by stream and the combinations of record type, process ID and thread ID matched the Mandiant reference for each collection. The comparison covered 3,210 Big Sur records, 1,642 Big Sur private records, 3,065 High Sierra records, 1,666 Monterey records and 498 Tahoe records. All had UTC. Sorting times within each combination of record type, process ID and thread ID gave a maximum difference of 248 nanoseconds from the reference. Three High Sierra messages had unresolved references. Message text was outside this comparison.

Reading the Big Sur collection as an extracted `var/db` tree returned the same 3,210 dated records. Reading its Special trace alone kept all 1,826 records without a UTC value. Of these, 1,818 had unresolved message references.

The two [Plaso filesystem journals](https://github.com/log2timeline/plaso/blob/main/tests/parsers/fseventsd.py) yielded 12 and 6 records. The path, sequence number and flags matched the record selected by each reference test. Synthetic data covered the additional version 3 field and damaged tails.

## Vamparser 0.14.0 - 2026-12-22

93 tests passed. One optional test was skipped. The Mac tests cover XML and binary property lists, embedded and legacy policy timestamps, damaged policy data, an iOS product, duplicate output paths, incomplete sessions, audit return codes and damaged audit records.

The [Plaso utmpx sample](https://github.com/log2timeline/plaso/blob/main/test_data/utmpx_mac) yielded six records. The console session matched the [reference test](https://github.com/log2timeline/plaso/blob/main/tests/parsers/utmpx.py) for user, terminal, terminal ID, PID and timestamp. A blank remote host remains blank.

The [Apple BSM sample](https://github.com/log2timeline/plaso/blob/main/test_data/apple.bsm) contained 54 records. Five had a supported code. The parser returned three authentication checks, one login window event and one logout. Two authentication checks had a nonzero return status. The fractional field follows the millisecond units in [Apple's audit header writer](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/security/audit/audit_bsm_token.c).

The release executable also handled 51 truncation cases across property lists, session records and audit trails. Failed reads left no output database. Six synthetic SSH records covered 32-bit and 64-bit headers with ordinary, IPv4 and IPv6 subject tokens.

A separate test concatenated the Apple sample 20,000 times. Vamparser read 1,080,000 audit records, saved the expected 100,000 supported records at distinct byte offsets and preserved the input hash. The database passed SQLite integrity checks. Repeated inputs exercise volume and offsets, with the same variety of token layouts as the original sample.

## Vamparser 0.13.1 - 2026-12-22

88 tests passed and one optional test was skipped. The new tests cover truncated Docker exports, invalid time fields, interrupted CRI fragments, conflicting journal IDs, Podman output and Docker local records with independently encoded bytes. They verify that original message text and line references survive recovery. The Docker local test checks a compressed rotation, a damaged footer and an excessive length.

The implementation was compared with the [Dissect Docker parser](https://github.com/fox-it/dissect.target/blob/main/dissect/target/plugins/apps/container/docker.py), [OpenTelemetry container operator](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/pkg/stanza/docs/operators/container.md) and [Kubernetes CRI reader](https://github.com/kubernetes/cri-client/blob/master/pkg/logs/logs.go). The automated tests use local fixtures.

In a separate check, the release executable read both Docker logs from [Dissect's test collection](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/tests/plugins/apps/container/test_docker.py). Both files matched the SHA-256 hashes in their Git LFS pointers. The JSON file produced 97 records and the local file produced 191. The combined count of 288, first and last UTC timestamps, corresponding container IDs, streams and raw message bytes matched the published assertions. No records were skipped.

## Vamparser 0.13.0 - 2026-12-22

82 tests passed and one optional test was skipped. Five new tests use synthetic Docker settings, inspect exports, gzip rotations, CRI fragments, process memberships and startup files. They check mismatched IDs, damaged compression, missing host settings, excluded arguments, full timestamp precision and the distinction between configured and observed modules. The tests run the CLI and read its SQLite output.

## Vamparser 0.12.0 - 2026-12-22

77 tests passed. Nine new integration tests cover both record sizes and byte orders, compressed login failures, session pairing, cleared slots, missing host context and invalid timestamps. Process tests cover saved descriptors shared by several processes, duplicate inode matches and incompatible parent timing. Configuration tests verify that tags carry across sudo command lists and that SSH option values, comments and key material stay out of the result. Inputs were synthetic.

## Vamparser 0.11.0 - 2026-12-21

68 tests passed. Eight new integration tests cover clock and socket checks, including duplicate events, mixed hosts, audit timestamps, timezone changes, both socket byte orders and gzip journal exports. Three UFW records gained UTC timestamps from a complete export. Truncating that export left the clock unknown. Tests used synthetic inputs.

## Vamparser 0.10.0 - 2026-12-21

60 tests passed. The seven new command-line tests exercise transaction boundaries, five package log formats, address decoding, socket states, UFW decisions, local bookmarks, Trash paths and audit outcomes. Broken XML and invalid Trash records leave no output database. A damaged gzip log can be retried without overwriting a completed database. The tests use synthetic data.

## Vamparser 0.9.1 - 2026-12-21

53 tests passed. The release build recovered 23 of 24 entries from the [damaged sample](https://github.com/Sootmark/journal/tree/d0b3bfc8e055d20017fe2f3cd5b06d6db15783cc/tests/fixtures/generated) and 14 of 24 from the truncated one. The recovered sequence numbers, timestamps, boot IDs, hostnames, units, processes, messages and priorities matched the intact samples. Each original byte offset pointed to the expected entry. Breaking only the index in seven intact formats preserved all 168 entries after recovery.

Audit tests joined records across a current file and a compressed rotation, kept different nodes and timestamps separate, and rejected duplicate files and paths outside the selected directory.

## Vamparser 0.9.0 · 2026-12-21

51 tests passed. The journal test uses a synthetic file written by systemd-journal-remote. The audit tests cover interleaved hosts and serials, quoted and hex fields, authentication, access denials, missing records and failed executions.

All 56 one-line samples from [linux-audit-parser 0.3.1](https://crates.io/crates/linux-audit-parser/0.3.1) produced a timestamped event. Unrecognized types such as `UNKNOWN[1334]` kept the original type. This checks record recognition. Field coverage varies by record type.

The Windows release build also read [seven systemd fixtures](https://github.com/Sootmark/journal/tree/d0b3bfc8e055d20017fe2f3cd5b06d6db15783cc/tests/fixtures) covering regular, compact, LZ4, compact LZ4, XZ, Zstandard and unkeyed journals. All 168 entries matched the accompanying journalctl exports for sequence number, both clocks, boot and machine IDs, host, priority, PID, UID, process, unit, transport, executable and message length. Text messages matched byte for byte except for sudo messages, which are deliberately omitted. The online-state copy yielded 24 entries. The damaged and truncated samples returned errors.

## Vamparser 0.8.0 · 2026-12-21

The five new integration tests covered Bash and Zsh dates and continuations, system and per-user cron syntax, service overrides, timer resets and target selection. A generated gzip file yielded 100,000 saved commands. Each command retained its expected line number and timestamp.

The upstream [cleanup service](https://github.com/systemd/systemd/blob/main/units/systemd-tmpfiles-clean.service) produced one start directive. The [cleanup timer](https://github.com/systemd/systemd/blob/main/units/systemd-tmpfiles-clean.timer) produced two schedules. Both referenced the matching service. All three source lines agreed with the text. None acquired an execution time.

## Vamparser 0.7.0 · 2026-12-21

The 38 standard unit tests and five integration tests passed. The Linux tests check account fields, omitted secrets, gzip, legacy local dates, explicit offsets, journal microseconds, invalid addresses, sudo denials, corrupt archives and oversized lines.

The public [Loghub OpenSSH sample](https://github.com/logpai/loghub/blob/master/OpenSSH/OpenSSH_2k.log) contained 2,000 lines. A separate token-based check identified 522 failed SSH authentications and one accepted authentication. All 523 matched the parser on line number, account, address, port, outcome and invalid-user flag. Each date remained local because the source omitted the year and offset. Other SSH messages were outside the selected event types.

The copy used for this check had SHA-256 `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`.

## Vamparser 0.6.0 · 2026-12-21

The 38 unit tests, file history integration test and separate Registry fixture check passed. Clippy passed with warnings treated as errors. The integration test exercises 1,024 and 4,096 byte records, two names, different creation times, one named stream larger than the default stream and a torn sector.

The [public MFT sample](https://github.com/omerbenamram/mft/blob/7ea2dafadcbc474290fef22931cbadfe9a53c991/samples/MFT) had SHA-256 `c78f4968345b70783fbf6573d86c4bf300295ae26ddde4033dd1037b802e13c1`. A separate Python check read the raw attributes, restored the sector endings and compared the dates, names and named stream sizes with SQLite.

| Check | Result |
| --- | ---: |
| File records | 13,068 |
| Standard Information date sets | 13,064 |
| File Name entries and date sets | 18,506 |
| Named data streams | 10 |
| Missing parents | 343 |
| Parent sequence mismatches | 9 |

All compared fields agreed at the stored microsecond precision. Four extension segments stayed separate. The reference check covered the fields above and did not independently verify historical folder paths.

A generated 250,000-entry V2 journal took 2.01 seconds on its own and 2.71 seconds with a small companion MFT. Version 0.5.0 took 2.87 seconds on the journal alone. All three runs produced 250,000 changes. These are single local runs. Memory use for path lookup grows with the number of directory records.

## Vamparser 0.5.0 · 2026-12-21

The 37 standard tests passed, including the synthetic SQLite Search index, clipboard data in a committed write-ahead log, PCA, WER, Registry searches and compatibility flags. The generated hive test ran separately. Clippy passed with warnings treated as errors.

The Windows release executable read three public [Plaso test files](https://github.com/log2timeline/plaso/tree/a70dde825618050f6ce6c646f12fed386a9b4d73/test_data).

| File | Observed results |
| --- | --- |
| SRUDB.dat | 27,618 rows, including 1,840 network usage, 16,183 application usage and 260 connectivity records. App names resolved on 1,710 network rows, up from 542 in 0.4.0. The remaining 130 referenced empty mappings. Network record 3495 identified DiagTrack, SID S-1-5-18 and 2,076 bytes sent. |
| Windows.edb | 322 indexed items and 339 gatherer rows. Of those, 17 had no matching item. The database was marked dirty. The warning about missing ESE log changes is retained in `activity_problems`. |
| ActivitiesCache.db | 33 opens and 79 usage records. This file contained no clipboard history. The clipboard checks used generated data only. |

The [Sysmon sample](https://github.com/omerbenamram/evtx/blob/d878de9c7cf6f8724c5a90784d0b010eb46a3183/samples/mta/sysmon-sample.evtx) matched its [published checksum](https://github.com/omerbenamram/evtx/blob/d878de9c7cf6f8724c5a90784d0b010eb46a3183/samples/mta/SHA256SUMS). All 16 process creation events had an image and account. The other four events kept their original classifications. Tests for Security 4688 and Sysmon clipboard events used generated fields.

These are fixture checks. They do not establish complete coverage of every Windows build. Known size and recovery limits are in [Windows coverage](WINDOWS_COVERAGE.md).

## Vamparser 0.4.0 · 2026-12-21

The 33 standard tests passed. The training hive generator was run separately. Clippy passed with warnings treated as errors. The release parser was checked against three public inputs.

- The [FLARE Windows 7 repository](https://github.com/mandiant/flare-wmi/tree/b0a5a094ff9ca7d7a1c4fc711dc00c74dec4b6b1/python-cim/tests/repos/win7/deleted-instance) produced two filters, two consumers and two bindings. Both bindings resolved to queries and actions. All five files matched the [fixture checksums](https://github.com/Sootmark/wmi/blob/main/tests/fetch-flare.sh).
- The [go-ntfs journal](https://github.com/Sootmark/ntfslog/tree/main/tests/fixtures/go-ntfs) produced 2,112 updates and 17 checkpoints. All 2,127 entries in the [reference output](https://github.com/Sootmark/ntfslog/blob/main/tests/oracle/go-ntfs.tsv) matched by LSN and record type. Updates also matched previous and undo-next LSN, transaction ID, operation codes, target attribute, VCN, MFT number and target offset. Two additional headers with LSNs 1050632 and 1050652 were verified in the original RCRD page at offsets 16448 and 16608. Their remaining fields were not independently checked.
- The [Security log](https://github.com/omerbenamram/evtx/blob/master/samples/security.evtx) retained all 2,261 events. The activity table identified 583 successful logons and 459 special privilege assignments. The sample had no remote interactive logon. Tests with generated records cover that case.

Network profiles, Chromium search terms, Firefox bookmarks and download annotations were checked using generated inputs. These checks cover selected formats and fields.

## Vamparser 0.3.0 · 2026-12-21

All 29 standard tests passed. The separate training data generator was run explicitly. Tests cover ordered history, partial shell paths, control set selection, USB timestamps, Defender metadata, in-memory Registry replay and fallback after a damaged transaction. Clippy passed with warnings treated as errors.

The Windows release build produced the following results. SHA-256 checks before and after parsing matched for all 11 inputs, including six log files. All five output databases passed SQLite integrity checks.

| Public input | Observed results |
| --- | --- |
| [Regipy test hives](https://github.com/mkorman90/regipy/tree/master/regipy_tests/data) · NTUSER.DAT | Applied sequences 566–588. Found 4,695 values and one RecentDocs entry. |
| Regipy · UsrClass.dat | Applied sequences 287–300. Found 12,531 values and 38 ShellBag paths, including 12 partial paths. |
| Regipy · SYSTEM | Applied sequences 2107–2130. Found 78,901 values, 609 service and driver records, 13 USB and USBSTOR instances and 41 device date records. |
| [NTUSER.DAT from Registry.Test](https://github.com/EricZimmerman/Registry/blob/master/Registry.Test/Hives/NTUSER.DAT) | No companion logs supplied. Found 510 RecentDocs, 379 Open/Save, 18 LastVisited, 5 RDP history entries and 6 saved servers. The parser marked 15 file dialog paths as partial. |
| [Defender DetectionHistory sample](https://github.com/jklepsercyber/defender-detectionhistory-parser) | Read version 1.2, detection ID `8CC4BE3D-8D3F-4952-9953-F24EB6638A37`, threat name, tracking start, reported path and 64-character SHA-256. |

For UsrClass.dat and SYSTEM the first available sequence was newer than the hive header sequence. Both jobs reported the gap. The separate NTUSER.DAT job reported that it used the original hive without replay. These counts measure parser output on specific inputs. They do not establish that all historical transactions or individual fields were recovered.

## Vamparser 0.2.0 · 2026-12-21

All 24 local tests passed with `cargo test --locked --offline`. Clippy passed with warnings treated as errors. New checks cover UTF-16 task XML, multiple actions, PSReadLine continuations, browser timestamps, a committed SQLite write-ahead log, UserAssist and BAM/DAM values, USN versions 3 and 4, cross-volume references and both supported Recycle Bin versions.

The browser test compared the database, WAL and shared-memory files byte for byte before and after parsing. These tests use generated data. The Registry tests exercise selected value layouts and do not establish compatibility with every hive version.

For a separate EVTX check, Windows `Get-WinEvent -Oldest` counted 2,261 records in the [public Security log sample](https://github.com/omerbenamram/evtx/blob/master/samples/security.evtx). Its SHA-256 was `5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d`. A directory job with two copies under different host folders retained 2,261 distinct record IDs per path and 4,522 rows in total. Both input hashes remained unchanged and SQLite integrity_check returned ok. This comparison checks counts and attribution by file path.

## Earlier Windows corpus

Validated on 2026-09-02 against a read-only Windows forensic test corpus.
Every generated SQLite database returned `ok` from `PRAGMA integrity_check`.

| Artifact | Parsed rows |
| --- | ---: |
| Prefetch | 182 |
| MFT | 139,561 |
| USN Journal | 381,523 |
| MFT-USN correlation | 381,523 |
| EVTX | 20,321 |
| Registry SYSTEM values | 75,668 |
| Amcache inventory values | 28,491 |
| Shimcache | 246 |
| SRUM (all ESE tables) | 5,229 |
| LNK | 36 |
| Automatic Jump Lists | 33 |
| Custom Jump Lists | 14 |

The USN parser was revalidated after conversion to bounded streaming. It parsed the 39.5 MB `$J` source into the same 381,523 records in approximately 1.7 seconds with a measured peak working set of 9.85 MB.

The corpus contains no Recycle Bin `$I` metadata. Recycle Bin version-2 parsing
and neighboring `$R` content correlation are covered by a deterministic unit
test. That build passed 15 tests covering valid synthetic records,
malformed-input handling, streaming USN boundaries, and MFT/USN correlation.

### Earlier build artifacts

| File | SHA-256 |
| --- | --- |
| `target/release/vamparser.exe` | `F3100ACEABDDF10C5CCADCCF157C2EEF2C872F044DE2D55C9062A4080345B87E` |
