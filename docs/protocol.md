# Protocol: openpak-fetchd

Each cycle (one after the network comes up, then every 6 hours of uptime) it resolves openpak.org,
fetches the signed ceiling and the switch profile over HTTPS, verifies them, builds the hosts block
exactly as `console/openpak-nro` would, rewrites the block, and tells dns_mitm to reload.

## Trust model

- The ceiling and profile are verified against a pinned Ed25519 key compiled in.
- One-way version rule: a version older than the last accepted one is refused.
- It never creates the hosts block: a hosts file without the OpenPak begin marker is left alone
  (that console never chose OpenPak).
- It writes only the marked OpenPak block; damaged markers or an oversize result leave all files alone.

## Homebrew Menu (NRO) installer (v3+)

- While idle between 6-hour hosts cycles, `openpak-fetchd` requests an inter-process kernel
  readable event from `dns_mitm` (`sfdnsres` command `65001`, `AtmosphereGetOpenPakNroWakeEvent`)
  and blocks in `eventWait` (60 s slices, zero idle SD I/O and no idle `bsd:u`/`ssl` sessions).
  On older `package3-openpak` builds that lack command `65001`, it falls back to 2 s `stat()`-only
  checks of `/atmosphere/openpak-fetchd/nro.probe` and `/atmosphere/openpak-fetchd/nro.claim`.
- `dns_mitm` (in `package3-openpak`) writes those 32-hex single-use tokens and signals the wake
  event whenever the Switch eShop probes for v3 capability or queues a Homebrew Menu install/uninstall.
- `openpak-fetchd` connects over TLS (SNI `hac.lp1.savanna.srv.nintendo.net`, using `server.txt`
  or `openpak.org`'s resolved IP under the system OpenPak CA), responds to probes with its
  version (`fetchd_version: 3`, `protocol: 1`) and locally installed receipts under
  `/switch/.openpak-store/nro/*.manifest`, and executes install/uninstall claims by fetching a
  paginated plain-text manifest, validating every destination path client-side (blocking
  `atmosphere/`, `bootloader/`, `sept/`, `emummc/`, `nintendo/`, `hbmenu.nro`, and traversal),
  streaming each file into a `.opktmp` file with a 16 KiB static buffer and incremental SHA-256,
  atomically renaming into place, and preserving user config files flagged `preserve=1`.

## Live HOME features

After the startup delay and first hosts cycle, normal operation refreshes HOME
every 180 seconds while idle, with a 15-second retry after a failed sync.
Stage mode exits before this step.

- Fetch the same public `GET /api/v1/switch/home` for every console. No installed
  title IDs or versions are sent for this check. On failure or invalid JSON,
  use `GET /api/v1/status` for Switch player counts only.
- With update badges enabled, compare each positive unsigned 32-bit `patch_ver`
  against the highest local application or patch version for that title via
  `ns:am2`. Check up to 160 application records and 16 metadata records per match.
  A known installed version below the published version sets the update flag.
  Missing versions, failed lookups and titles outside the public feed receive
  no retail update flag. Ignore server-supplied `update` flags. The separate
  `ver` field carries a packed homebrew version for the HOME consumer.
- With `supported_marks=1` (the default), stream `GET /api/v1/titles` and match Switch
  `title_ids` locally. Cache the last complete list in memory for six hours and
  retry failed downloads after 15 minutes. Bottom left shows L for Live (bit 3),
  B for Beta (bit 4) or A for Alpha (bit 5), even with zero players. Unknown
  stages stay blank. The purple E at top right is independent of these marks.
- With friends enabled, combine presence across local profiles via `acc:u1`
  and `friend:v` (20105, falling back to 20108), up to 64 friends per profile.
- Send up to 256 records to `ams_mitm` via `sfdnsres` command 65002. The first
  has title ID zero and carries the feature mask in the player field. Up to
  255 titles follow. Each 16-byte record contains a u64 title ID, u32 player
  count, u8 friend count, u8 flags (live event, update, supported) and u16
  packed version. Global mask bit 1 is reserved. Legacy `title_banner` settings are ignored. An IPC failure is logged and the service continues.
- Remember up to 16 live event IDs in memory. Seed silently on the first
  successful sync, then send native notifications for newly seen events
  through `ovln:snd` (tag 10001) when enabled.

The service reads `/atmosphere/config/openpak/home_settings.ini` at each sync.
Defaults are `badges=1`, `friends=1`, `event_tags=1`,
`update_badges=1`, `supported_marks=1` and `toasts=1`. Set `supported_marks=0` to hide the status
letters and skip the catalogue download. Set `update_badges=0`
to skip local version checks. Disabling all six sends a configuration-only
record without fetching the feed. The file `/atmosphere/openpak-fetchd.nobadges`
overrides these settings and skips both the HOME fetch and command 65002.
