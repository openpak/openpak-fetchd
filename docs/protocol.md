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
