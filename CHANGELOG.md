# Changelog

## v0.2.2 — 2026-12-27

- idle & priority (`source/main.c`, `main.json`, `openpak/prds#790`): replace the 1-second SD-card
  polling loop (which issued 3 `fs_mitm`/SDMMC1 ops/s while idle) with a kernel `SystemEvent` wake
  from `dns_mitm` (`sfdnsres` command `65001`), returning idle SD activity to 1 `stat()`/min (with
  automatic fallback to 2s `stat()`-only polling on older `package3-openpak` builds) and lowering
  `main_thread_priority` from `44` to `58`.

## v0.2.1 — 2026-12-26

- hosts (`source/core.c`): fix glob backtracking in `fd_glob` and `fd_glob_ci` (reset `pattern = w; string = ++s` on mismatch instead of `clibs/wildcardcmp`'s broken subsequence matching), with unit tests in `test/core_test.c` (`openpak/prds#781`).

## v0.2.0 — 2026-12-26

- Protocol v3 (`openpak-fetchd/3`, `openpak/prds#778`): add on-demand Homebrew Menu (NRO) capability probe responder and streaming SHA-256-verified NRO installer/uninstaller (`source/nro.c`, `source/nro.h`).
- Wakes on `/atmosphere/openpak-fetchd/nro.probe` and `/atmosphere/openpak-fetchd/nro.claim` written by `dns_mitm` (zero idle `bsd:u`/`ssl` sessions), streams raw files via a 16 KiB buffer to `sdmc:/switch/...` with strict path validation and atomic `.opktmp` renames, preserves user config files, and records per-title manifests under `/switch/.openpak-store/nro/`.

## v0.1.4 — 2026-12-17

- hosts (`source/core.c`): emit `*.nintendo.net` directly and stop dropping the `nncs2-lp1.n.n.srv.nintendo.net` override now that OpenPak's `ams_mitm` fixes Atmosphère's `dns_mitm` UDP protocol handling (`SOCK_DGRAM` -> `IPPROTO_UDP`) and `%` environment-placeholder expansion. Routes all `*.nintendo.net` and both NAT-check servers directly to OpenPak's `nn-nncs` responders (`145.241.199.19` and `145.241.228.207`), preventing NAT Type F on consoles with 90DNS or router/Pi-hole Nintendo blocklists.

## v0.1.3 — 2026-12-14

- hosts (`source/core.c`): match conflicting foreign hosts lines case-insensitively and neutralize broad wildcards (`*nintendo.*`, `*nintendo.net`, `*nintendowifi.net`, and anything catching `nncs1`/`nncs2`) so legacy hosts files never block NAT-check lookups.

## v0.1.1 — 2026-11-04

- maintenance

## 0.1.0 - 2026-11-04

- First tagged release: boot2 updater keeping the OpenPak hosts block in step with openpak.org.
- Writes the signed ceiling's switch `ip_redirects` that name a title to `/atmosphere/config/openpak/ip_redirects.txt` (read by the `bsd:u` MITM in the boot package, switch-patcher), only when the text changes, removed when the ceiling lists none.
