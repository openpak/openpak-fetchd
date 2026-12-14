# Changelog

## v0.1.3 — 2026-12-14

- hosts (`source/core.c`): match conflicting foreign hosts lines case-insensitively and neutralize broad wildcards (`*nintendo.*`, `*nintendo.net`, `*nintendowifi.net`, and anything catching `nncs1`/`nncs2`) so legacy hosts files never block NAT-check lookups.

## v0.1.1 — 2026-11-04

- maintenance

## 0.1.0 - 2026-11-04

- First tagged release: boot2 updater keeping the OpenPak hosts block in step with openpak.org.
- Writes the signed ceiling's switch `ip_redirects` that name a title to `/atmosphere/config/openpak/ip_redirects.txt` (read by the `bsd:u` MITM in the boot package, switch-patcher), only when the text changes, removed when the ceiling lists none.
