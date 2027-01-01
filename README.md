# Switch Boot Updater

OpenPak's Switch Boot Updater.

| | |
| --- | --- |
| Console | Nintendo Switch |
| Kind | Switch boot2 sysmodule (title `01FE000000000F00`, Atmosphere) |
| Licence | AGPL-3.0-only, see [LICENSE](LICENSE) |

## What it does

- Keeps the OpenPak block of the Atmosphere hosts files (`hosts/default.txt`, `hosts/emummc.txt`) in step with openpak.org.
- Runs one cycle after the network comes up, then every 6 hours of uptime.
- Verifies the ceiling against a pinned Ed25519 key and filters the HTTPS Switch profile through the allowed domain families.
- Refuses a ceiling older than the last accepted one.
- Writes only the marked OpenPak block, never creates the hosts block, and asks dns_mitm to reload.
- Also writes `/atmosphere/config/openpak/ip_redirects.txt` from the signed ceiling's switch `ip_redirects` that name a title (one `<tcp|udp> <title> <from> <to>` line each), for the `bsd:u` MITM in the boot package. The updater and boot package support up to 120 redirects in an 8 KiB rules file. It is written only when its text changes and removed when the ceiling lists none; a game reads it at its next start.
- In v3+, handles on-demand Homebrew Menu (NRO) capability probes and install/uninstall claims handed off by `dns_mitm`, streaming SHA-256-verified files directly into `sdmc:/switch/...` with a 16 KiB buffer and no idle network sessions.
- Refreshes HOME player counts, friend highlights, live events, and update badges about every three minutes. L/B/A marks are on by default and use the public titles catalogue every six hours. The public HOME feed supplies game patch versions. The Switch compares them locally without sending installed titles or versions to OpenPak.
- Combines friend activity across local profiles. Live event notifications are enabled by default and skip events present at the first successful refresh. See [HOME settings and protocol](docs/protocol.md#live-home-features) for controls and limits.

## Build

Needs devkitPro with devkitA64 and libnx:

    export DEVKITPRO=/opt/devkitpro
    make            # produces openpak-fetchd.nsp (ExeFS)
    make test       # host side, no devkitPro

## Testing automatic updates

Run `make test` for the core checks and `./test/boot.sh` for a simulated boot.
The boot test compiles the real entry point against host substitutes for libnx,
using an isolated SD directory and signed test fixtures. It needs a C compiler
with AddressSanitizer and UndefinedBehaviorSanitizer. It never contacts the network.
The simulated stop file ends the loop after its first cycle. To prevent the
first cycle, remove both the automatic and one-shot gates before booting.

With switch-patcher checked out alongside this repository, `make test FETCHD_LIVE=1`
also compares both clients against the live ceiling and profile using read-only requests.

## Docs

- [Protocol](docs/protocol.md)
- [Evidence](docs/evidence.md)
- [Deploy](docs/deploy.md)
- [Notes](docs/notes.md)

## Licence

See [LICENSE](LICENSE).
