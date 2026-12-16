# Changelog

## 2026-12-16

- docs: the blocked-prompt spec row states its expected exit next to the command
- docs: first-screen if/then block, control map with OSCAL file, plainer README prose

## Unreleased
- fix: mutant control run gets its own time cap, so a slow machine cannot fail it (2026-12-15)
- docs: plain wording in README (2026-12-14)

## 2026-12-13

- docs: Limitations notes the ts/ port does not yet include the 2026-12-13 decoding rules
- fix: base32 payloads, HTML-comment splits and 2-level nesting (RT-G2, RT-G3) closed; fuzz and fault tests added
- ci: hash-locked test dependencies (--require-hashes) and SHA-pinned actions

## 2026-12-13 | SHA: this commit | feat: regenerate README results from code
- report.py prints the results block; `make regen` rewrites it, `make check` fails on drift.

## 2026-12-13 | SHA: this commit | chore: add make targets and spec
