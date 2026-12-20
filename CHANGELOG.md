# Changelog

All notable changes to h4k are recorded here. The feature inventory remains
in `RELEASE_NOTES.md`; this file tracks user-visible corrections.

## Unreleased

### Fixed

- `POST /api/engagement/parse-scope` validates and normalises scope tokens.
  Each token is parsed with `ipaddress.ip_network(..., strict=False)`. Bare
  IPv4 addresses become `/32` and bare IPv6 addresses become `/128`. Host
  bits inside a prefix are masked, and duplicate networks are removed in
  first-seen order. Invalid entries such as `nope` or a malformed CIDR
  return HTTP 400 and are not stored. Empty or whitespace-only input returns
  an empty list. The handler does not write the engagement store, use the
  network, or read the clock.
