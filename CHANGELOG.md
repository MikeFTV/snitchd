# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-12

### Fixed
- Request offsets (`at_ms`) were computed from an approximate calendar
  (372 * year + 31 * month + day) that ignored the time zone, so captures
  spanning a month change gave wrong offsets (30 April to 1 May gave 6 days
  instead of 1). Timestamps are now parsed with real dates, `Z` and numeric
  UTC offsets are honoured, and a timestamp without zone is read as UTC.
  Invalid timestamps still count as 0.

## [0.1.0] - 2026-12-04

### Added
- Initial release: `snitchd` scans a HAR capture for a canary value sent to
  third-party hosts, in plain, URL-encoded, hashed and base64 forms.

### Fixed
- `vitrine.json`: domain taken from the allowed list, proofs are plain pages.
