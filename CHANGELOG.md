# Changelog

All notable changes to the RNP WKD service are recorded in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the service uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Release process, tagging and artifact verification are documented in
[docs/release.md](docs/release.md).

## [Unreleased]

### Added

- Add the tagged release workflow and release policy: version validation,
  source and Worker bundle archives, CycloneDX SBOM, SHA-256 checksums and
  GitHub build-provenance attestations.

## [0.1.0]

### Added

- Initial WKD service implementation: WKD lookup protocol (advanced and
  direct methods), OpenPGP armor and packet validation, v4/v6 fingerprints and
  key IDs, D1-backed storage and migrations, DNS TXT domain verification,
  authenticated publishing API, audit log, health endpoint, portal and
  deployment guide.
