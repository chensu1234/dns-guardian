# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-05-20

### Added

- 🔐 DNSSEC validation via AD (Authentic Data) bit detection and RRSIG presence
- 🔍 Multi-record DNS lookup: A, AAAA, MX, TXT, CNAME, NS, SOA, CAA, DNSKEY, DS, NSEC, NSEC3
- ⏰ Continuous watch mode with configurable interval (e.g., `5m`, `1h`)
- 📊 Dual output formats: human-readable table and JSON
- ⚙️ YAML-based configuration with domain groups, tags, and descriptions
- 🌐 Custom DNS resolver support (specify any `ip:port` resolver)
- 📝 Verbose logging mode for troubleshooting
- 🎨 Colorful terminal output with status indicators
- 📝 Comprehensive README with quick start guide
- 📄 MIT License