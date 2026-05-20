# 🔐 DNS Guardian

> DNSSEC validation, DNS lookup, and continuous monitoring for the modern terminal.

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg?style=flat-square)](https://golang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)
[![Build Status](https://img.shields.io/github/actions/workflow/status/dns-guardian/dns-guardian/test.yml?style=flat-square)](.github/workflows/test.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/dns-guardian/dns-guardian)](https://goreportcard.com/report/github.com/dns-guardian/dns-guardian)

**DNS Guardian** validates DNSSEC signatures, performs DNS lookups, and monitors domain security — all from a single fast binary. No dependencies, no configuration required for basic use.

---

## ✨ Features

- 🔐 **DNSSEC Validation** — Verify domain signatures using the AD (Authentic Data) bit and RRSIG presence
- 🔍 **Multi-Record DNS Lookup** — Query A, AAAA, MX, TXT, CNAME, NS, SOA, CAA, DNSKEY, DS, NSEC, NSEC3 records
- ⏰ **Continuous Watch Mode** — Monitor domains on a configurable interval with live status updates
- 📊 **JSON Export** — Machine-readable output for integration with dashboards and alerting systems
- ⚡ **Fast & Concurrent** — Concurrent validation of multiple domains with timeout control
- 🧩 **Flexible Configuration** — YAML config with domain groups, tags, and descriptions
- 🌐 **Custom Resolvers** — Use any DNS resolver (8.8.8.8, 1.1.1.1, Quad9, etc.)
- 📝 **Verbose Logging** — Detailed debug output for troubleshooting

---

## 🏃 Quick Start

### Installation

**Binary (recommended)**

```bash
# macOS / Linux
curl -sSL https://raw.githubusercontent.com/dns-guardian/dns-guardian/main/install.sh | bash

# Or download from releases
curl -L https://github.com/dns-guardian/dns-guardian/releases/latest/download/dns-guardian_macos_arm64.tar.gz | tar xz
```

**From Source**

```bash
git clone https://github.com/dns-guardian/dns-guardian.git
cd dns-guardian
go build -o bin/dns-guardian ./cmd/dns-guardian
```

**Homebrew**

```bash
brew tap dns-guardian/dns-guardian
brew install dns-guardian
```

### Usage

**Validate DNSSEC for configured domains:**

```bash
dns-guardian check -c config/domains.yaml
```

**Output as JSON (for scripting / CI):**

```bash
dns-guardian check -c config/domains.yaml --json
```

**Look up DNS records for a domain:**

```bash
# A records
dns-guardian resolve github.com

# MX records
dns-guardian resolve -t MX example.com

# DNSKEY records (DNSSEC signing keys)
dns-guardian resolve -t DNSKEY cloudflare.com

# With custom resolver
dns-guardian resolve -r 1.1.1.1:53 -t TXT cloudflare.com
```

**Watch domain DNSSEC status continuously:**

```bash
dns-guardian watch -c config/domains.yaml -i 5m
```

**Quick check a single domain:**

```bash
dns-guardian check -c <(echo 'domains: [{name: github.com}]')
```

---

## ⚙️ Configuration

Create a `config/domains.yaml` file:

```yaml
# Global settings
settings:
  # Custom DNS resolver (ip:port). Leave empty for system default.
  resolver: ""
  # Lookup timeout
  timeout: "5s"
  # Verbose output
  verbose: false

# Domains to monitor
domains:
  - name: github.com
    description: "GitHub code hosting"
    tags: [developer, infrastructure]

  - name: cloudflare.com
    description: "Cloudflare CDN and security"
    tags: [cdn, security]

  - name: mybank.com
    description: "Online banking portal"
    tags: [finance, critical]
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DNS_GUARDIAN_RESOLVER` | Default DNS resolver | System default |

---

## 📋 Command Line Options

### Global Flags

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--config` | `-c` | Path to domains config | `config/domains.yaml` |
| `--json` | `-j` | Output results as JSON | `false` |
| `--help` | `-h` | Show help | - |
| `--version` | | Show version | - |

### `check` Command

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--config` | `-c` | Path to domains config | `config/domains.yaml` |
| `--json` | `-j` | Output results as JSON | `false` |
| `--verbose` | `-v` | Verbose output | `false` |

### `resolve` Command

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--type` | `-t` | DNS record type | `A` |
| `--resolver` | `-r` | Custom DNS resolver (ip:port) | (system default) |

**Supported record types:** `A`, `AAAA`, `MX`, `TXT`, `CNAME`, `NS`, `SOA`, `CAA`, `DNSKEY`, `DS`, `RRSIG`, `NSEC`, `NSEC3`, `ANY`

### `watch` Command

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--config` | `-c` | Path to domains config | `config/domains.yaml` |
| `--interval` | `-i` | Check interval (e.g., `5m`, `1h`) | `5m` |
| `--json` | `-j` | Output results as JSON | `false` |

---

## 📁 Project Structure

```
dns-guardian/
├── cmd/
│   └── dns-guardian/
│       └── main.go          # Entry point, CLI routing
├── internal/
│   ├── config/
│   │   └── config.go        # YAML configuration loading
│   ├── dnssec/
│   │   └── dnssec.go        # DNSSEC record fetching and parsing
│   ├── lookup/
│   │   └── lookup.go        # DNS lookup engine
│   ├── reporter/
│   │   └── reporter.go      # Human-readable and JSON output
│   └── validator/
│       └── validator.go     # DNSSEC validation logic
├── config/
│   └── domains.yaml          # Example configuration
├── docs/
│   └── demo.gif              # Demo screenshot
├── bin/                      # Compiled binaries (gitignored)
├── install.sh                # One-liner install script
├── README.md
├── CHANGELOG.md
├── LICENSE
├── go.mod
└── go.sum
```

---

## 🔬 How DNSSEC Validation Works

DNS Guardian determines DNSSEC security status by:

1. **AD Bit Check** — The resolver sets the Authentic Data (AD) bit if it has validated the signature chain up to the root or a trust anchor.
2. **RRSIG Presence** — If RRSIG (Resource Record Signature) records are present, the zone is signed.
3. **NSEC/NSEC3** — Presence of NSEC or NSEC3 records indicates the zone uses DNSSEC to prove nonexistence of records.

A domain is considered **secure** when either the AD bit is set OR RRSIG records are found in the response.

---

## 📝 CHANGELOG

### v1.0.0 (2026-05-20)

- ✨ Initial release
- 🔐 DNSSEC validation via AD bit and RRSIG detection
- 🔍 DNS lookup for all major record types (A, AAAA, MX, TXT, CNAME, NS, SOA, CAA, DNSKEY, DS, NSEC, NSEC3)
- ⏰ Continuous watch mode with configurable interval
- 📊 Human-readable and JSON output formats
- ⚙️ YAML-based configuration with domain groups and tags
- 🌐 Custom DNS resolver support
- 📝 Verbose logging for debugging

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.