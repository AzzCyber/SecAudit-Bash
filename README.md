<div align="center">
  <img src="assets/secaudit-banner.png" width="100%" alt="SecAudit by AzzCyber — Linux host security audit, Bash, Ubuntu 24.04 LTS"/>

  ![Bash](https://img.shields.io/badge/Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)
  ![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04%20LTS-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
  ![Version](https://img.shields.io/badge/Release-v1.0.0--public-1679DC?style=for-the-badge)
  ![Status](https://img.shields.io/badge/Status-Lab%20project-164E80?style=for-the-badge)
</div>

# SecAudit — Linux Host Security Audit

**SecAudit** is a Bash-based host security auditing utility designed for Ubuntu 24.04 LTS. Developed as an academic cybersecurity project, it automates the collection, analysis and integrity verification of Linux host telemetry to support SOC analysts, incident responders and system administrators.

The project follows the **KISS** principle: use native Linux command-line tooling and modular, readable Bash logic to automate repetitive host auditing tasks.

> **Development and safety notice:** This is a lab/academic project, not a production-hardened security product. Normal mode can copy suspicious files into quarantine and change ownership and permissions of original system files. Test only on a disposable, authorised Ubuntu VM. Dry-run mode still downloads files, writes temporary data and attempts to sign a local report archive. It is not a fully read-only simulation.

## Features

| Section | Audit area | Functionality |
| :--- | :--- | :--- |
| A | Threat intelligence | Download and verify signed threat rule and host verification packages; check known malicious IP and SHA-1 indicators; quarantine matching binaries in normal mode. |
| B | SSH authentication | Analyse failed-password events, invalid usernames and recurring source IPs; report root authorised keys without a forced-command option. |
| C | Network security | Review physical interfaces, established TCP connections, listening TCP/UDP ports, promiscuous interfaces, static neighbours and gateway MAC addresses. |
| D | System security | Inventory SUID/SGID files; compare SHA-256 hashes and ownership against baselines; flag UID anomalies and older temporary files. |
| E | Reporting | Generate checksum manifests, a local GPG-signed archive and a completion record; log start/end and rotation in normal mode. |

## Audit workflow

```mermaid
flowchart TD
    A[Download CTI and host-verification packages] --> B{GPG signatures valid?}
    B -->|No| X[Abort; quarantine packages in normal mode]
    B -->|Yes| C{Host integrity checks pass?}
    C -->|No| Y[Abort audit]
    C -->|Yes| D[Threat indicator matching]
    D --> E[SSH authentication audit]
    E --> F[Network configuration audit]
    F --> G[System security and baseline analysis]
    G --> H[Checksum manifest and local signed archive]
    H --> I[Completion record]
```

## Getting started

The script is included as `secaudit-AzzCyber.sh`. Its documented target is Ubuntu 24.04 LTS with standard Linux tools, Bash, curl, GnuPG and iproute2. It also expects host-specific baseline files, a trusted feed service and GPG keys.

Start by checking the script syntax and CLI help, without performing an audit:

```bash
bash -n secaudit-AzzCyber.sh
bash secaudit-AzzCyber.sh -h
```

For the full installation and feed/baseline prerequisites, see [Installation & configuration](docs/installation.md). For the design and original implementation decisions, see [Architecture](docs/architecture.md).

## Command-line options

| Option | Description |
| :--- | :--- |
| `-h` | Display usage information and exit. |
| `-f URL` | Specify the threat-feed base URL required for an audit. |
| `-d` | Use temporary working state and skip selected normal-mode modifications. |
| `-v` | Print detailed diagnostic messages. |
| `-S PATH` | Override the default SSH authentication log path. |
| `-A PATH` | Parsed access-log override; not consumed by the current script. |

Example invocation for an isolated, correctly configured lab (replace the placeholder URL with your authorised feed service):

```bash
bash secaudit-AzzCyber.sh -d -v -f https://your-authorised-feed.example/feeds
``

Do not run a live audit against a production host without first reviewing [Operational limitations](docs/limitations.md). The isolated environment must still be configured with the intended feed, baselines and GPG keys.

## Outputs

| Output | Location or filename |
| :--- | :--- |
| Working audit files | `/var/run/secdaily` (normal) or `/tmp/secdaily` (dry-run) |
| Persistent audit inputs | `/var/lib/sec-audit` |
| Audit log | `/var/log/secaudit.log` (normal mode) |
| Baseline observations | `sships.today`, `ports.today`, `gateway.today`, `suid.today`, `guid.today` |
| Change flags | `UPDATE`, when one or more checks raise a flag |
| Checksum manifest | `YYYYMMDD-secdaily.sha256` |
| Local report bundle | `/tmp/<host-id>-<date>.tgz` and detached `.sig` |
| Completion record | `COMPLETE` in the working directory |

The public version retains local reporting and detached signatures. **Organisation-specific remote archive transfer has intentionally been removed.**

## Repository structure

```text
.
├── README.md
├── secaudit-AzzCyber.sh
├── sha256sum.txt
├── assets/
│   └── secaudit-banner.png
├── docs/
│   ├── architecture.md
│   ├── installation.md
│   └── limitations.md
└── tests/
    └── smoke.sh
```

## Verification

```bash
sha256sum -c sha256sum.txt
bash tests/smoke.sh
```

The checksum covers the supplied public script in this repository. The smoke test checks Bash syntax and the help output only; it does not run the audit, fetch feeds, touch system binaries or claim runtime security validation.

## Research & responsible use

Developed for **defensive cybersecurity research** and authorised host auditing. Never publish real host logs, operational baselines, private keys, threat-feed credentials, quarantine contents or confidential infrastructure details in a public repository.

---

<div align="center"><sub>Developed by <a href="https://github.com/AzzCyber">AzzCyber</a> · Investigate. Understand. Defend.</sub></div>
