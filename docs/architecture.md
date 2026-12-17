# Architecture & design notes

SecAudit was designed as a modular Bash utility for Ubuntu 24.04 LTS, for incident-response investigations and eventual scheduled SOC telemetry collection. Its implementation groups related functions into five sections that can be developed and reviewed independently. The administrative trap and initial log preparation execute before the main audit sections.

## A — Threat intelligence feed verification

- Compute a host identifier using the MD5 digest of the hostname; this is an identifier, not a security authentication mechanism.
- Download `daily-rules.tar.gz` and the host-specific verification archive, each with its detached GPG signature.
- Use GPG to check both signatures before extracting the threat rules; exit with code 3 on verification failure. Normal mode logs an emergency event and moves matching archive and signature files into quarantine.
- Read the host verification archive as a checksum manifest, checking for an expected date and comparing SHA-256 checksums against files in `/var/lib/sec-audit`. Integrity mismatch exits 66. The date check is a warning, not an enforcement gate.
- Extract `THREATIP` and search recently modified log files under `/var/log` using fixed-string grep. The 2,880-minute criterion is file modification time, not an event timestamp filter.
- Extract `BADHASH`, remove comments and whitespace, and compare SHA-1 digests of candidates in standard binary directories with the feed list. Use SHA-256 to name the quarantined copy; normal mode also changes ownership and permissions of the original matching file.

Tools: `curl`, `gpg`, `tar`, `sha256sum`, `sha1sum`, `find`, `grep`, `sed`, `awk`, `stat`.

## B — SSH authentication audit

Copy the selected authentication log into the working directory. Count failed-password entries, identify the ten most frequent invalid usernames, collect repeated-message patterns, and rank source IP addresses. Compare observed top sources to the previous baseline, marking repeated addresses in the report. Inspect root authorised keys for entries without the `command=` option.

Tools: `cat`, `grep`, `awk`, `sort`, `uniq`, `head`, `wc`.

## C — Network security audit

Inspect physical interfaces, established TCP sockets, and listening TCP/UDP ports. Compare listening-port identifiers against the authorised baseline. Identify promiscuous interface flags and permanent neighbour entries. Obtain the default gateway's observed MAC address from the neighbour table and compare it with the gateway allowlist.

Tools: `ip`, `ss`, `awk`, `grep`, `sort`.

## D — System security audit

Use `find / -xdev` to enumerate SUID and SGID files on the root filesystem without crossing filesystem boundaries. Hash each discovered file with SHA-256 and record owner/group; compare with previous inventories to report added, changed or removed records. Identify additional UID-0 accounts, duplicate UIDs and temporary files modified more than 48 hours ago.

Tools: `find`, `sha256sum`, `stat`, `awk`, `grep`, `cut`, `dpkg`.

## E — Administrative reporting

Record start/end events and exit status in normal mode, rotating the current audit log when it exceeds 100 KiB. Generate `UPDATE` change flags for ports, gateway MAC and SUID/SGID inventories. Write a SHA-256 manifest, package working files into a dated host-specific compressed archive, attempt a detached GPG signature and verification, then record completion details. The completion file is generated after packaging.

The public version ends with local archive/report generation. The original environment-specific transfer step has been deliberately removed; no remote report destination is provided.

Tools: `sha256sum`, `tar`, `gpg`, `trap`, `logger`, `date`.

## Design rationale

- **Readability:** clearly separated sections and verbose stage messages help identify progression and errors.
- **Native tooling:** Bash and standard Linux command-line utilities support repetitive host auditing without a separate programming runtime.
- **Baselines:** fixed-string comparisons help recognise new or changed observations, provided baselines are trustworthy and current.
- **Integrity:** detached signatures and checksum manifests provide mechanisms to check data authenticity/integrity when correctly configured. A detached signature is not encryption.
- **Local public release:** remove environment-specific transfer configuration and avoid publishing operational data.
