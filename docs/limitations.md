# Operational limitations & release status

The repository preserves the academic script's audit logic and removes private transfer configuration by using the author's sanitised source. It has been syntax checked and the help path has been tested in isolation. The complete audit has **not** been executed or validated against a provisioned Ubuntu 24.04 host/feed environment.

## Safety-critical behaviour

- In normal mode, a matching BADHASH entry can cause the script to copy a system binary into the quarantine directory, then change the original file's ownership to root and permissions to 000. A false positive can disrupt the host. Run only against explicitly authorised disposable lab systems pending review.
- Dry-run suppresses selected live-mode changes, but it still downloads and extracts input archives, writes temporary audit files, reads protected data and attempts local signing. The working path and report filenames are fixed rather than created as uniquely isolated temporary locations.
- Signature verification checks GPG's return status using the configured keyring; the script does not explicitly pin an approved signer fingerprint. Feed authenticity and trusted key setup require separate review.
- A signature and checksum address integrity/authenticity, not confidentiality. Output archives are not encrypted by this script.
- Local logs, keys, quarantine data and report archives may be sensitive. Keep them outside public version control.

## Current implementation details

- The `-A` access-log option is parsed but unused. The `-f` feed URL is operationally required, although the source does not explicitly validate its presence before attempting downloads.
- Several commands do not stop execution on failure; GPG signing and final verification in particular are attempted without an explicit fatal check. A completion record alone is not proof that every check succeeded.
- SSH parsing relies on expected whitespace-delimited log fields; different log layouts can give misleading results. Threat-IP matching uses fixed substrings, and the 48-hour search is based on file modification times, not individual event timestamps.
- Gateway checking tests for at least one matching allowed MAC and depends on available neighbour entries. It is not a comprehensive ARP-spoofing detector.
- SHA-1 matching is used for compatibility with the BADHASH feed; SHA-256 is used for file integrity and checksum reporting.
- The working directory and persistent baselines are external to the repository. Baseline refresh/rotation and deployment scheduling are not implemented here as a complete lifecycle.
- The original academic guide described remote rsync delivery. That environment-specific functionality has been removed; local archives and signature files remain. A legacy host identity read is retained in the source.
- This repository does not contain production feed archives, a public signing key, private baselines, real logs, or the academic PDF.

## Suggested future work

- Add robust input validation and explicit dependency/baseline checks.
- Use unique private working directories and review file/quarantine handling before any live deployment.
- Add a configurable report-only mode and make destructive remediation explicitly opt-in.
- Pin authorised feed-signing identities and fail safely on report-signing errors.
- Add representative, synthetic test fixtures for SSH parsing, port comparisons, UID checks and feed integrity.
- Add configurable transfer only if needed, with credentials stored outside the repository.
