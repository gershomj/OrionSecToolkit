# OrionSecToolkit

## Run the defensive CLI

From the repository root, run `python main.py` or `python -m orionsec menu`. On systems where
Python is named `python3`, use `python3`; on Windows, `py -3` also works.
Python 3.11 or newer is supported. There are no third-party runtime dependencies.

Every tool has a directly runnable script under `tools/`. The launcher uses
the same implementations rather than maintaining copies. For example:

```sh
python main.py list
python main.py cidr 192.0.2.0/24 --detail
python tools/orion_cidr.py 192.0.2.0/24 --detail
python tools/orion_evidence.py --help
```

The script names are `orion_hash.py`, `orion_cidr.py`, `orion_headers.py`,
`orion_sentinel.py`, `orion_report.py`, `orion_inventory.py`, `orion_recon.py`,
`orion_shield.py`, `orion_logger.py`, `orion_visualizer.py`, and
`orion_evidence.py`. Keep the repository together: these scripts share
argument handling and input helpers. Relative input paths resolve from your
current working directory, not from the script directory.

- `list`: Show commands and platform availability.
- `hash FILE [--expect SHA256]`: Calculate or verify a file checksum.
- `cidr NETWORK [ADDRESS]`: Calculate IPv4 or IPv6 subnet bounds and membership offline.
- `headers FILE`: Flag absent security headers in a saved response header block. This is a checklist, not a security verdict.
- `sentinel FILE`: Tally the `level` field and malformed lines in a JSON Lines export.
- `inventory BEFORE AFTER`: Compare JSON exports keyed by asset ID.
- `recon BASELINE OBSERVED`: Review gaps between the asset register and a saved observation export.
- `report FILE`: Summarize the `severity` field in a JSON array of findings.
- `shield PACKAGES ADVISORIES`: OrionShield, a read-only exact-version comparison of local exports.
- `logger FILE`: OrionLogger, a UTC timeline for incident events supplied as JSON Lines.
- `visualizer FILE`: OrionVisualizer, a graph of explicitly declared links in an asset export.
- `evidence create` / `evidence verify`: Manage hashes for collected evidence. Requires POSIX directory-relative and no-follow file operations.

For scriptable JSON output, run a command directly, e.g.
`python -m orionsec cidr 192.0.2.0/24 192.0.2.5`. The file-analysis commands
read only operator-supplied input. They do not scan hosts, run attacks, or send
data anywhere. The historical roadmap below is not a list of shipped commands.

### Detailed analysis

The picker enables detailed analysis automatically. Scripts can opt in with
`--detail`; running without it preserves the original output and exit codes.

- `hash FILE --detail`: Reports the algorithm and byte count alongside the digest. Optional `--expect SHA256` returns exit code 1 on a mismatch. Hashes stream through a reusable 1 MiB buffer.
- `cidr NETWORK [ADDRESS] --detail`: Shows the prefix, netmask, and conventional host range. Point-to-point and single-address prefixes include all their addresses. The tool uses arithmetic rather than enumerating hosts; it does not account for cloud-provider reservations.
- `headers FILE --detail`: Reviews the first saved HTTP response header block. Counts selected headers and checks `nosniff`; other header values are not validated. Also counts missing `Secure`, `HttpOnly`, and `SameSite` attributes without outputting cookie contents. Treat these as review prompts, not proof of a vulnerability.
- `sentinel FILE --detail`: Streams a UTF-8 JSON Lines export, normalizes `warn`, `err`, and `fatal` in the detail results, and reports the first 20 malformed line numbers without printing log entries. Each line is capped at 1 MiB.
- `inventory BEFORE AFTER --detail`: Reports counts and changed top-level field names for modified assets, not the field values. Input example: `{"asset-1":{"zone":"test"}}`.
- `report FILE --detail`: Counts status and highlights `high` or `critical` findings marked `open` or `in_progress`. Input example: `[{"severity":"high","status":"open"}]`. It summarizes supplied labels rather than assigning severity itself.
- `evidence verify DIRECTORY MANIFEST --detail`: Emits JSON counts and per-file outcomes (`ok`, `changed`, `missing`, or `unreadable or unsafe`). It checks each listed artifact once and does not change the manifest format. Exit code 1 still means one or more artifacts failed verification.

Saved headers and each JSON input for `report` or `inventory` are limited to
16 MiB. These commands do not fetch URLs or contact targets.

### Offline asset reconnaissance

```sh
python -m orionsec recon register.json observed.json --detail
```

Use stable asset IDs shared by the two exports. Each input is a UTF-8 JSON
object of at most 16 MiB. For example, a register entry could be
`{"server-01":{"owner":"infra","approved":true}}` and an observation
`{"server-01":{"ip":"192.0.2.10"}}`. Use already collected asset or DHCP/IPAM
exports; Orion does not discover hosts or look up these addresses.

Reports distinguish unregistered IDs, registered but unobserved IDs, and
observed assets explicitly marked not approved. `--detail` adds missing owners,
unknown approvals, invalid addresses, and IDs sharing a normalized IP address.
Shared addresses and missing observations are prompts for review, not evidence
of intrusion. Results contain asset IDs, not raw IPs or owner values, so use
opaque IDs where possible. Exit 0 means analysis completed; it does not mean
the inventory has no gaps. Exit 2 means input could not be processed.

Design references: [CIS Controls v8.1, Control 1](https://www.cisecurity.org/controls/cis-controls-navigator)
and [NIST CSF 2.0, Asset Management](https://doi.org/10.6028/NIST.CSWP.29).
These references inform the checks; the tool does not certify compliance.

### Operations tools

Each file is limited to 16 MiB. These commands read local files and return JSON.

- **OrionShield:** `python -m orionsec shield packages.json advisories.json --detail`. Package example: `[{"ecosystem":"pypi","name":"demo","version":"1.0"}]`. Advisory example: `[{"ecosystem":"pypi","name":"demo","id":"DEMO-1","versions":["1.0"]}]`. Use the same canonical package naming and versions in both exports. Matches are exact, not version ranges. No system inspection, network requests, or patches. No match does not imply a package is safe.
- **OrionLogger:** `python -m orionsec logger events.jsonl --detail`. Each line is an object such as `{"timestamp":"2025-01-01T04:20:00+01:00","event":"Reviewed audit report"}`. Requires timezone-aware timestamps, sorts them in UTC and reports rejected line numbers. Event labels appear in the output; review them before sharing.
- **OrionVisualizer:** `python -m orionsec visualizer map.json --detail`. Example: `{"edge":{"links":["db"]},"db":{}}`. Emits a deduplicated directed edge list, unresolved references, and a Graphviz DOT string in `detail.dot`. Links come only from the input, not inferred reachability.

## Historical roadmap (not shipped)

A self-developed collection of tools for OSINT, Reconnaissance, Exploitation, Defense, Reporting, Networking, Cryptography and Web Application Exploits. Each tool is aimed to be comprehensive and is being activity developed.

This suite of tools is ideal for penetration testers, ethical hackers, and cybersecurity professionals aiming to secure their networks, identify vulnerabilities, and enhance the overall security posture of their systems.

Below is a breakdown of the tools that will be available in the OrionSecToolkit. All ideas and thoughts on how these tools can be improved are welcome!

> Please use all tools legally in compliance with your local government/organizational regulations and policies.

---

## Orion Evidence

Create a local JSON manifest for incident logs, exported audit reports, or
screenshots you have already collected. The manifest includes the file names,
byte counts, SHA-256 hashes, and creation time. Verification detects changes
or missing files without modifying the originals. No network requests,
artifact contents in the manifest, or external dependencies.

From the repo root on Linux, with Python 3.9 or later:

```sh
python3 -m tools.evidence.cli create ./artifacts ./manifest.json audit.log screenshot.png
python3 -m tools.evidence.cli verify ./artifacts ./manifest.json
python3 -m unittest -v test_evidence
```

Pass file names directly within the evidence directory; nested paths and
symlinked artifacts are not accepted. Creation won't overwrite an existing
manifest. Verification exits `0` if all files match, `1` if any file doesn't
match or can't be read, and `2` on invalid input or an operational error.
Keep the baseline manifest in trusted storage. An unsigned manifest does not
prove who collected the files or protect against replacement of both the
artifacts and the manifest.

## Table of Contents

1. [Reconnaissance Tools](#reconnaissance-tools)
2. [Exploitation Tools](#exploitation-tools)
3. [Post-Exploitation Tools](#post-exploitation-tools)
4. [Web Application Tools](#web-application-tools)
5. [OSINT Tools](#osint-tools)
6. [Cryptography Tools](#cryptography-tools)
7. [Networking Tools](#networking-tools)
8. [Defense Tools](#defense-tools)
9. [Reporting Tools](#reporting-tools)

---

## 1. Reconnaissance Tools

### **OrionMapper**
Discover devices and services on a network by providing detailed host and network information for security assessments.

### **OrionTracker**
Enumerate subdomains, DNS records, and associated metadata for domains to uncover hidden assets and expand attack surfaces.

### **OrionScanner**
Conduct comprehensive port scans to identify open ports and services running on target systems, revealing potential vulnerabilities.

---

## 2. Exploitation Tools

### **OrionInjector**
Automate exploitation of known vulnerabilities, including SQL injections, command injections, and others, for targeted penetration tests.

### **OrionShell**
Generate and manage reverse shell payloads to provide remote access to compromised systems.

### **OrionBurst**
Execute targeted attacks to deliver exploits for penetration testing or simulate threat vectors in a controlled environment.

---

## 3. Post-Exploitation Tools

### **OrionElevate**
Automate privilege escalation techniques to gain higher-level access on compromised machines and elevate the attack.

### **OrionExfil**
Facilitate secure data exfiltration and file transfers from compromised systems to external storage, ensuring safe data retrieval.

### **OrionPivot**
Create tunnels to bypass network segmentation, enabling lateral movement within a target network, aiding in broader penetration.

---

## 4. Web Application Tools

### **OrionFuzzer**
Probe web applications for hidden directories, parameters, and input vulnerabilities to test application resilience.

### **OrionCrack**
Brute-force login credentials or decrypt password hashes for web applications and services to assess authentication strength.

### **OrionSpider**
Crawl websites and applications to identify security vulnerabilities and structural details, enabling deep application analysis.

---

## 5. OSINT Tools

### **OrionIntel**
Aggregate publicly available data on targets, including personal, corporate, and infrastructure information, for intelligence gathering.

### **OrionAggregator**
Collect and analyze social media activity, public profiles, and open data sources to build a comprehensive intelligence profile.

### **OrionLookup**
Track IP addresses, domain names, and email addresses to map digital footprints and associations for threat analysis.

---

## 6. Cryptography Tools

### **OrionCipher**
Encrypt and decrypt data using modern algorithms to ensure secure communication or storage of sensitive information.

### **OrionHash**
Generate and verify cryptographic hashes and keys for authentication and integrity checks in your system.

### **OrionBreaker**
Crack password hashes or weak cryptographic implementations to test security policies and identify vulnerabilities.

---

## 7. Networking Tools

### **OrionSniffer**
Capture and analyze network packets to detect anomalies, sniff traffic, or debug network communications.

### **OrionJammer**
Disrupt wireless communications by jamming Wi-Fi or Bluetooth signals, useful for controlled testing in penetration testing scenarios.

### **OrionCapture**
Monitor and log network traffic to provide insights into network activity, detect potential threats, and analyze security weaknesses.

---

## 8. Defense Tools

### **OrionVault**
Encrypt sensitive files and securely store them to prevent unauthorized access, helping you safeguard important information.

### **OrionSentinel**
Monitor system logs and detect anomalies in real time, assisting in the identification of suspicious activities and threats.

### **OrionShield**
Scan and patch system vulnerabilities automatically, enhancing the security posture of your systems to prevent exploitation.

---

## 9. Reporting Tools

### **OrionReporter**
Generate comprehensive reports on vulnerability scans, system assessments, and test results for documentation and compliance purposes.

### **OrionVisualizer**
Create visual representations of network topology and attack paths to better understand potential risks and design mitigation strategies.

### **OrionLogger**
Log and organize incident details for future analysis, reporting, and compliance, ensuring that all activities are well-documented.

---

## Installation

For the shipped CLI, see [Run the defensive CLI](#run-the-defensive-cli).
