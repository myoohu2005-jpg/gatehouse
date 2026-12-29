# Sentinel SOC Lab: detections as code with AI-assisted triage

A Microsoft Sentinel lab in Azure (Australia East). A Windows VM is attacked with scripted
MITRE ATT&CK techniques, fourteen KQL analytics rules kept in Git catch them, and a local LLM
drafts the first triage note for each incident. A human analyst accepts, edits or rejects every
draft before anything is written back to Sentinel.

The lab is hardened as well: no inbound ports are open, the attack scripts only run on the lab VM,
and every log, alert and AI decision is kept in locked, versioned storage. See [SECURITY.md](SECURITY.md).

The lab also covers two Australian reporting duties: the 30-day assessment window under the
Notifiable Data Breaches scheme, and the 72-hour ransomware payment report under the
Cyber Security Act 2024.

## Architecture

```
  Laptop                                Azure (australiaeast)
 +-----------------------+            +----------------------------------------------+
 | Git repo              |  deploy    |  Log Analytics workspace + Sentinel  [locked] |
 |  detections/*.yaml ---+----------->|   14 scheduled analytics rules               |
 |  (GitHub Actions CI)  |            |   90-day retention, activity log, parser     |
 |                       |            |     ^          |             |               |
 | triage (python -m)    |  REST API  |     |          | incidents   | export        |
 |  Ollama (local LLM) <-+------------+-----+----------+             v               |
 |  analyst approves     |  comments  |     |               Storage archive [locked] |
 |  audit log            |            |     | AMA + DCR     versioned, soft delete   |
 |                       | run-command|  Windows Server VM (no inbound ports)        |
 |  push_simulations  ---+----------->|   Sysmon, Security, PowerShell, Defender logs|
 +-----------------------+            |   simulations/*.ps1 (lab-VM guard)           |
                                      +----------------------------------------------+
```

## What is in the repo

| Folder | Contents |
|---|---|
| `infra/` | Terraform: workspace, Sentinel, hardened VM, data collection, log archive, delete locks, budget alert |
| `parsers/` | `SysmonEvent` KQL function that turns raw Sysmon XML into columns |
| `detections/` | 14 rules as YAML: query, ATT&CK mapping, entities, false positives, test script |
| `simulations/` | One PowerShell script per technique, with cleanup, plus `run-all.ps1` |
| `tools/` | Rule validator, Sentinel deployer, detection scorer, Navigator layer, script push, evidence export |
| `triage/` | AI triage CLI: enrichment, PowerShell decoding, LLM draft, analyst review, AU clocks |
| `tests/` | Unit tests run in CI |
| `investigations/` | Written investigations (timeline, verdict, escalation reasoning) |
| `results/` | Measured results: detection scores, triage log, Navigator layer |

## Detection coverage

| Rule | Technique | What it catches | Data source |
|---|---|---|---|
| SOC-001 | T1053.005 | Scheduled task created from the command line | Sysmon 1 |
| SOC-002 | T1547.001 | Registry Run key persistence | Sysmon 13 |
| SOC-003 | T1136.001 | Local account created | Security 4720 |
| SOC-004 | T1003.001 | LSASS dump command or suspicious LSASS access | Sysmon 1, 10 |
| SOC-005 | T1059.001 | PowerShell with an encoded command | Sysmon 1 |
| SOC-006 | T1218.005 | mshta running inline script or remote content | Sysmon 1 |
| SOC-007 | T1082 and others | Burst of 4+ discovery tools in 10 minutes | Sysmon 1 |
| SOC-008 | T1070.001 | Event log cleared | Security 1102, Sysmon 1 |
| SOC-009 | T1562.001 | Defender protection turned off or excluded | Sysmon 1, 13 |
| SOC-010 | T1105 | Download with certutil, bitsadmin or PowerShell | Sysmon 1 |
| SOC-011 | T1490 | Shadow copies deleted, boot recovery off | Sysmon 1 |
| SOC-012 | T1110.001 | 10+ failed logons from one source | Security 4625 |
| SOC-013 | T1110.001, T1078 | Successful logon after 5+ failures | Security 4625, 4624 |
| SOC-014 | T1562.008 | Deleting (or trying to delete) rules, logs, locks or the archive in Azure | Azure activity log |

Every rule lists its known false positives and the script that proves it works. CI fails if a
rule is missing a field, uses an unknown tactic, maps an entity to a column the query does not
return, or points at a test script that does not exist.

## Results

Fill this in from your own runs. Do not copy numbers from anywhere else.

| Measure | Result |
|---|---|
| Techniques detected | [ ] / 14 |
| Median minutes from attack to alert | [ ] |
| Alerts outside any simulation over [N] days of normal use | [ ] |
| AI drafts accepted unchanged | [ ] % |
| AI verdict matched analyst verdict | [ ] % |

- `python tools/score_detections.py` produces the first three rows.
- `python -m triage --report` produces the last two.
- ATT&CK coverage: `results/attack_navigator_layer.json` (open it in the ATT&CK Navigator).

### Rules that failed first

Write up at least one rule that missed on the first run, why, and what you changed.
This is the part reviewers read most closely.

### Where the AI got it wrong

List the incidents where the model's verdict differed from yours, from `python -m triage --report`.

## AI triage design

- The model drafts; a person decides. Nothing is closed or changed automatically. A comment is
  posted to the incident only after the analyst accepts or edits the draft, and it says that an LLM
  drafted it.
- Log data is attacker-controlled. Command lines and file names can carry text aimed at the model,
  so incident data is wrapped in `<incident_data>` tags and the system prompt tells the model to treat
  it as data. Sample 01 contains a real injection attempt inside an encoded PowerShell command to show this.
- Output must be JSON with fixed fields and a verdict from a fixed list. Anything else is rejected
  and the analyst triages by hand.
- The model runs locally in Ollama, so no incident data leaves the machine. IP and hash lookups
  (AbuseIPDB, VirusTotal) are optional, skip private addresses, and are cached.
- Every decision is logged with the time it took, so the value of the AI step is measured
  instead of assumed.

## Keeping the lab safe and the data intact

Short version (details and the full threat model in [SECURITY.md](SECURITY.md)):

- Nothing can connect in from the internet. The VM is managed through `az vm run-command`.
  RDP can be switched on for one IP when needed, then switched off again.
- The VM cannot be used to attack others: outbound SSH, SMB, RDP, WinRM and similar ports are blocked.
- Attack scripts refuse to run on any machine except the lab VM, and arrive with SHA-256 checks.
- Logs are kept 90 days in Sentinel and copied continuously to a versioned storage archive with soft delete
  and optional write-once retention. Delete locks protect both.
- Tampering with the monitoring is itself detected (SOC-014), including attempts the locks block.
- Every AI draft, analyst decision and posted comment is kept in an append-only audit log.
- Before teardown, `tools/export_evidence.py` saves incidents and alerts with a hash manifest.
- CI runs Checkov on the Terraform and Gitleaks on every push.

## Write-back safety: policy gate and idempotent ledger

Before anything the model drafted is written to Sentinel, `triage/policy.py` runs fixed checks in
plain code: a human approved it, the verdict is from the allowed list, every IP, hash and URL in the
draft exists in the incident data, ATT&CK IDs are well formed, the draft does not repeat injected
instructions, and a High incident cannot be closed as a false positive by accepting a draft unchanged.

Write-backs are idempotent. The comment ID is a UUIDv5 of the incident and the comment text, the
intent is saved as `pending` in a SQLite ledger before the API call and marked `done` after it, and a
retry reuses the same ID and text. Sentinel's comment API is a PUT, so a retry after a timeout updates
the same comment instead of adding a second one, and a second run skips incidents already handled.
The network still delivers at least once, so the result is effectively-once.

This project is Post I of [Gatehouse](../../README.md), which shows all of the above working in a browser.

## Australian reporting module

When an incident may involve personal information, or looks like ransomware (for example SOC-011),
the triage tool asks the analyst the questions logs cannot answer and works out the deadlines:

- Notifiable Data Breaches scheme: assess a suspected eligible data breach within 30 days, then notify
  the OAIC and affected people as soon as practicable if it is eligible. The output includes the
  OAIC's four steps: contain, assess, notify, review.
- Cyber Security Act 2024: a reporting business entity that makes a ransomware payment reports it to
  ASD within 72 hours.

This is a study aid, not legal advice.

## Quick start

Full instructions: [docs/SETUP.md](docs/SETUP.md).

```bash
pip install -r requirements-dev.txt
python tools/validate_rules.py        # check the rules
pytest -q                             # run the tests
python -m triage --source sample      # offline triage demo (needs Ollama running)
```

## Cost

- Sentinel's free trial covers 10 GB a day for the first 31 days of a workspace. Do all Sentinel work
  inside that window and keep the daily cap.
- The VM shuts down every night. The log archive and activity-log export cost cents at lab volumes.
- When finished: export the evidence, set `protect_data = false`, apply, then `terraform destroy`.

## Limitations

- One Windows host and no domain controller, so lateral movement and Kerberos attacks are out of scope.
  Active Directory attack paths are covered in my separate final year project.
- Rules are tuned on a quiet lab. Expect more false positives in a real environment.
- KQL syntax is checked when rules are deployed, not in CI.

## License

MIT
