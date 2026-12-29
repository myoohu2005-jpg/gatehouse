# Gatehouse

A working cybersecurity portfolio you can open in a browser. Each project is a "post" on the
wall of the gatehouse. Gatehouse shows every post working and explains it in plain words for
people outside IT, with a switch to the technical terms. It runs entirely on your own
computer, including from a USB drive, with no internet connection and nothing to install
except Python.

**Try it now: [myoohu2005-jpg.github.io/gatehouse](https://myoohu2005-jpg.github.io/gatehouse/)** (public demo with example data, runs in your browser)

![Gatehouse index](docs/screenshots/home.png)

| Post | Project | Status |
|---|---|---|
| I. The Watch | [AI-assisted Microsoft Sentinel SOC](posts/01-sentinel-soc-lab/) | Built |
| II. The Inspection | Essential Eight maturity assessor | Planned |
| III. The Wall | Azure and Entra ID posture lab | Planned |
| IV. The Archive | ISM Copilot and LLM red team | Planned |

## Start it

- **Windows:** double-click `Start Gatehouse.bat`.
- **macOS:** double-click `Start Gatehouse.command` (the first time, right-click it and choose Open).
- **Linux:** run `./start-gatehouse.sh`.

Your browser opens at `http://127.0.0.1:8765`. Close the black window to stop it.
Gatehouse needs Python 3.10 or newer. If the computer has none, see [runtime/README.md](runtime/README.md)
to carry a portable Python on the drive.

## What you can do in it

- **Post I:** see which attacks the alarms caught, how fast, and which stages of an attack they cover.
- **The Desk:** open an alarm, read the AI's first draft, and approve, edit or reject it.
  Safety checks decide whether it may be saved. Tick *Pretend the network drops* to watch a retry
  update the same note instead of creating a duplicate.
- **Search the logs:** run the C++ scanner over the saved logs; it unscrambles hidden PowerShell.
- **The Ledger:** every action is written to a hash-chained log. Check it with Python and with a
  separate Java program, or run a tamper test on a copy and watch both notice.

| | |
|---|---|
| ![Gate blocks injected draft](docs/screenshots/desk-gate-blocks-injection.png) | ![Retry keeps one comment](docs/screenshots/desk-timeout-retry-one-comment.png) |
| An AI draft fooled by text hidden in the log is stopped. | A timeout after the first write: two sends, one comment. |

## Example data and real data

Until the cloud lab for Post I has been run, Gatehouse shows **example data**, and says so at the top
of every page. The example AI drafts were written for the demo, not produced by a model, and are
labelled that way. After a lab run, press *Import my lab results* on the Post I page to replace them
with measured numbers. Only measured numbers belong on a CV.

## Languages, and the job each one does

| Language | Where | Why this language |
|---|---|---|
| Python | `hub/`, `posts/01-*/tools`, `triage/` | Web server, database, Sentinel API, AI triage. Standard library only in the hub, so it runs from a USB drive. |
| SQL (SQLite) | `hub/db.py` | Incidents, decisions, write-back ledger, append-only audit log enforced with triggers. |
| C++17 | `native/sift/` | Log scanner. Hand-written matchers instead of regex; about 35 MB/s on one core. Built for Windows, macOS and Linux. |
| Java | `native/ledger-verify/` | Independent audit-chain and evidence-hash verifier. A second implementation in a second language, so a bug in the Python writer cannot hide tampering. |
| JavaScript, HTML, CSS | `web/` | The interface. No framework, no build step, no outside requests. |
| KQL | `posts/01-*/detections/` | Fourteen Microsoft Sentinel analytics rules. |
| PowerShell | `posts/01-*/simulations/` | Attack simulations that only run on the lab VM. |
| HCL (Terraform) | `posts/01-*/infra/` | The Azure lab, hardened, with locked log storage. |

## How the hub protects itself

- Listens on `127.0.0.1` only, and refuses requests that name any other host (stops DNS rebinding).
- Every request that changes something must carry a random token that only the page served in this
  session knows (stops other websites from sending requests to it).
- Strict Content Security Policy, no framing, no third-party scripts or fonts.
- Static files cannot be read from outside the `web/` folder.
- The audit table cannot be updated or deleted through SQLite, and edits made to the file directly
  break the hash chain.
- AI drafts pass a deterministic policy gate before any write-back, and write-backs are idempotent.
  See [posts/01-sentinel-soc-lab/triage/policy.py](posts/01-sentinel-soc-lab/triage/policy.py).

## Folder layout

```
Start Gatehouse.bat / .command / start-gatehouse.sh   one-click start
hub/        Python server, database, seeding, native-tool bridges
web/        the interface
demo_site/  builds the public website from web/ and the example data
native/     sift (C++) and ledger-verify (Java), sources and built binaries in native/bin
posts/      one folder per project, each with a post.json manifest
data/       created on first run: gatehouse.db (git-ignored)
runtime/    optional portable Python
tests/      hub tests
```

## The public website

The hub only answers on your own computer. The website is a static copy of the same interface:
`demo_site/build.py` saves the example data, and `demo_site/static-api.js` repeats the policy gate and the
ledger in the browser, so every visitor has their own. A test checks that it decides exactly like the Python
hub. The Java check, the local AI and a live C++ scan need the full version. Pushing to `main` publishes it.

## Adding the next post

1. Build the project in `posts/02-essential-eight-assessor/` like Post I: its own README, tests and results.
2. Change `"status"` in its `post.json` from `planned` to `manned`.
3. Add its page to `web/app.js` and its data routes to `hub/server.py`.

## Building the native tools

```sh
native/sift/build.sh            # g++ for Linux; Windows and macOS too with: pip install ziglang
native/ledger-verify/build.sh   # needs a JDK 11 or newer
```

If a binary is missing, Gatehouse falls back to Python for the scan and skips the Java check, and says so.

## Tests

```sh
python -m pytest -q tests                                   # hub
cd posts/01-sentinel-soc-lab && python -m pytest -q         # Post I
```

GitHub Actions runs both, builds and tests the C++ and Java tools, validates the Terraform, and scans
for misconfigurations (Checkov) and leaked secrets (Gitleaks).

## Carrying it on a USB drive

- Format the drive as exFAT so it works on Windows and macOS.
- Turn on BitLocker To Go (Windows) or encrypt the drive. Terraform state and `.env` files hold
  lab secrets; they are git-ignored but still on the drive if you created them there.
- The drive is a copy, not a backup. GitHub is the main copy.

## License

MIT
