# Track D: Defense and Detection Validation

A small detection pipeline that watches a target machine (VM1) from an independent monitor (VM3), matches captured traffic and Windows events against five attack signatures (`detector.py`), and hands the filtered event evidence to a local LLM (`analyst.py`) for a plain-text read. Built and tested against a deliberately vulnerable target in both an unhardened and a hardened configuration.

## Repo structure

```
.
├── README.md
├── .gitignore
├── requirements.txt
├── record.ps1                # captures traffic + exports the forwarded event log for one run
├── analyze.ps1               # orchestrates one run: detector.py then analyst.py
├── detector/
│   └── detector.py          # signature-based detector (pcap + Windows Event Log)
├── ai/
│   └── analyst.py           # local LLM analyst (Ollama, fixed response schema)
└── docs/
    ├── setup-vm1-target.md
    ├── setup-vm2-attacker.md
    └── setup-vm3-monitor.md
```

Clone this repo to `C:\lab` on VM3 and the script runs unmodified.

## Note on reproducing this exactly

Everything in `docs/` describes a **manual** setup. There are no install scripts for VM1 or VM2.

## Running

On VM3, after following `docs/setup-vm3-monitor.md` (including the event-forwarding subscription from VM1):

```powershell
# from C:\lab:
.\record.ps1 -Name run1          # starts the capture; run the attack on VM2; Ctrl+C when it's done
.\analyze.ps1 -Name run1
```

`record.ps1` starts `dumpcap` against `$Interface` (default `Ethernet0`), waits while you run the attack from VM2, and on Ctrl+C stops the capture and queries the local `ForwardedEvents` log (populated by Windows Event Forwarding from VM1 — see `docs/setup-vm3-monitor.md`) out to XML. It writes:

- `C:\lab\captures\run1.pcapng`
- `C:\lab\logs\run1.xml`

`analyze.ps1` then runs `detector.py` against the capture and event export, then `analyst.py` against the same event export, and writes:

- `C:\lab\results\alerts_run1.csv` — rule-based alerts (rule name, source, src/dst, confidence, evidence)
- `C:\lab\results\ai_run1.json` — one entry per 20-event window, each with the model's prompt, raw reply, and parsed `{time, attack_type, evidence}` list

Repeat per attack, per hardening state, per trial — see the final report's Methodology section for the full test matrix.

## Attack signatures

| Attack | Detected by | Rule / evidence |
|---|---|---|
| Port scan | `detector.py` (capture) | ≥15 distinct destination ports, SYN-only, from one source within 10s |
| Weak password | `detector.py` (log) | ≥5 failed logons (4625) from one address within 60s, or a 4624 success right after a run of failures |
| Share access | `detector.py` (log) | Non-admin account opens a share (5140/5145) from an address not on the normal-use list |
| Lateral movement | `detector.py` (log) | Network logon (4624, type 3) followed within 10s by an admin share (`admin$`, `c$`) or a Sysmon-logged process with a remote parent (`wmiprvse.exe`, `services.exe`, `wsmprovhost.exe`) |
| Log clearing | `detector.py` (log) | Event 1102 (or 104) — always reported regardless of what else is in the window |

`analyst.py` independently labels the same filtered event stream using the same five categories (plus `none`), via a fixed JSON schema (`RESPONSE_SCHEMA`) so the model can't invent a category or omit required fields. It also strips values matching `password|pwd|hash\s*[:=]\s*\S+` before anything reaches the model or the saved output.

## Reproducing the before/after comparison

Run the full attack set against VM1 in its default (unhardened) state, capture and run `analyze.ps1` for each, then apply the hardening changes documented in `docs/setup-vm1-target.md`, snapshot, and repeat. Compare `alerts_*.csv` and `ai_*.json` across the two states — see the final report (Section 5, Figure 3) for the results from this project's own runs.

## Limitations and lessons learned

- `detector.py`'s rules are tuned to this lab (`COLLECTOR_NAME`, `COLLECTOR_IP`, `NORMAL_SOURCES`, thresholds like `SCAN_PORTS`/`FAIL_COUNT`) — reusing it elsewhere means re-tuning those constants, not just re-running it.
- Most near-misses during this project traced back to an audit subcategory not actually being enabled on VM1, not a flaw in the detection logic — confirm `auditpol /get /category:*` shows what you expect before trusting a quiet result.
- Password-spraying and RDP-brute-force variants were not exercised; detection performance against them is unknown.
- NLA (Network Level Authentication) was left off throughout and is untested.