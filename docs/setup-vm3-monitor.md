# Setup: VM3 - Monitor

VM3 is Windows Server, set up by hand. It is never reverted between test runs - that's what keeps the evidence trail usable as a baseline across every attack and both hardening states. This doc covers installing the prerequisites and laying out the repo so `analyze.ps1` runs unmodified.

## 1. Base install

- Install Windows Server.
- Attach VM3's network adapter to the **same isolated virtual switch as VM1 and VM2** - no bridged/NAT adapter, no route to the host or the internet (see `docs/setup-vm1-target.md` step 1 for how to create/attach that switch on Hyper-V, VirtualBox, or VMware). This is not optional for capture: if VM3 ends up on a different switch, or the hypervisor isolates traffic between VMs on the same switch by default (some platforms do, for ports not explicitly bridged/mirrored), VM3's capture interface will only ever see its own traffic, never the VM2 ↔ VM1 attack traffic `detector.py`'s port-scan rule depends on. Confirm with a test: run `nmap` from VM2 against VM1 while `dumpcap -i <interface> -w test.pcapng` runs on VM3, then check `test.pcapng` actually contains SYN packets between VM1 and VM2's addresses, not just VM3's own.
- Also confirm VM3 can reach VM1 at all (WinRM, below) - see the README's Network prerequisites table for every VM-to-VM path this project depends on.

## 2. Capture tooling

- Install Wireshark (includes `tshark.exe` and `dumpcap.exe`), default install path `C:\Program Files\Wireshark\`. `detector.py` shells out to `tshark.exe` directly via this path (see `TSHARK` at the top of `detector/detector.py`) - if you installed it elsewhere, update that constant.
- Confirm the capture interface sees traffic between VM1 and VM2: `dumpcap -D` to list interfaces, then a short test capture.
- Install Sysmon and load a config that logs process creation (event ID 1) - `detector.py`'s lateral-movement rule reads Sysmon event 1 (`ParentImage`) in addition to Windows Security events.

## 3. Event forwarding (WEF) - VM3 as the collector

`record.ps1` doesn't read VM1's Security log directly - it queries a **local** channel on VM3 named `ForwardedEvents`, which only has events in it if Windows Event Forwarding is subscribed to VM1. Set that up once:

- Enable WinRM on **VM1** (the source): `winrm quickconfig`.
- On **VM3** (the collector): enable the Windows Event Collector service (`wecutil qc`), then create a subscription pulling the Security log from VM1 into the local `ForwardedEvents` channel (Event Viewer → Subscriptions → Create Subscription → Collector Initiated, source = VM1, log = Security; or the `wecutil cs <subscription.xml>` equivalent).
- This is also why `detector.py` hard-codes `COLLECTOR_NAME`/`COLLECTOR_IP` (VM3's own name/address) and excludes them from its rules (`from_collector()`) - the subscription itself makes VM3 authenticate to VM1 over WinRM, and that traffic/logon should never be mistaken for an attacker's.
- Confirm the subscription is actually delivering events - an empty or stalled `ForwardedEvents` channel and a correctly hardened VM1 look identical to the scripts below. Check `wevtutil qe ForwardedEvents /c:1` returns something before trusting a quiet run.

Separately, confirm the relevant Security audit subcategories are enabled **on VM1** - `auditpol /get /category:*`, checked from VM1 itself. This was the single biggest source of near-misses during testing: a quiet `alerts.csv` and a correctly hardened VM1 look identical if the audit policy isn't actually capturing the events the rules below depend on, or if the WEF subscription isn't forwarding them. Confirm both before each run, not once at the start.

## 4. Python environment

```powershell
cd C:\lab
git clone <this repo> .
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

`requirements.txt` is one line (`requests`) - `detector.py` has no third-party dependencies beyond shelling out to `tshark.exe`; `analyst.py`'s only third-party import is `requests`, used to call Ollama's local HTTP API directly rather than through a client library.

## 5. Ollama (local LLM)

```powershell
# install Ollama, then:
ollama pull llama3.2:3b
ollama serve
```

Leave `ollama serve` running (default `http://localhost:11434`) - `analyst.py` posts to `/api/generate` with `"format": RESPONSE_SCHEMA`, `"options": {"temperature": 0, "seed": 42}`, so replies are deterministic and constrained to the fixed `{time, attack_type, evidence}` shape (`attack_type` is one of the five attack names or `"none"`). A 7-minute timeout (`TIMEOUT = 420`) is set per window to allow for slower hardware.

## 6. Repo layout on VM3

Clone (or copy) the repo to `C:\lab` so the paths `analyze.ps1` hard-codes line up:

```
C:\lab\
├── detector\detector.py
├── ai\analyst.py
├── record.ps1
├── analyze.ps1
├── captures\      # .pcapng files, written by record.ps1
├── logs\          # .xml event exports, written by record.ps1
└── results\       # alerts_<name>.csv and ai_<name>.json land here
```

Create `captures\`, `logs\`, and `results\` if they don't already exist - `analyze.ps1` doesn't create them for you.

## 7. Running a test

For a run named e.g. `run1`, from `C:\lab` on VM3:

1. `.\record.ps1 -Name run1` - starts `dumpcap` against `$Interface` (default `Ethernet0`; pass `-Interface` if yours differs) and waits.
2. Run the attack from VM2 (see `docs/setup-vm2-attacker.md`) while it's recording.
3. Press **Ctrl+C** in the `record.ps1` window once the attack is done - it stops the capture and queries `ForwardedEvents` out to `C:\lab\logs\run1.xml`.
4. `.\analyze.ps1 -Name run1` - runs `detector.py` then `analyst.py` against that run's capture and event export.
5. Check `C:\lab\results\alerts_run1.csv` (detector) and `C:\lab\results\ai_run1.json` (analyst).

Repeat for each of the five attacks, in both the unhardened and hardened states on VM1, for however many trials your methodology calls for (this project used 3 trials per attack per state - see the final report, Section 4).

## 8. Before reusing detector.py elsewhere

`detector/detector.py`'s rule thresholds and lab-specific constants (`COLLECTOR_NAME`, `COLLECTOR_IP`, `NORMAL_SOURCES`, `ADMIN_ACCOUNTS`, `SCAN_PORTS`, `FAIL_COUNT`, etc.) are set at the top of the file for this lab's addressing and baseline traffic. Re-tune them for any other environment - they are not meant to be generic defaults.