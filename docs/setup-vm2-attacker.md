# Setup: VM2 - Attacker

VM2 is Kali Linux, set up by hand. No install scripts - the base Kali image plus the packages below.

## 1. Base install

```bash
sudo apt update
sudo apt install nmap smbclient hydra python3-impacket
```

(`hydra` isn't used by any of the current attack scripts - it's installed ready for the RDP brute-force addition noted under Known gaps below.)

## 2. Network

Attach VM2's network adapter to the same isolated virtual switch as VM1 and VM3 - no bridged/NAT adapter (see `docs/setup-vm1-target.md` step 1 for how to create/attach that switch on Hyper-V, VirtualBox, or VMware). Then confirm VM2 can actually reach VM1 on 445 (SMB), 3389 (RDP), and 135 + dynamic RPC (WMI): `nmap -p 445,3389,135 <VM1-IP>` - do this before assuming an attack "failed" because of hardening rather than a closed port you didn't mean to close. See the README's Network prerequisites section and `docs/setup-vm1-target.md` for the firewall rules VM1 needs open on its side.

## 3. Coordinate with VM3

Before running any attack below, make sure VM3 has started `record.ps1` and you've agreed on the run name - the timing of VM3's capture window determines whether `detector.py` sees the traffic at all, and VM3's capture interface has to actually be on the same virtual switch as this traffic (see the README's Network prerequisites). See `docs/setup-vm3-monitor.md` step 7.

## 4. The five attacks

Four of the five are real scripts, in `attacks/` at the repo root - copy that folder to VM2 and `chmod +x attacks/*.sh` once. They hard-code this lab's addressing (`10.10.10.10`, account `jdoe`, password `Password1`).

| # | Attack | Script | What it runs |
|---|---|---|---|
| 1 | Port scan | `attacks/scan.sh` | `nmap -n -Pn -sS -p 1-1000 10.10.10.10` |
| 2 | Weak password | `attacks/weakpass.sh` | loops a short password list against `jdoe` over the SMB share: `smbclient //10.10.10.10/Public -U "jdoe%$p"` for each candidate |
| 3 | Share access | `attacks/shareaccess.sh` | `smbclient //10.10.10.10/Public -U jdoe%Password1 -c 'ls'` |
| 4 | Lateral movement | `attacks/lateral.sh` | `impacket-wmiexec jdoe:Password1@10.10.10.10 "whoami"` |
| 5 | Log clearing | *(no script - run manually)* | From an RDP session on VM1 with sufficient privilege: `wevtutil cl Security` |

Run each (`./attacks/scan.sh`, `./attacks/weakpass.sh`, etc., plus the manual log-clearing step) against both the unhardened and hardened states of VM1 (`docs/setup-vm1-target.md`), the number of trials your methodology calls for (this project used 3 trials per attack per state).

## 5. After each attack

Tell whoever's on VM3 to Ctrl+C `record.ps1` (stops the capture and exports the forwarded event log), then run `analyze.ps1` - see `docs/setup-vm3-monitor.md` step 7 for the exact sequence.