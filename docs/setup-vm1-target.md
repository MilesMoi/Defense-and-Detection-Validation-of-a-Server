# Setup: VM1 - Target

VM1 is Windows Server, set up by hand to be deliberately vulnerable in its baseline state, then hardened for the second round of testing. There is no install script.

## 1. Base install

- Install Windows Server.
- Join the isolated lab network only (see `docs/architecture.md` for the trust boundary) - the same virtual switch/network as VM2 and VM3, with no route to the host or the internet.

## 2. Open the firewall


- **From VM2:** allow inbound SMB (445, for the share/lateral-movement attacks), RDP (3389), and WMI/RPC (135 + dynamic range, for `wmiexec`). Enabling RDP in step 4 opens its own rule; SMB and WMI/RPC need separate inbound allow rules on Windows Firewall if they aren't already open.
- **From VM3:** allow WinRM (5985/5986) for the event-forwarding subscription (step 6).
- Verify both directions actually work - `Test-NetConnection <VM1-IP> -Port 445` etc. from VM2 and VM3 - before running any attack. A firewall rule you forgot to open is not the same thing as a security control you intentionally applied, and it will read as a false "detector caught nothing because hardening worked."

## 3. Weak account

- Create a local account `jdoe` with a weak, guessable password.
- This is the account `detector.py`'s weak-password and lateral-movement rules are built around (`rule_failed_logons`, `rule_lateral` in `detector/detector.py`) - don't rename it without also updating those rules or the detector loses its anchor for "the vulnerable account."

## 4. Public share

- Create an SMB share reachable without strong authentication (guest/anonymous access, or an overly permissive ACL on a standard account).
- Test it's reachable from VM2: `smbclient -L //<VM1-IP> -N` (anonymous listing) or `smbclient //<VM1-IP>/<share> -U jdoe`.

## 5. RDP

- Enable Remote Desktop.
- **Snapshot now.** This is the unhardened baseline - take a VM snapshot before moving on, so the full unhardened attack pass can be re-run later without redoing steps 1–5 by hand.

## 6. Hardening toggle (second round only)

Run these only after completing a full unhardened test pass:

- **Account lockout policy** - Local Security Policy → Account Policies → Account Lockout Policy. Set a lockout threshold so repeated failed logons stop succeeding.
- **Share permissions** - remove anonymous/guest access from the share created in step 4; restrict to accounts that need it.
- **Audit policy** - confirm, don't assume: `auditpol /get /category:*`. Enabling the GUI policy and the audit subcategory actually logging are two different things, and this was the single biggest source of false "no detection" results during this project (see the final report, Section 7). Specifically confirm logon/logoff, object access (file share), and process creation subcategories are set to capture success and failure as appropriate before trusting any run against the hardened state.
- **Snapshot now.** This is the hardened state - take a second VM snapshot before running any attacks against it, so it can be re-tested later without redoing steps 1–6 by hand.

## 7. Event forwarding to VM3

`record.ps1` on VM3 reads events from a local `ForwardedEvents` channel, not from VM1 directly - that channel is only populated if VM1 is set up as a Windows Event Forwarding **source**:

- Enable WinRM: `winrm quickconfig`.
- Add VM3's collector account to the local **Event Log Readers** group (or whatever account the subscription uses) so it's authorized to read the Security log remotely.
- Accept/complete the subscription VM3 creates (see `docs/setup-vm3-monitor.md`) - this is configured from the VM3 side as a collector-initiated subscription, but VM1 has to allow it in.
- This is also why `detector.py` excludes VM3's own name/IP from its rules (`COLLECTOR_NAME`/`COLLECTOR_IP`) - the subscription makes VM3 log in to VM1 to collect events, and that traffic isn't an attack.