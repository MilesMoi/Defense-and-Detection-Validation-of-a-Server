# Architecture

```mermaid
flowchart LR
    subgraph VM2["VM2 · Attacker (Kali)"]
        A["nmap · Impacket (wmiexec)\nsmbclient · hydra"]
    end

    subgraph VM1["VM1 · Target (Windows Server)"]
        T["Weak account (jdoe)\nPublic share · RDP\nHardening: on/off"]
    end

    subgraph VM3["VM3 · Monitor (Windows, never reverted)"]
        D["detector.py\n(pcap + event log,\nsignature matching)"]
        AN["analyst.py\n(same evidence →\nlocal Ollama llama3.2:3b)"]
        D -.-> R["Compared against\nwhat actually ran"]
        AN -.-> R
    end

    A -- "attack traffic" --> T
    T -- "pcap + event log export" --> VM3
```

**Tools used on VM3:** Python · Wireshark / `dumpcap` · Windows Event Log + Sysmon ·
Ollama (`llama3.2:3b`) · PowerShell (`auditpol`)

This renders directly on GitHub (Mermaid is supported natively in `.md` files). If you'd
rather use the slide version, export the "Three machines, one attack range" slide from
the deck as a PNG and drop it in this folder as `architecture.png`, then swap the block
above for `![architecture](architecture.png)`.
