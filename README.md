# SOC Automation Lab: Wazuh + n8n SOAR + VirusTotal/Shodan + ServiceNow

An end-to-end **Security Operations Center (SOC) automation lab** built from free tools.
An alert fires in **Wazuh** → **n8n** enriches it with **VirusTotal / Shodan** → an **explainable risk score** decides → a **ServiceNow** incident is opened → containment runs through **Wazuh Active Response**, automatically for low-impact actions and **only after analyst approval** for high-impact ones.

Independent personal project, built and documented from scratch (Nov–Dec 2026).

![Status](https://img.shields.io/badge/status-complete-brightgreen) ![Playbooks](https://img.shields.io/badge/playbooks-3-blue) ![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)

---

## Results at a glance

| Playbook | Attack (MITRE ATT&CK) | Automated response | Measured |
|---|---|---|---|
| **1 SSH brute force** | Password guessing (T1110.001) | enrich IP, score, ticket, **automatic IP block** on the victim (allow-list protected) | alert 0.39 s after the threshold, block **3.1 s** after the alert; manual best case 241.8 s (≈ 79× slower) |
| **2 Malicious file** | Ingress tool transfer, malicious file (T1105, T1204.002) | FIM hash → VirusTotal → score → ticket → **quarantine after approval** (move, never delete) | file to ticket ≈ **2 s** |
| **3 Phishing URL** | Spearphishing link, malicious link (T1566.002, T1204.001) | user report → refang → VirusTotal URL + domain → score → defanged ticket → **blocklist after approval** → detection of later clicks (Sysmon DNS) | report to answer ≈ **5.5 s** |

Final regression after hardening (7 Dec 2026): Hydra attack → ticket **INC0010042 20 s after the attack started** → attacker blocked → SSH from Kali times out.

---

## Architecture

```mermaid
flowchart LR
  subgraph Lab["VMware Fusion NAT 192.168.203.0/24"]
    K["Kali (attacker)<br/>.40"]
    LV["linux-victim<br/>.20 · Wazuh agent, auditd"]
    WV["win-victim<br/>.30 · Wazuh agent, Sysmon, FIM"]
    subgraph SOC["soc-server .10"]
      W["Wazuh manager<br/>rules · CDB list · API"]
      N["n8n (Docker)<br/>5 workflows"]
    end
  end
  U["Employee<br/>report form"] --> N
  K -- "Hydra SSH" --> LV
  LV -- logs --> W
  WV -- "FIM · Sysmon 22" --> W
  W -- "custom-n8n webhook" --> N
  N -- "hash · URL · IP" --> VT["VirusTotal API v3"]
  N -- "IP" --> SH["Shodan API"]
  N -- "incident · work notes" --> SN["ServiceNow PDI"]
  N -- "SSH: block IP" --> LV
  N -- "API: active response" --> W
  W -- "soc-quarantine" --> WV
  A["Analyst<br/>approval forms"] --> N
```

| VM | Role | Software |
|---|---|---|
| soc-server (Ubuntu 24.04 ARM64) | SIEM + SOAR | Wazuh 4.14 all-in-one, n8n 2.48 in Docker |
| linux-victim (Ubuntu) | Linux endpoint, Playbook 1 containment point | Wazuh agent, auditd, block script |
| win-victim (Windows 11 ARM64) | Windows endpoint for Playbooks 2 and 3 | Wazuh agent, Sysmon, quarantine script |
| Kali | Attacker | Nmap, Hydra |

Host: MacBook (Apple M4, 16 GB). Ticketing: free ServiceNow Personal Developer Instance.

---

## How each playbook works

**Playbook 1 – SSH brute force.** Rule `100100` fires on 5 failed SSH logins from one IP within 60 s → n8n checks the IP on VirusTotal and Shodan plus an internal watchlist (public reputation knows nothing about private IPs) → score (HIGH ≥ 60) → ServiceNow incident → for HIGH only, n8n runs a restricted block script on the victim over SSH (`sudo` limited to one script, allow-list of critical hosts).

**Playbook 2 – malicious file hash.** Wazuh FIM watches the download folder in real time and computes the SHA-256 → rule `100150` → n8n asks VirusTotal by **hash only** (the file never leaves the endpoint) → score (engines, unknown hash, executable type, double extension) → P1/P3 ticket. Quarantine is a **separate approval workflow**: the analyst confirms ticket + hash; n8n checks the ticket (type, state, hash, path, allow-listed agent), logs in as a Wazuh API user allowed only `active-response:command` on one agent, and the endpoint script re-checks everything before it **moves** the file to an admin-only folder.

**Playbook 3 – phishing URL triage.** A report form (stand-in for a "Report phishing" button) → refang and normalise → allow-list → VirusTotal URL report (submit + wait if unknown) and domain report → score (engines, domain age, IP host, `@`, punycode, shorteners, keywords) → defanged ticket → MALICIOUS domains become blocklist candidates via a locked-down service account → answer page for the reporter. An analyst approves the tested Wazuh reload; afterwards rule `100140` raises an alert whenever any endpoint resolves the domain (Sysmon event 22 against a CDB list).

Every verdict carries **written reasons**, and missing enrichment never produces "BENIGN" (a human checks instead).

---

## Security design

| Safeguard | Where |
|---|---|
| API keys and passwords only in the n8n credential store; none in workflows or this repo | all playbooks |
| Allow-list of critical hosts; block only on HIGH risk | Playbook 1 |
| **Human approval** for high-impact actions (file quarantine, SIEM reload) | Playbooks 2, 3 |
| Least privilege: one-script `sudo` rules, SSH service account with `from=` restriction, Wazuh RBAC user for one agent | containment |
| Containment is reversible (move, not delete; manual unblock) and audited (logs + ServiceNow work notes) | all |
| Defanged URLs in tickets; reported links are never opened | Playbook 3 |
| n8n reachable only from the analyst workstation (`DOCKER-USER` firewall rule) | hardening |
| Services start only after time sync | hardening |

---

## Repository layout

```
n8n-workflows/   5 importable n8n workflows (+ README: credentials and placeholders)
wazuh/           custom rules, ossec.conf snippets, agent.conf, integration script, CDB list, RBAC policy
scripts/         containment scripts per machine (block IP, blocklist add/apply, quarantine) + sudoers
hardening/       Phase 10 firewall rule and systemd drop-in
screenshots/     evidence from the test runs
```

## Reproduce

1. Install Wazuh (all-in-one) and n8n (Docker) on the SOC server; enrol the agents (Sysmon on Windows).
2. Copy `wazuh/rules/local_rules.xml`, add the `wazuh/ossec-snippets.xml` blocks, install `wazuh/integrations/custom-n8n` (root:wazuh 750); test with `wazuh-analysisd -t`, restart.
3. Install the scripts from `scripts/` on the machines named in each folder, with the sudoers files.
4. Import the workflows from `n8n-workflows/`, create the credentials listed in its README, replace the placeholders, and publish.
5. Trigger: Hydra from Kali (Playbook 1), a new file in the watched folder (Playbook 2), the report form (Playbook 3).

Use only isolated lab machines and harmless test material (EICAR test file, WICAR test URLs).

---

## Evidence

| | |
|---|---|
| ![Hydra attack](screenshots/pb1-hydra-attack.png) Hydra attack from Kali | ![INC0010042](screenshots/pb1-10-regression.png) Ticket 20 s later, attacker blocked |
| ![PB3 canvas](screenshots/f01-pb3-canvas.png) Playbook 3 workflow in n8n | ![Answer page](screenshots/f03-pb3-answer.png) Answer page for the reporter |
| ![PB2 ticket](screenshots/f15-pb2-ticket-INC0010039.png) Playbook 2 ticket for the EICAR test file | ![Quarantine](screenshots/f16-pb2-result-page.png) Quarantine after analyst approval |

---

## Limitations and next steps

- Lab scale: one Linux and one Windows endpoint; public threat intelligence knows nothing about private lab IPs.
- One reputation source per playbook (VirusTotal free tier, 4 requests/min); verdicts are point-in-time.
- Playbook 3 uses a form instead of parsing the reported e-mail; blocklisted domains are detected, not blocked at a proxy/DNS firewall.
- Duplicate reports create duplicate tickets; containment results are not yet fed back automatically.
- Planned: Playbook 4 (suspicious outbound connection) and Playbook 5 (scheduled Shodan exposure scan).

## Tech stack

Wazuh · n8n · Docker · VirusTotal API v3 · Shodan API · ServiceNow Table API · Sysmon · auditd · iptables · PowerShell · Bash · Python · MITRE ATT&CK · Atomic Red Team

## Author

**Vinay Kademane Virupakshappa** – SOC analyst
