# n8n workflows

Exported from n8n 2.48.7 (self-hosted, Docker). Five workflows implement three playbooks.

| File | Playbook | Trigger | What it does |
|---|---|---|---|
| `PB1-ssh-bruteforce.json` | PB-01 SSH brute force | Webhook `wazuh-alert` (Wazuh rule 100100) | VirusTotal + Shodan IP enrichment, internal watchlist, risk score, ServiceNow incident, automatic IP block on the victim via SSH (HIGH only) |
| `PB2-malicious-file-hash.json` | PB-02 malicious file | Webhook `pb2-file-hash` (Wazuh FIM rule 100150) | SHA-256 lookup on VirusTotal, explainable risk score, ServiceNow incident (P1 / P3) |
| `PB2-approve-file-quarantine.json` | PB-02 containment | n8n form (Basic Auth) | Analyst approval, ticket checks, Wazuh API active response `soc-quarantine` (moves the file, never deletes), work note |
| `PB3-phishing-url-triage.json` | PB-03 phishing URL | n8n form "Report a suspicious link" | Refang/normalise, allow-list, VirusTotal URL + domain, risk score, ServiceNow incident, blocklist candidate via SSH, answer page for the reporter |
| `PB3-approve-blocklist-reload.json` | PB-03 containment | n8n form (Basic Auth) | Analyst approval, tested Wazuh manager reload that activates the CDB blocklist |

## Before importing

The exports contain **no secrets**: n8n stores API keys and passwords in its credential store and only writes the credential name into a workflow. After import, create these credentials and select them in the nodes:

| Credential | Type | Used by |
|---|---|---|
| VirusTotal account | VirusTotal API | PB1, PB2, PB3 |
| Query Auth account (`key` = Shodan API key) | Query Auth | PB1 |
| ServiceNow n8n Integration | Basic Auth (ServiceNow integration user with roles `itil`, `snc_basic_auth_api_access`) | PB1, PB2, PB3 |
| Wazuh API soc-n8n-ar | Basic Auth (Wazuh RBAC user allowed only `active-response:command` on agent 002) | PB2 approval |
| SSH Private Key account / account 2 | SSH private key (restricted service accounts, sudo limited to one script each) | PB1 block, PB3 blocklist |
| PB3 approver form login | Basic Auth (protects both approval forms) | PB2 + PB3 approval |

Replace these placeholders:

| Placeholder | Replace with |
|---|---|
| `YOUR-INSTANCE` | your ServiceNow instance name (`https://<name>.service-now.com`) |
| `YOUR_CALLER_SYS_ID` | sys_id of the ServiceNow integration user (Caller field) |
| `your-company.example` | your trusted domains (PB3 allow-list) |

Lab addresses: soc-server `192.168.203.10`, Wazuh API from the n8n container `https://172.17.0.1:55000`, Kali `192.168.203.40` (on the PB1 internal watchlist). Adjust them to your network.

All workflows are exported **inactive**. Publish each one after the credentials are set.
