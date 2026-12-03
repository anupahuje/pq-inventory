# Getting started

From install to a fix list in five steps. The dashboard has the same guide under **Getting started**, and ticks steps off as you complete them.

## 1. Install and open the dashboard

```sh
go install github.com/mvdmanish4/pq-inventory/cmd/pq-inventory@latest
pq-inventory serve --open
```

Or download a binary from [Releases](https://github.com/mvdmanish4/pq-inventory/releases). The dashboard runs at http://127.0.0.1:8765 and only answers on this machine. Data stays in `~/.pq-inventory`.

## 2. Connect what you own

Open **Connections** and add at least one source. Start with whichever is quickest:

| Source | What you need | What it finds |
|---|---|---|
| Domains | Your apex domains. No credentials. | TLS versions and key exchange, certificates, SSH host keys on your public hosts |
| GitHub | Permission to create a GitHub App in your organization | Crypto in code, libraries and lockfiles, workflow signing, deploy and member keys |
| Google Cloud | Permission to run `scripts/gcp-setup.sh` ([docs/GCP.md](GCP.md)) | Service account keys, KMS keys, load balancers and SSL policies, certificates, VPNs |
| Import a file | A filled-in template or a CycloneDX CBOM ([docs/IMPORT.md](IMPORT.md)) | Wi-Fi, VPN appliances, HSMs, anything no API reaches |

Only connect systems you own or are authorized to test. Everything is read-only.

## 3. Run the first scan

A new connection scans straight away, then on its schedule: GitHub and Google Cloud every 6 hours, domains daily. **Scan all now** on the Connections page runs everything immediately. A first scan takes about a minute.

## 4. Read the risk and fix what is yours

The **Overview** puts every finding in one of four levels:

- **Critical**: must be replaced, and reachable from the internet or tagged business-critical.
- **High**: must be replaced, lower urgency.
- **Medium**: fine for now, or needs a manual check.
- **Post-quantum ready**: nothing to do.

Each level is split into what **you can fix** and what a **provider** controls (for example TLS terminated by Cloud Run or Vercel).

- For findings you can fix, open the finding: it gives the exact change (a server configuration line, a `gcloud` command, a library version) and how to check it worked.
- For provider-managed findings, ask the provider for its post-quantum plan and record it in your mitigation plan.
- **TLS 1.3 readiness** shows every TLS server with its verdict and the configuration it needs.
- **Policies** explains why each finding gets its verdict, with the published source behind each rule.

## 5. Tell it what matters most

pq-inventory cannot know which systems protect long-lived secrets or keep the business running. Tag them and they move up to Critical: use cloud labels or GitHub repository topics, or create `~/.pq-inventory/pq-inventory.yaml`:

```yaml
owners:
  - match: "api.example.com"
    owner: platform-team
    tags: [critical, long-lived-data]
```

Tags are `critical`, `long-lived-data` and `widely-depended-on`. They apply on the next scan.
