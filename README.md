# pq-inventory

Open-source, self-hosted inventory of the public-key cryptography you depend on, ranked by what to fix first and how.

**Status:** pre-alpha, under active development toward v0.1.

## Why

In December 2026 the NSA advised immediate actions toward post-quantum cryptography ([PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)). Its first action is the same as in every piece of guidance: inventory where you use RSA and elliptic-curve cryptography. Most teams cannot answer that today.

`pq-inventory` answers it. You run it yourself, with your own read-only credentials. Nothing leaves your machine.

## What it does

1. **Discovers** public-key crypto across external endpoints, code, cloud accounts, and GitHub.
2. **Classifies** each use against a versioned policy profile (for example `interim-2026-12` or `cnsa-2.0`).
3. **Prioritizes** by algorithm risk, exposure, and how hard the fix is.
4. **Reports** each finding with a concrete fix, as Markdown, JSON, CycloneDX CBOM, and SARIF.

## Quick start

Requires Go 1.27 or later until release binaries are published.

```sh
go install github.com/mvdmanish4/pq-inventory/cmd/pq-inventory@latest
pq-inventory scan --domains example.com,api.example.com
```

You get a short answer in the terminal and two files in `./pq-report/`:

- `report.md`: verdict, what to fix first, findings grouped by action (TLS configuration, certificates and keys, upgrades), a mitigation-plan table for what you cannot fix yet, and the full inventory.
- `inventory.json`: the full record, for tooling and as a CI baseline.

Every finding states whether its status rests on **guidance** (a published source says so) or **inference** (an expert's reading), with the source.

### Save the scan for your team

```sh
pq-inventory init example.com api.example.com   # writes pq-inventory.yaml
pq-inventory scan                                # reads it
```

`pq-inventory.yaml` also holds owners, exclusions, and priority tags (`critical`, `long-lived-data`, `widely-depended-on`).

### Gate CI on new findings

```sh
pq-inventory scan --fail-on high --baseline pq-baseline.json
```

Exit codes: `0` ok, `1` error, `2` usage, `3` a finding at or above `--fail-on` that is not in the baseline.

### Other commands

```sh
pq-inventory profiles   # profiles, rules and their sources
pq-inventory doctor     # which collectors have the credentials they need
```

### Profiles

| Profile | Use it for |
|---|---|
| `interim-2026-12` (default) | NSA advisory PP-26-4956: curves other than P-384/P-521 and EdDSA are not approved; RSA-3072+ and P-384 are stopgaps |
| `cnsa-2.0` | National Security Systems and suppliers |
| `nist-ir-8547` | The conventional NIST timeline (deprecated 2030, disallowed 2035) |

## What it checks today

| Collector | Status | Finds |
|---|---|---|
| `external` | Available | Every TLS key-exchange group a server accepts, whether it supports X25519MLKEM768 but negotiates classical, TLS version, certificate chain and root keys, SSH host keys and KEX, OIDC/JWKS signing keys |
| `repo` | Available | RSA/ECC/EdDSA/DH use in Go, Python and JavaScript/TypeScript; JWT algorithms; TLS curve and version settings; committed keys and certificates (PEM, SSH, JWK); old `go` directives. Dependency and build folders are skipped by default |
| `github` | Available | Deploy keys by algorithm, members' SSH and GPG signing keys, signing steps in workflows (cosign, GPG, notation, signtool and others) |
| `gcp` | Available | Cloud KMS key algorithms, load balancer SSL policies, user-managed service account keys, Compute and Certificate Manager certificates |

### Credentials

`external` and `repo` need none. `doctor --github ORG --gcp PROJECT` checks the rest without scanning.

- **GitHub:** `GITHUB_TOKEN`, `GH_TOKEN` or an existing `gh auth login`. Classic token scopes `repo` and `read:org`; fine-grained token: Administration, Contents and Metadata (read) on repositories, Members (read) on the organization. Reading deploy keys needs admin on each repository.
- **GCP:** Application Default Credentials (`gcloud auth application-default login`) or, failing that, an existing `gcloud auth login`. Read-only roles: `roles/cloudkms.viewer`, `roles/compute.viewer`, `roles/iam.securityReviewer`, `roles/certificatemanager.viewer`.

## Safety

- Only scan systems you own or are authorized to test.
- Read-only: single TLS handshakes, an SSH key exchange that stops before authentication, HTTP GETs of public discovery documents, GET requests to the GitHub and Google Cloud APIs (plus Google's `testIamPermissions`, which changes nothing in `doctor`), and reading local files.
- No telemetry. Nothing leaves your machine except the probes to the targets you name.
- Private key material is never written to any output. Keys are reported by algorithm, size and public fingerprint (tested in `internal/report/nosecrets_test.go` and `internal/collect/repo/repo_test.go`). A private key committed to a repository is reported as a finding by its public fingerprint.

## Docs

- [Scope and acceptance checklist](docs/SCOPE.md)
- [Architecture](docs/ARCHITECTURE.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
