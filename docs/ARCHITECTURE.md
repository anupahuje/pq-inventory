# Architecture

`pq-inventory` is a single command-line binary. It runs a pipeline of five stages. Each stage has one job and a fixed contract with the next.

```mermaid
flowchart LR
    subgraph Inputs
        D[Domains]
        R[Repo path]
        G[GitHub org]
        C[GCP project]
    end
    subgraph Collectors
        E[external]
        RP[repo]
        GH[github]
        GC[gcp]
    end
    D --> E
    R --> RP
    G --> GH
    C --> GC
    E --> A[(CryptoAsset list)]
    RP --> A
    GH --> A
    GC --> A
    A --> P[Policy engine]
    PF[/Profile YAML/] --> P
    P --> PR[Prioritizer]
    PR --> F[Fix recipes]
    F --> O[Reporters]
    O --> MD[Markdown]
    O --> J[JSON]
    O --> CB[CycloneDX CBOM]
    O --> S[SARIF]
    O --> X[Exit code for CI]
```

## Stages

### 1. Collectors

Each collector is independent, read-only, and emits `CryptoAsset` records. A collector that lacks credentials is skipped with a note, not an error.

| Collector | Method |
|---|---|
| `external` | TLS handshakes offering different key-exchange groups, certificate chain parsing, SSH banner and KEXINIT read, OIDC discovery and JWKS fetch |
| `repo` | Pattern rules per language for crypto APIs and JWT settings, key-file detection by header, dependency manifest parsing |
| `github` | REST API: deploy keys, org and repo signing configuration, workflow files |
| `gcp` | Cloud KMS, Compute SSL policies, IAM service account keys, Certificate Manager |

### 2. CryptoAsset (the shared contract)

```
CryptoAsset
  id           stable hash of source + location + usage + algorithm
  source       external | repo | github | gcp
  location     e.g. api.example.com:443, auth/token.py:42, projects/p/keyRings/r/cryptoKeys/k
  usage        key-exchange | signature | certificate | key-wrap | host-key | token-signing | code-signing | protocol
  algorithm    normalized name, e.g. ECDSA-P256, X25519, RSA-2048, X25519MLKEM768, ML-DSA-65, TLS-1.2
  key_bits     when known
  exposure     internet | internal | unknown
  evidence     what was observed, and when
  confidence   high | medium | low
  fingerprint  SHA-256 of the public key, when there is one
  product      software and version when observed (SSH banner, library version)
  owner        from pq-inventory.yaml, CODEOWNERS or cloud labels
  tags         critical | long-lived-data | widely-depended-on (from pq-inventory.yaml)
  path, line   for file findings (SARIF)
  attributes   other non-secret facts, e.g. negotiated group, chain position, renewal date
```

Collectors never emit private key material. Keys are reported by algorithm, size, and public fingerprint only.

### 3. Policy engine

Takes assets and one profile. A profile is a YAML file of rules:

```yaml
profile: interim-2026-12
version: 1
rules:
  - match: { algorithm: [ECDSA-P256, X25519, Ed25519] }
    status: at-risk
    basis: guidance            # what the status rests on
    source: "NSA PP-26-4956 p.1-2"
    rationale: weakened by a classical attack
    rationale_basis: inference # what the explanation rests on
    rationale_source: https://words.filippo.io/nsa-advisory/
  - match: { algorithm: [RSA-3072, RSA-4096, ECDSA-P384] }
    status: stopgap
    basis: guidance
    source: NSA PP-26-4956
  - match: { algorithm: [X25519MLKEM768, ML-KEM-768, ML-KEM-1024, ML-DSA-65, ML-DSA-87] }
    status: pq-ready
    basis: guidance
    source: NSA PP-26-4956
```

Statuses: `at-risk`, `legacy`, `stopgap`, `pq-ready`, `unknown`. New guidance means a new profile version, not a code change.

A rule's `basis` says what its status rests on. When the status is guidance but the commonly given reason is not (the 256-bit curves), `rationale_basis: inference` keeps that visible, and reports show both badges.

### 4. Prioritizer and fix recipes

Priority = algorithm status x exposure x usage weight x confidence, raised by `critical`, `long-lived-data` and `widely-depended-on` tags (PP-26-4956 p.1). Confidentiality of internet-facing traffic and long-lived signing keys rank highest.

Fix recipes are data files keyed by (usage, algorithm, source). Each gives the concrete change, for example the server config line, the minimum library version, or the key rotation steps, and an action category that mirrors the advisory: `tls-config`, `certificates-pki`, `upgrade`, `cannot-fix-yet` (vendor-managed or blocked). The last category feeds the mitigation-plan table.

### 5. Reporters

All reporters read the same finding list. The terminal summary gives the verdict and top fix. Markdown is for people: verdict, findings grouped by action category, mitigation-plan table. JSON is the full record. CBOM follows CycloneDX. SARIF feeds GitHub code scanning. The exit code is non-zero when findings at or above `--fail-on` are not in the baseline file (`--baseline`, a previous inventory.json).

## Commands

| Command | Does |
|---|---|
| `scan` | Runs the pipeline. Flags or `pq-inventory.yaml`. |
| `doctor` | Checks gh/gcloud credentials and lists missing read-only permissions per collector. Scans nothing. |
| `init` | Writes `pq-inventory.yaml` with inputs, profile, exclusions, owners and tags. |
| `profiles` | Lists built-in profiles and their rules with sources. |

Distribution: GitHub Releases binaries (built by GoReleaser in a release workflow) and `go install`. A composite GitHub Action wraps `scan` with SARIF upload.

## Repository layout

```
cmd/pq-inventory/      CLI entry point
internal/asset/        CryptoAsset type and algorithm normalization
internal/collect/
    external/          tls, ssh, jwks
    repo/              rules per language
    github/
    gcp/
internal/policy/       engine
profiles/              interim-2026-12.yaml, cnsa-2.0.yaml, nist-ir-8547.yaml
recipes/               fix recipes
internal/report/       terminal, markdown, json, cbom, sarif
internal/config/       pq-inventory.yaml
internal/doctor/       credential and permission checks
action.yml             GitHub Action
testdata/              fixtures
docs/
```

## Design rules

1. Read-only everywhere. The tool never changes a scanned system.
2. No data leaves the machine. No telemetry.
3. No secrets in output.
4. Every policy rule cites a source and states whether it is guidance or inference.
5. Collectors can be built and tested independently against the `CryptoAsset` contract.

## Later (not v0.1)

AWS, Azure, and Vercel collectors, container image scanning, scheduled rescans with diffing, and an agent that opens fix pull requests.
