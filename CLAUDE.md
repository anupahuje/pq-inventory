# pq-inventory

Open-source, self-hosted inventory of public-key cryptography (RSA, elliptic curve), ranked by what to fix first, with a fix for each finding. Owner: Manish Varma (GitHub: mvdmanish4).

## Read first

- `docs/SCOPE.md`: scope, what is confirmed vs inferred, and the acceptance checklist. Update its status columns as work lands.
- `docs/ARCHITECTURE.md`: pipeline, `CryptoAsset` contract, profile format, repo layout.

## Current state (2026-12-03)

- Public repo `mvdmanish4/pq-inventory` on `main`. Go, Apache-2.0, name confirmed.
- Done in v0.1: asset model, policy engine, three profiles (NSA PP-26-4956), collectors `external`, `repo`, `github`, `gcp`, reports (Markdown, JSON, SARIF, CBOM), CLI (`scan`, `doctor`, `init`, `profiles`), baseline gate, GitHub Action, release workflow.
- v0.2 (public launch): `serve` with local dashboard, store, secrets and scheduler; connectors `github` (own GitHub App), `gcp` (reader SA + Cloud Asset Inventory), `domains` (discovery + probes, IKE opt-in), `import`; packages scanner; advisory tiers and factors; TLS 1.3 readiness (advisory action 2).
- v0.2.2: read-only MCP server for coding agents (`pq-inventory mcp` over stdio, `/mcp` on `serve`), in `internal/mcpserver`.
- See docs/SCOPE.md sections 6 and 10 for the acceptance checklists.

## Next steps

1. Confirm the GitHub App manifest and the GCP reader flow on a real org and project (SCOPE section 10).
1. AWS and Vercel connectors through `internal/connector`; owners.
2. Repo collector gaps listed in its package doc: JWT algorithm lists, calls whose key size is more than 4 lines away.
3. Keep target names and reports out of git.

## Rules

- Read-only against every scanned system. No telemetry.
- Never write private key bytes or secrets to any output; add a test for this.
- Every policy rule cites a source and states whether it rests on guidance or inference. That P-256/X25519/Ed25519 are not approved is guidance (PP-26-4956 p.1); that they are weakened by a classical attack is an inference, not a confirmed break. Rules carry both (`basis`, `rationale_basis`).
- Never put the names of test targets (domains, orgs, cloud projects) in code, docs, fixtures or commit messages.
- Only scan assets Manish owns or is authorized to scan.
