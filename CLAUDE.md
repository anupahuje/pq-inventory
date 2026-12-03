# pq-inventory

Open-source, self-hosted inventory of public-key cryptography (RSA, elliptic curve), ranked by what to fix first, with a fix for each finding. Owner: Manish Varma (GitHub: mvdmanish4).

## Read first

- `docs/SCOPE.md`: scope, what is confirmed vs inferred, and the acceptance checklist. Update its status columns as work lands.
- `docs/ARCHITECTURE.md`: pipeline, `CryptoAsset` contract, profile format, repo layout.

## Current state (2026-12-03)

- Public repo `mvdmanish4/pq-inventory` on `main`. Go, Apache-2.0, name confirmed.
- Done: `internal/asset`, policy engine, three profiles (updated for NSA PP-26-4956).
- In progress: `external` collector, then reporters and CLI (`scan`, `doctor`, `init`).
- See docs/SCOPE.md section 6 for the acceptance checklist and its status.

## Next steps

1. Finish `external`, reporters, CLI. Then a domains-only test scan on a domain Manish names.
2. `repo`, `github`, `gcp` collectors; CBOM, SARIF, `--fail-on` with baseline, GitHub Action, fix recipes, release binaries.
3. Run against Manish's test project and review for false positives. Keep target names and reports out of git.

## Rules

- Read-only against every scanned system. No telemetry.
- Never write private key bytes or secrets to any output; add a test for this.
- Every policy rule cites a source and states whether it rests on guidance or inference. That P-256/X25519/Ed25519 are not approved is guidance (PP-26-4956 p.1); that they are weakened by a classical attack is an inference, not a confirmed break. Rules carry both (`basis`, `rationale_basis`).
- Never put the names of test targets (domains, orgs, cloud projects) in code, docs, fixtures or commit messages.
- Only scan assets Manish owns or is authorized to scan.
