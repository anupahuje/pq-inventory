# pq-inventory

Open-source, self-hosted inventory of public-key cryptography (RSA, elliptic curve), ranked by what to fix first, with a fix for each finding. Owner: Manish Varma (GitHub: mvdmanish4).

## Read first

- `docs/SCOPE.md`: scope, what is confirmed vs inferred, and the acceptance checklist. Update its status columns as work lands.
- `docs/ARCHITECTURE.md`: pipeline, `CryptoAsset` contract, profile format, repo layout.

## Current state (2026-12-02)

- Docs only. No scanner code yet.
- Git repo not initialized. GitHub repo `mvdmanish4/pq-inventory` (public) not created.
- Open decisions in SCOPE.md section 7: language (Go proposed), name, license (Apache-2.0 proposed).

## Next steps

1. `git init -b main`, commit, then `gh repo create mvdmanish4/pq-inventory --public --source=. --push`.
2. Confirm the open decisions with Manish.
3. Build in this order: `internal/asset` and policy engine with the three profiles, then the `external` collector, then Markdown and JSON reporters. After that: `repo`, `github`, `gcp` collectors, CBOM and SARIF.
4. Run against a real test project that Manish names (domains, a GitHub org, a GCP project) and review for false positives.

## Rules

- Read-only against every scanned system. No telemetry.
- Never write private key bytes or secrets to any output; add a test for this.
- Every policy rule cites a source and states whether it rests on guidance or inference. The claim that 256-bit elliptic curves are weakened is an inference, not a confirmed break.
- Only scan assets Manish owns or is authorized to scan.
