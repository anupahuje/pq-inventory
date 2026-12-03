# pq-inventory

Open-source, self-hosted inventory of the public-key cryptography you depend on, ranked by what to fix first and how.

**Status:** pre-alpha. Design docs only; no scanner code yet.

## Why

On December 2, 2026 the NSA advised an immediate move to post-quantum cryptography, citing findings disclosed by frontier AI companies. The first step in every piece of guidance is the same: find out where you use RSA and elliptic-curve cryptography. Most teams cannot answer that today.

`pq-inventory` answers it. You run it yourself, with your own read-only credentials. Nothing leaves your machine.

## What it does

1. **Discovers** public-key crypto across external endpoints, code, cloud accounts, and GitHub.
2. **Classifies** each use against a versioned policy profile (for example `interim-2026-12` or `cnsa-2.0`).
3. **Prioritizes** by algorithm risk, exposure, and how hard the fix is.
4. **Reports** each finding with a concrete fix, as Markdown, JSON, CycloneDX CBOM, and SARIF.

## Planned usage

```
pq-inventory scan \
  --domains example.com,api.example.com \
  --repo ./my-service \
  --github my-org \
  --gcp my-project \
  --profile interim-2026-12
```

Every input is optional. A domains-only scan needs no credentials.

## Docs

- [Scope and acceptance checklist](docs/SCOPE.md)
- [Architecture](docs/ARCHITECTURE.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
