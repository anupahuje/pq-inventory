# Getting started

```sh
go install github.com/mvdmanish4/pq-inventory/cmd/pq-inventory@latest
pq-inventory serve --open
```

1. **Connect a source:** Domains, GitHub, Google Cloud or a file, on the Connections page.
2. **Scan:** runs automatically, or use **Scan all now**.
3. **Fix what you can:** start with Critical, then High. Each finding shows the fix.
4. **Tag what matters:** tag critical systems with labels, repo topics or `~/.pq-inventory/pq-inventory.yaml`, so they rank first:

```yaml
owners:
  - match: "api.example.com"
    tags: [critical, long-lived-data]
```
