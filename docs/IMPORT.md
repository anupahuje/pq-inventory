# Importing systems pq-inventory cannot read

Some systems have no API pq-inventory can read: Wi-Fi, IPsec and VPN appliances, HSMs, switches and other network gear. You declare them in a CSV or YAML file, or load a CycloneDX CBOM from another tool, and they are classified, ranked and given fixes like everything else.

Imported assets have source `import` and confidence `medium`: they are what you declared, not what pq-inventory observed.

## How to import

1. Download a template from **Connections → Import a file** (or copy `templates/import-wifi.csv` or `templates/import-appliances.csv` from the repository).
2. Replace the example rows with your systems. Use one row per system and algorithm. A system that uses RSA for its certificate and ECDH for key exchange is two rows.
3. Upload it under **Connections → Import a file**, or choose **Or watch a file on this machine** and give its path, so it is read again whenever you edit it.

An uploaded file is copied into `<data dir>/imports/` with mode 0600. Uploading a file with the same name again replaces the earlier upload. Disconnecting removes the copy and everything read from it.

The file is read locally. Nothing in it is sent anywhere.

## Columns

| Column | Required | Values |
|---|---|---|
| `name` | yes | What you call the system, for example `corp-wifi RADIUS server certificate`. |
| `system_type` | no | `wifi`, `ipsec`, `appliance`, `hsm`, `vpn`, `other`. Default `other`. |
| `algorithm` | yes, unless `certificate_pem` is given | Any common spelling: `RSA`, `RSA-2048`, `P-256`, `secp384r1`, `ECDSA-P384`, `Ed25519`, `X25519`, `DH group 14`, `ML-KEM-768`, `ML-DSA-65`. Names are normalized. |
| `key_bits` | no | Key size in bits. Needed for `RSA`, `DSA` and `DH` when the algorithm name has no size. |
| `usage` | no | `key-exchange`, `signature`, `certificate`, `key-wrap`, `host-key`, `token-signing`, `code-signing`, `protocol`, `library`. The default depends on `system_type`: `certificate` for `wifi` and `appliance`, `key-exchange` for `ipsec` and `vpn`, `signature` for `hsm` and `other`. |
| `product`, `version` | no | Vendor product and firmware or software version. Shown with the finding, and useful when the fix is an upgrade. |
| `location` | no | Hostname, address or site. Default `import://<system_type>/<name>`. Owners rules in `pq-inventory.yaml` match on this. |
| `exposure` | no | `internet`, `internal`, `unknown`. Default `unknown`. Internet-facing systems rank higher. |
| `tags` | no | Comma-separated: `critical`, `long-lived-data`, `widely-depended-on`. Each raises priority. |
| `notes` | no | Free text, kept with the finding. |
| `certificate_pem` | no | The system's certificate in PEM form. See below. |

Lines that start with `#` are ignored in CSV. A row that cannot be used (unknown value, no algorithm) is skipped and listed in the report notes with its row number. The other rows are still imported.

## Certificates

If you paste a certificate into `certificate_pem`, pq-inventory reads the key algorithm, key size, public-key fingerprint, subject, issuer, signature algorithm and expiry from it. You can then leave `algorithm` and `key_bits` empty. The usage defaults to `certificate`.

- Only the first certificate in the cell is used. Chain certificates after it are counted and ignored. Add a row for the issuing CA if you want it tracked.
- The PEM text is not stored. Only the facts above are.
- **Never paste a private key.** A row that contains one, in any column, is ignored and nothing from it is stored. The dashboard refuses to store an uploaded file that contains a private key.

In CSV, put the PEM in double quotes so that it can span lines.

## YAML

The same fields work as YAML keys. Use a list, or a `systems:` key holding a list. `tags` can be a list.

```yaml
systems:
  - system_type: wifi
    name: corp-wifi RADIUS server certificate
    product: FreeRADIUS
    version: "3.2.5"
    location: radius01.example.com:1812
    exposure: internal
    tags: [widely-depended-on]
    certificate_pem: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
  - system_type: ipsec
    name: site-to-site tunnel hq-dc1
    location: vpn1.example.com
    usage: key-exchange
    algorithm: DH group 14
    key_bits: 2048
    exposure: internet
    tags: [long-lived-data]
```

## Wi-Fi: what to list

Public-key cryptography appears in several places in an enterprise Wi-Fi network. List each one you have.

**WPA2-Enterprise and WPA3-Enterprise (802.1X).** Clients authenticate through a RADIUS server using an EAP method.

| What | Where to find it | Row |
|---|---|---|
| RADIUS server certificate | The certificate configured for EAP on the RADIUS server (FreeRADIUS `eap` module, Windows NPS, a cloud RADIUS service). Every client validates it. | `usage: certificate`, tag `widely-depended-on`. Paste it into `certificate_pem`. |
| Issuing CA | The CA that signs the RADIUS server certificate and, for EAP-TLS, the client certificates. | `usage: certificate`, usually tag `critical`. |
| Client certificates (EAP-TLS only) | Issued per device by your MDM or internal PKI. One row for the profile is enough. | `usage: certificate`, with the key type the MDM profile requests. |
| EAP-TLS key exchange | The TLS groups the RADIUS server accepts inside EAP (the server's TLS settings). | `usage: key-exchange`, for example `ECDH-P256` or `X25519`. |

PEAP and EAP-TTLS also use the RADIUS server certificate and a TLS key exchange, so the first, second and fourth rows apply. They have no client certificates.

WPA3-Enterprise 192-bit mode restricts EAP-TLS to P-384 for ECDHE and ECDSA, or RSA of at least 3072 bits. If you run that mode, list those algorithms.

**WPA3-Personal (SAE).** SAE runs a key exchange over an elliptic-curve group. Group 19 (P-256) is the mandatory default. List it as `usage: key-exchange`, `algorithm: ECDH-P256`, unless your access points are configured for another group.

**WPA2-Personal (PSK).** The handshake uses no public-key cryptography, so there is nothing to list for it.

**Management interfaces.** The controller and access points usually have an HTTPS certificate and an SSH host key. List them with `system_type: appliance` (`usage: certificate` and `usage: host-key`).

For a finding on Wi-Fi the fix is usually in two parts: what you control now (the RADIUS server certificate, the CA and the TLS settings of the RADIUS server) and what depends on the vendor (firmware support in access points and client devices). Record the product and version so the report can say which is which.

## CycloneDX CBOM

A CycloneDX cryptography bill of materials (JSON, spec 1.6 or later) can be imported the same way: upload the `.json` file, or watch it by path. This is the way to bring in results from another scanner or a vendor tool.

- Each `cryptographic-asset` component with public-key cryptography becomes an asset: algorithms (by name, `parameterSetIdentifier` and `curve`; `kem` and `key-agree` primitives count as key exchange), certificates (algorithm taken from `subjectPublicKeyRef` or `signatureAlgorithmRef`), keys under `related-crypto-material`, and TLS versions under `protocol`.
- Each `evidence.occurrences` location becomes its own asset. A component without one gets the location `cbom://<file>/<bom-ref>`.
- Symmetric ciphers and hashes are skipped and counted in a note.
- A CBOM written by `pq-inventory scan --format cbom` imports without loss: its `pq-inventory:` properties carry the algorithm, usage, exposure and public-key fingerprint.
- A file that contains a PEM private key is refused as a whole, and nothing from it is stored.

