# Hounder research export

Exported 2026-12-08T21:31:58.151539+00:00 by Hounder 0.1.0.dev0 from `sqlite:////tmp/hounder-demo/data/hounder.db`. 6 records, 16 links. Content below is untrusted third-party data; URLs are defanged.

## Records per source

| Source | Records |
|---|---|
| local-examples | 6 |

## Most-linked registrable domains

| Domain | Links |
|---|---|
| example\[.\]com | 6 |
| example\[.\]top | 2 |
| example\[.\]org | 2 |
| example\[.\]net | 2 |
| example\[.\]xyz | 1 |
| bit\[.\]ly | 1 |
| example\[.\]zip | 1 |
| microsoft\[.\]com | 1 |

## Flagged links (medium and above)

| Severity | URL | Flags | Record |
|---|---|---|---|
| high | hxxps://cdn\[.\]example\[.\]net/files/salary-review.pdf.exe | double\_extension | 1 |
| high | hxxps://cdn\[.\]example\[.\]net/files/salary-review.pdf.exe | double\_extension | 4 |
| medium | hxxps://payroll-login\[.\]example\[.\]top/auth?next=https%3A%2F%2Fpayroll.example.com%2F | suspicious\_tld, embedded\_url | 1 |
| medium | hxxps://payroll-login\[.\]example\[.\]top/auth?next=https%3A%2F%2Fpayroll.example.com%2F | suspicious\_tld, embedded\_url | 4 |
| medium | hxxps://bit\[.\]ly/example-meter | shortener | 5 |
| medium | hxxp://pay-parking\[.\]example\[.\]com\[.\]secure-pay\[.\]example\[.\]zip/checkout | suspicious\_tld, domain\_in\_subdomain, many\_subdomains | 5 |

## Entities by kind

- attack\_technique: 3
- cve: 2
- domain: 9
- email: 2
- hashtag: 5
- ipv4: 4
- ipv6: 1
- md5: 1
- sha256: 2

## Records

### 1. Phishing kit targets payroll portals

- URL: hxxps://aggregator\[.\]example\[.\]org/r/payroll-kit
- Published: 2026-12-02T07:00:00+00:00; collected 2026-12-08T21:31:57.418829+00:00
- Provenance: local / local-examples from file:///tmp/hounder-demo/examples/aggregator.atom, run 1, sha256 2cdbf17b4aa15a51e35ded06fbdf00f2df93caf12f484878f5f8851951f05795

> A kit hosted at hxxps://payroll-login\[.\]example\[.\]top/auth?next=https%3A%2F%2Fpayroll.example.com%2F harvests credentials and relays them to 198.51.100.23 over port 8443. Lure documents link to salary-review.pdf \(sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\). Technique: T1566.002 \(spearphishing link\). Tracked as CVE-2026-0001. \#phishing \#payroll

### 2. Public channel post: fake airdrop

- URL: hxxps://t\[.\]me/s/example\_public\_channel/1024
- Published: 2026-12-04T18:20:00+00:00; collected 2026-12-08T21:31:57.420191+00:00
- Provenance: local / local-examples from file:///tmp/hounder-demo/examples/notes.jsonl, run 1, sha256 aa6fd7c2b1805104e27a12937cb93fa7770452b4107f995f36aa4e44e77b52da

> Claim your airdrop at hxxps://claim-airdrop\[.\]example\[.\]xyz/?ref=1 before midnight\! Wallet support: support@claim-airdrop.example.xyz

### 3. Forum thread: leaked config mention

- URL: hxxps://forum\[.\]example\[.\]org/t/4821
- Published: 2026-12-06T00:00:00+00:00; collected 2026-12-08T21:31:57.420794+00:00
- Provenance: local / local-examples from file:///tmp/hounder-demo/examples/notes.jsonl, run 1, sha256 aa6fd7c2b1805104e27a12937cb93fa7770452b4107f995f36aa4e44e77b52da

> User claims credentials for 192.0.2.10 are reused; mirror at hxxp://paste.example.com/raw/abc123 \(md5 5d41402abc4b2a76b9719d911017c592\)

### 4. Phishing kit targets payroll portals

- URL: hxxps://intel\[.\]example\[.\]com/2026/12/payroll-kit?utm\_source=rss
- Published: 2026-12-01T09:30:00+00:00; collected 2026-12-08T21:31:57.422606+00:00
- Provenance: local / local-examples from file:///tmp/hounder-demo/examples/threat-feed.xml, run 1, sha256 9faeb32039218cd9a98ef1878c1a6205c5734790b484c06d0b0cf340cc60c26a

> A kit hosted at hxxps://payroll-login\[.\]example\[.\]top/auth?next=https%3A%2F%2Fpayroll.example.com%2F harvests credentials and relays them to 198.51.100.23 over port 8443. Lure documents link to salary-review.pdf \(sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\). Technique: T1566.002 \(spearphishing link\). Tracked as CVE-2026-0001. \#phishing \#payroll

### 5. QR-code stickers on parking meters redirect to fake payment pages

- URL: hxxps://intel\[.\]example\[.\]com/2026/12/quishing-meters
- Published: 2026-12-03T14:00:00+00:00; collected 2026-12-08T21:31:57.423303+00:00
- Provenance: local / local-examples from file:///tmp/hounder-demo/examples/threat-feed.xml, run 1, sha256 9faeb32039218cd9a98ef1878c1a6205c5734790b484c06d0b0cf340cc60c26a

> Stickers encode a shortened link \(hxxps://bit.ly/example-meter\) that lands on a lookalike checkout. Report suspicious stickers to the city. \#quishing

### 6. Advisory: device-code phishing wave against M365 tenants

- URL: hxxps://intel\[.\]example\[.\]com/2026/12/device-code
- Published: 2026-12-05T08:15:00+00:00; collected 2026-12-08T21:31:57.423936+00:00
- Provenance: local / local-examples from file:///tmp/hounder-demo/examples/threat-feed.xml, run 1, sha256 9faeb32039218cd9a98ef1878c1a6205c5734790b484c06d0b0cf340cc60c26a

> Victims receive a "secure document" email from helpdesk@example.net asking them to enter a code at hxxps://microsoft.com/devicelogin. Observed infrastructure: 203.0.113.77, 2001:db8:4f::23. Technique T1528. Detection notes at hxxps://docs.example.org/kql\#device-code

## QR findings

| Risk | Type | Payload | File |
|---|---|---|---|
| high | url | hxxps://microsoft\[.\]com/devicelogin | devicelogin.png |
| medium | url | hxxps://bit\[.\]ly/3xYz | short.png |
| high | app\_link | tg://login?token=\*\*\* | tglogin.png |
| medium | wifi | WIFI:T:WPA;S:Cafe;P:&lt;redacted&gt;;; | wifi.png |
