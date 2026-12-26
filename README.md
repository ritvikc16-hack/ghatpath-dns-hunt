# Task 3: Threat Hunt in DNS Logs

## Scope & Environment
- Dataset: Ghatpath Coach Lines HQ DNS log (`logs/dns-hq.jsonl.gz`), **16–22 November 2026** (IST).
- Totals: **82,834 records**, **3 damaged lines** (`2026-11-16 00:00:07+05:30` to `2026-11-22 23:59:48+05:30`).
- Workflow: Strictly offline; no live DNS lookups, pings, scans, or external log uploads.

## Top 20 Domains (Before Filtering)
1. `gcl.internal` (14,531)
2. `fastcdn.example` (14,200)
3. `ghatpath.example` (11,509)
4. `officecloud.example` (7,704)
5. `avshield.example` (6,430)
6. `jobsbatmya360.example` (3,474)
7. `typeface.example` (3,014)
8. `gaonportal.example` (1,594)
9. `hoteltools.example` (1,085)
10. `cloudsync-backup.example` (1,063)
11. `osvendor.example` (1,017)
12. `browsercorp.example` (1,008)
13. `osupdates.example` (852)
14. `lodgestore.example` (832)
15. `sahyapay.example` (744)
16. `rasoi-club.example` (610)
17. `paysetu.example` (600)
18. `vaultbox.example` (574)
19. `fleettrack.example` (524)
20. `yogakatta.example` (509)

## Top 10 Client IPs
1. `10.10.2.40` (2,121)
2. `10.10.5.11` (2,118)
3. `10.10.5.12` (2,108)
4. `10.10.2.49` (2,060)
5. `10.10.2.46` (2,035)
6. `10.10.2.42` (2,021)
7. `10.10.2.37` (1,995)
8. `10.10.2.31` (1,994)
9. `10.10.2.39` (1,991)
10. `10.10.2.47` (1,990)

## Top Unlisted Domains (After Removing `network/known_services.csv`)
- `jobsbatmya360.example` (3,474)
- `gaonportal.example` (1,594)
- `hoteltools.example` (1,085)
- `cloudsync-backup.example` (1,063)
- `lodgestore.example` (832)
- `sahyapay.example` (744)
- `rasoi-club.example` (610)
- `yogakatta.example` (509)
- `tax-world.example` (452)
- `print-duniya.example` (394)

## Finding (H3 — Potential DNS Tunnelling)
During the 16–22 November 2026 offline DNS hunt across 82,834 HQ records (3 damaged lines), **HQ-SRV-RPT01** (static IP `10.10.5.21`, Head office, Kolhapur — reporting server for nightly sales reports) generated 1,063 queries to `cloudsync-backup.example` after removing `network/known_services.csv`. All recorded hits occurred between **2026-11-21 01:11:41 IST** and **2026-11-21 02:35:17 IST** with a median gap of **4.7 seconds** and `A`/`TXT` `NOERROR` responses. Instead of normal backup lookups, the queries used long, sequential, encoded-looking subdomains (such as `00000.k7q2.t...`, `00001.k7q2.t...`, `00002.k7q2.t...`) typical of DNS tunnelling or covert data exfiltration. Because `HQ-SRV-RPT01` handles nightly sales reports, an overnight burst of this size is especially suspicious. Without decoding or publishing the payload contents, the next step is to verify whether any authorized backup job uses `cloudsync-backup.example`, isolate or inspect `HQ-SRV-RPT01` offline for unauthorized tasks, and recommend resolver-level blocking and `TXT`/label-length alerting.
