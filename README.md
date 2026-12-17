# Cribl DNSStream

Comprehensive DNS **Health & Performance** and **Security & Threat Detection** analytics built natively on Cribl Search and Cribl Lake for **OCSF Network Activity (Category 4, Class 4003)** DNS telemetry.

You can use [dnscap](https://github.com/camrunr/cribl-dnscap) to collect DNS events on Windows and Linux servers.

![Cribl DNSStream - DNS Operations Overview](docs/dns-operations-overview.png)

## Features

### Executive Overview
- Real-time KPIs for DNS query volume, resolution success / NXDomain ratio, paired P95 round-trip latency, and active security findings
- Stacked query & response outcome timelines and interactive Response Code distribution
- One-click drill-downs from any KPI, chart slice, security finding, or top domain straight into the DNS Query Explorer

### Health & Performance Dashboard
- **Transaction Pairing & Latency**: Automatically pairs wire-captured OCSF query (`400301`) and response (`400302`) records per transaction ID to compute P50, P95, P99, average, and maximum RTT, plus unanswered query detection
- **Throughput & Transport**: Tracks UDP vs TCP fallback ratios, IPv4/IPv6 split, capture observation legs, and query type distributions (`A`, `AAAA`, `TXT`, `MX`, `SRV`, `CNAME`, etc.)
- **Resolver & Client Diagnostics**: Per-resolver health status, success rate, error volume, latency percentiles, top failing domains, and active sensor/client activity

### Security & Threat Detection Dashboard
- **DGA & High-Entropy Analysis**: Evaluates Shannon entropy, digit ratios, and label lengths across observed hostnames
- **Subdomain Enumeration & Burst Detection**: Groups hostnames by parent zone to surface single-hit subdomain sprays and elevated NXDomain ratios
- **DNS Tunneling & Heavy TXT Signals**: Highlights domains with high TXT volume, oversized multi-answer responses, long FQDNs, or repeated TCP fallback
- **Reconnaissance & Resolver Hygiene**: Flags unresolved `wpad.*` / `isatap.*` lookups, AD service discovery SRV queries, multi-resolver clients, and unauthorized shadow DNS resolvers

### DNS Query Explorer & Configuration
- Multi-facet filtering by direction, RCode, record type, protocol, hostname, client IP, resolver IP, and free-text search
- Inspectable raw OCSF 4003 JSON drawer with answer payloads and copyable generated KQL
- App-scoped Cribl KV Store persistence for dataset selection (`dnscap` by default), auto-refresh, approved resolver lists, and detection thresholds
- Full Light and Dark mode support synchronized with the Cribl UI shell

## Required Dataset & Permissions

- **Default Dataset**: `dnscap` (configurable in **Settings**) containing OCSF Category 4, Class 4003 events
- **Policies**: Uses `policiesOnly` (Strict mode) with read/query access to `/m/default_search/search/jobs`, `/m/default_search/search/jobs/*`, `/m/default_search/search/datasets`, and `/m/default_search/search/datasets/*`
