import type {
  DnsAppSettings,
  DnsClientRow,
  DnsDomainRow,
  DnsDomainTrendRow,
  DnsResolverRow,
  DnsSummaryRow,
  EntropySuspect,
  RegisteredDomainStat,
  RiskSeverity,
  SecurityFinding,
  SubdomainEnumZone,
  TunnelingCandidate,
} from '../types/dns';

/** Shannon entropy in bits per character */
export function shannonEntropy(input: string): number {
  if (!input || input.length <= 1) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'co.jp',
  'com.br',
  'example.test',
  'corp.example.test',
]);

/** Extract parent zone / registrable base domain */
export function extractBaseDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastThree = parts.slice(-3).join('.');
  if (MULTI_PART_TLDS.has(lastThree)) {
    return lastThree;
  }
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

/** Roll per-hostname trend rows up to registrable base domain with raw counts */
export function aggregateRegisteredDomains(rows: DnsDomainTrendRow[]): RegisteredDomainStat[] {
  const byDomain = new Map<
    string,
    { queries: number; early: number; late: number; nxdomain: number; hostnames: number }
  >();

  for (const row of rows) {
    const host = (row.hostname ?? '').trim().toLowerCase();
    if (!host) continue;
    const domain = extractBaseDomain(host);
    const entry = byDomain.get(domain) ?? { queries: 0, early: 0, late: 0, nxdomain: 0, hostnames: 0 };
    entry.queries += row.queries ?? 0;
    entry.early += row.early ?? 0;
    entry.late += row.late ?? 0;
    entry.nxdomain += row.nxdomain ?? 0;
    entry.hostnames += 1;
    byDomain.set(domain, entry);
  }

  const stats: RegisteredDomainStat[] = [];
  for (const [domain, s] of byDomain.entries()) {
    stats.push({ domain, ...s, delta: s.late - s.early });
  }
  return stats;
}

/** Extract the left-most subdomain portion relative to base domain */
export function extractSubdomainPrefix(hostname: string, baseDomain: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (clean === baseDomain) return '';
  if (clean.endsWith(`.${baseDomain}`)) {
    return clean.slice(0, -(baseDomain.length + 1));
  }
  const idx = clean.indexOf('.');
  return idx > 0 ? clean.slice(0, idx) : clean;
}

export function isInternalDomain(hostname: string, internalZones: string[]): boolean {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  return internalZones.some((zone) => {
    const z = zone.toLowerCase().trim().replace(/^\.+/, '');
    if (!z) return false;
    return clean === z || clean.endsWith(`.${z}`);
  });
}

/** Normalize an ignore pattern: lowercase, trimmed, no trailing dots */
export function normalizeIgnorePattern(pattern: string): string {
  return pattern.toLowerCase().trim().replace(/\.+$/, '');
}

/**
 * Test a hostname against ignore patterns.
 * `*.apple.com` matches apple.com and every subdomain; a bare `apple.com` matches exactly apple.com.
 */
export function isHostnameIgnored(hostname: string, ignoredDomains: string[]): boolean {
  if (!ignoredDomains.length) return false;
  const host = normalizeIgnorePattern(hostname);
  if (!host) return false;
  return ignoredDomains.some((raw) => {
    const pattern = normalizeIgnorePattern(raw);
    if (!pattern) return false;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      return !!suffix && (host === suffix || host.endsWith(`.${suffix}`));
    }
    return host === pattern;
  });
}

/** Build the wildcard ignore pattern covering a hostname's registrable base domain */
export function buildIgnorePatternForHost(hostname: string): string {
  const clean = normalizeIgnorePattern(hostname).replace(/^\*\./, '');
  return clean ? `*.${extractBaseDomain(clean)}` : '';
}

/** Drop domain rows matching the ignore list before running security analytics */
export function filterIgnoredDomains(domains: DnsDomainRow[], ignoredDomains: string[]): DnsDomainRow[] {
  if (!ignoredDomains.length) return domains;
  return domains.filter((d) => !isHostnameIgnored(d.hostname ?? '', ignoredDomains));
}

export function normalizeTypes(types: string[] | string | undefined): string[] {
  if (!types) return [];
  if (Array.isArray(types)) return types.filter(Boolean);
  return [types].filter(Boolean);
}

/** Detect high-entropy, long-label, or DGA-like hostnames */
export function analyzeEntropySuspects(
  domains: DnsDomainRow[],
  settings: DnsAppSettings,
): EntropySuspect[] {
  const suspects: EntropySuspect[] = [];

  for (const d of domains) {
    const host = (d.hostname ?? '').trim();
    if (!host) continue;
    const baseDomain = extractBaseDomain(host);
    const sub = extractSubdomainPrefix(host, baseDomain);
    const target = sub || host.split('.')[0] || host;
    const labels = host.split('.').filter(Boolean);
    const maxLabelLength = labels.reduce((acc, l) => Math.max(acc, l.length), 0);
    const cleanTarget = target.replace(/[.-]/g, '');
    const entropy = shannonEntropy(cleanTarget);
    const digitCount = (cleanTarget.match(/\d/g) ?? []).length;
    const digitRatio = cleanTarget.length > 0 ? digitCount / cleanTarget.length : 0;

    const reasons: string[] = [];
    if (entropy >= settings.entropyThreshold && cleanTarget.length >= 8) {
      reasons.push(`High entropy (${entropy.toFixed(2)} bits)`);
    }
    if (maxLabelLength >= settings.minLabelLenSuspect) {
      reasons.push(`Long label (${maxLabelLength} chars)`);
    }
    if (host.length >= 60) {
      reasons.push(`Long FQDN (${host.length} chars)`);
    }
    if (digitRatio >= 0.4 && cleanTarget.length >= 6 && d.nxdomain > 0) {
      reasons.push(`Random/numeric NXDomain (${Math.round(digitRatio * 100)}% digits)`);
    }

    if (reasons.length === 0) continue;

    let risk: RiskSeverity = 'info';
    if (
      (entropy >= settings.entropyThreshold + 0.5 && cleanTarget.length >= 12) ||
      maxLabelLength >= 40 ||
      (d.nxdomain > 0 && entropy >= settings.entropyThreshold)
    ) {
      risk = 'critical';
    } else if (
      entropy >= settings.entropyThreshold ||
      maxLabelLength >= settings.minLabelLenSuspect ||
      (digitRatio >= 0.4 && d.nxdomain > 0)
    ) {
      risk = 'warning';
    }

    suspects.push({
      id: host,
      hostname: host,
      baseDomain,
      entropy: Number(entropy.toFixed(2)),
      maxLabelLength,
      totalLength: host.length,
      digitRatio: Number((digitRatio * 100).toFixed(0)),
      queries: d.queries ?? 0,
      nxdomain: d.nxdomain ?? 0,
      risk,
      reason: reasons.join(' · '),
    });
  }

  return suspects.sort((a, b) => {
    const rank = { critical: 3, warning: 2, info: 1 };
    if (rank[b.risk] !== rank[a.risk]) return rank[b.risk] - rank[a.risk];
    if (b.entropy !== a.entropy) return b.entropy - a.entropy;
    return b.nxdomain - a.nxdomain;
  });
}

/** Group domains by base zone to detect subdomain enumeration / DGA bursts */
export function analyzeSubdomainEnumeration(
  domains: DnsDomainRow[],
  settings: DnsAppSettings,
): SubdomainEnumZone[] {
  const byZone = new Map<
    string,
    {
      subdomains: Set<string>;
      singleHit: number;
      totalQueries: number;
      nxdomainCount: number;
      responses: number;
      txtQueries: number;
      tcpEvents: number;
      samples: string[];
    }
  >();

  for (const d of domains) {
    const host = (d.hostname ?? '').trim().toLowerCase();
    if (!host) continue;
    const base = extractBaseDomain(host);
    const entry = byZone.get(base) ?? {
      subdomains: new Set<string>(),
      singleHit: 0,
      totalQueries: 0,
      nxdomainCount: 0,
      responses: 0,
      txtQueries: 0,
      tcpEvents: 0,
      samples: [],
    };
    entry.subdomains.add(host);
    if ((d.queries ?? 0) <= 2) {
      entry.singleHit += 1;
      if (entry.samples.length < 4 && host !== base) {
        entry.samples.push(host);
      }
    }
    entry.totalQueries += d.queries ?? 0;
    entry.nxdomainCount += d.nxdomain ?? 0;
    entry.responses += d.responses ?? 0;
    entry.txtQueries += d.txt ?? 0;
    entry.tcpEvents += d.tcp ?? 0;
    byZone.set(base, entry);
  }

  const zones: SubdomainEnumZone[] = [];
  for (const [baseDomain, stats] of byZone.entries()) {
    const uniqueSubdomains = stats.subdomains.size;
    const nxdomainPct =
      stats.responses > 0 ? (stats.nxdomainCount / stats.responses) * 100 : 0;

    let risk: RiskSeverity = 'info';
    if (
      uniqueSubdomains >= settings.enumSubdomainThreshold * 2 ||
      (stats.singleHit >= settings.enumSubdomainThreshold && nxdomainPct >= settings.nxdomainWarnPct)
    ) {
      risk = 'critical';
    } else if (
      uniqueSubdomains >= settings.enumSubdomainThreshold ||
      nxdomainPct >= settings.nxdomainWarnPct
    ) {
      risk = 'warning';
    }

    zones.push({
      id: baseDomain,
      baseDomain,
      uniqueSubdomains,
      singleHitSubdomains: stats.singleHit,
      totalQueries: stats.totalQueries,
      nxdomainCount: stats.nxdomainCount,
      nxdomainPct: Number(nxdomainPct.toFixed(1)),
      txtQueries: stats.txtQueries,
      tcpEvents: stats.tcpEvents,
      sampleSubdomains: stats.samples,
      risk,
    });
  }

  return zones.sort((a, b) => b.uniqueSubdomains - a.uniqueSubdomains || b.nxdomainCount - a.nxdomainCount);
}

/** Detect potential DNS tunneling / heavy TXT & TCP payload domains */
export function analyzeTunnelingCandidates(
  domains: DnsDomainRow[],
  settings: DnsAppSettings,
): TunnelingCandidate[] {
  const candidates: TunnelingCandidate[] = [];

  for (const d of domains) {
    const host = (d.hostname ?? '').trim();
    if (!host) continue;
    const types = normalizeTypes(d.types);
    const hasTxtOrNull = (d.txt ?? 0) > 0 || types.includes('TXT') || types.includes('NULL');
    const tcp = d.tcp ?? 0;
    const maxAnswers = d.max_answers ?? 0;
    const base = extractBaseDomain(host);
    const sub = extractSubdomainPrefix(host, base);
    const ent = shannonEntropy((sub || host).replace(/[.-]/g, ''));

    if (!hasTxtOrNull && tcp === 0 && host.length < 50 && maxAnswers < 10) continue;

    const reasons: string[] = [];
    if ((d.txt ?? 0) > 0) reasons.push(`${d.txt} TXT queries`);
    if (maxAnswers >= 10) reasons.push(`Large response (${maxAnswers} answers)`);
    if (tcp > 0) reasons.push(`TCP fallback (${tcp} events)`);
    if (host.length >= 50) reasons.push(`Long FQDN (${host.length} chars)`);

    let risk: RiskSeverity = 'info';
    if (
      (d.txt >= 20 && tcp > 0) ||
      maxAnswers >= 15 ||
      (host.length >= 60 && ent >= settings.entropyThreshold)
    ) {
      risk = 'critical';
    } else if (d.txt >= 10 || tcp >= 10 || maxAnswers >= 8) {
      risk = 'warning';
    }

    candidates.push({
      id: host,
      hostname: host,
      txtQueries: d.txt ?? 0,
      totalQueries: d.queries ?? 0,
      tcpEvents: tcp,
      maxAnswers,
      hostnameLength: host.length,
      entropy: Number(ent.toFixed(2)),
      risk,
      reason: reasons.join(' · '),
    });
  }

  return candidates.sort(
    (a, b) => b.txtQueries - a.txtQueries || b.maxAnswers - a.maxAnswers || b.tcpEvents - a.tcpEvents,
  );
}

/** Build consolidated actionable security findings */
export function buildSecurityFindings(
  summary: DnsSummaryRow | null,
  domains: DnsDomainRow[],
  resolvers: DnsResolverRow[],
  clients: DnsClientRow[],
  settings: DnsAppSettings,
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  // 1. Overall NXDomain ratio check
  if (summary && summary.responses > 0) {
    const nxPct = (summary.nxdomain / summary.responses) * 100;
    if (nxPct >= settings.nxdomainWarnPct) {
      findings.push({
        id: 'overall-nxdomain',
        category: 'High NXDomain',
        severity: nxPct >= settings.nxdomainCritPct ? 'critical' : 'warning',
        indicator: `${nxPct.toFixed(1)}% NXDomain rate`,
        evidence: `${summary.nxdomain.toLocaleString()} of ${summary.responses.toLocaleString()} DNS responses returned NXDomain (threshold ${settings.nxdomainWarnPct}%).`,
        count: summary.nxdomain,
        drilldownParams: { rcode: 'NXDomain' },
      });
    }
  }

  // 2. WPAD / ISATAP / LLMNR poisoning risk
  for (const d of domains) {
    const h = (d.hostname ?? '').toLowerCase();
    if (h.startsWith('wpad.') || h.startsWith('isatap.')) {
      findings.push({
        id: `recon-wpad-${h}`,
        category: 'Reconnaissance',
        severity: d.nxdomain > 0 ? 'critical' : 'warning',
        indicator: h,
        evidence: `WPAD/ISATAP lookup detected (${d.queries} queries, ${d.nxdomain} NXDomain). Unresolved WPAD queries expose hosts to MITM proxy hijacking.`,
        count: d.queries,
        drilldownParams: { hostname: h },
      });
    } else if (h.startsWith('_ldap.') || h.startsWith('_kerberos.') || h.startsWith('_gc.')) {
      findings.push({
        id: `recon-ad-${h}`,
        category: 'Reconnaissance',
        severity: 'info',
        indicator: h,
        evidence: `Active Directory service discovery SRV lookup (${d.queries} queries across ${d.clients} client${d.clients === 1 ? '' : 's'}).`,
        count: d.queries,
        drilldownParams: { hostname: h },
      });
    }
  }

  // 3. Subdomain enumeration / DGA burst zones
  const enumZones = analyzeSubdomainEnumeration(domains, settings);
  for (const z of enumZones) {
    if (z.risk === 'critical' || z.singleHitSubdomains >= settings.enumSubdomainThreshold) {
      findings.push({
        id: `enum-${z.baseDomain}`,
        category: 'Subdomain Enumeration',
        severity: z.risk,
        indicator: `*.${z.baseDomain}`,
        evidence: `${z.uniqueSubdomains} unique hostnames (${z.singleHitSubdomains} low-frequency / single-hit, ${z.nxdomainPct}% NXDomain). Samples: ${z.sampleSubdomains.slice(0, 2).join(', ') || z.baseDomain}.`,
        count: z.uniqueSubdomains,
        drilldownParams: { hostname: `*.${z.baseDomain}`, rcode: 'NXDomain' },
      });
    }
  }

  // 4. Heavy TXT / Large answer / TCP fallback tunneling signals
  const tunnels = analyzeTunnelingCandidates(domains, settings);
  for (const t of tunnels.slice(0, 5)) {
    if (t.risk === 'critical' || t.risk === 'warning') {
      findings.push({
        id: `tunnel-${t.hostname}`,
        category: 'Tunneling / TXT',
        severity: t.risk,
        indicator: t.hostname,
        evidence: `${t.reason}. Inspect TXT payloads and TCP fallback transfers for data exfiltration or C2 channels.`,
        count: t.txtQueries || t.tcpEvents,
        drilldownParams: { hostname: t.hostname, qtype: t.txtQueries > 0 ? 'TXT' : '' },
      });
    }
  }

  // 5. Shadow / unapproved DNS resolvers (if user configured approvedResolvers in Settings)
  if (settings.approvedResolvers.length > 0) {
    const approved = new Set(settings.approvedResolvers.map((r) => r.trim()));
    for (const r of resolvers) {
      if (r.resolver && !approved.has(r.resolver)) {
        findings.push({
          id: `shadow-resolver-${r.resolver}`,
          category: 'Resolver Hygiene',
          severity: 'critical',
          indicator: r.resolver,
          evidence: `Unapproved DNS resolver received ${r.queries.toLocaleString()} queries from ${r.clients} client(s) on port ${r.port ?? 53}.`,
          count: r.queries,
          drilldownParams: { dst: r.resolver },
        });
      }
    }
  }

  // 6. Clients contacting multiple resolvers or high NXDomain rate
  for (const c of clients) {
    const nxPct = c.responses > 0 ? (c.nxdomain / c.responses) * 100 : 0;
    if (c.distinct_resolvers >= 3) {
      findings.push({
        id: `multi-resolver-${c.src_ip}`,
        category: 'Resolver Hygiene',
        severity: 'warning',
        indicator: c.src_ip,
        evidence: `Client queried ${c.distinct_resolvers} distinct DNS resolvers (${c.queries.toLocaleString()} total queries). Verify resolver policy compliance.`,
        count: c.distinct_resolvers,
        drilldownParams: { src: c.src_ip },
      });
    } else if (c.nxdomain >= 20 && nxPct >= settings.nxdomainWarnPct) {
      findings.push({
        id: `client-nx-${c.src_ip}`,
        category: 'High NXDomain',
        severity: nxPct >= settings.nxdomainCritPct ? 'critical' : 'warning',
        indicator: c.src_ip,
        evidence: `Client generated ${c.nxdomain.toLocaleString()} NXDomain responses (${nxPct.toFixed(1)}%) across ${c.distinct_domains} domains.`,
        count: c.nxdomain,
        drilldownParams: { src: c.src_ip, rcode: 'NXDomain' },
      });
    }
  }

  // Sort by severity then count
  const order = { critical: 3, warning: 2, info: 1 };
  return findings.sort((a, b) => order[b.severity] - order[a.severity] || b.count - a.count);
}

export function formatCompactNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '--';
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}K`;
  return Math.round(value).toLocaleString();
}

export function formatPercent(numerator: number, denominator: number): string {
  if (!denominator || denominator <= 0) return '0.0%';
  return `${((numerator / denominator) * 100).toFixed(1)}%`;
}

export function formatLatencyMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return '--';
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 10) return `${ms.toFixed(1)} ms`;
  return `${Math.round(ms).toLocaleString()} ms`;
}

export function formatTimestamp(
  epochSeconds: number | null | undefined,
  timezoneMode: 'local' | 'utc' = 'local',
): string {
  if (!epochSeconds) return '--';
  const ms = epochSeconds > 1e12 ? epochSeconds : epochSeconds * 1000;
  const date = new Date(ms);
  const opts: Intl.DateTimeFormatOptions = {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone: timezoneMode === 'utc' ? 'UTC' : undefined,
  };
  return new Intl.DateTimeFormat('en-CA', opts).format(date).replace(',', '');
}

export function formatShortTime(
  epochSeconds: number,
  timezoneMode: 'local' | 'utc' = 'local',
): string {
  const ms = epochSeconds > 1e12 ? epochSeconds : epochSeconds * 1000;
  const date = new Date(ms);
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: timezoneMode === 'utc' ? 'UTC' : undefined,
  }).format(date);
}
