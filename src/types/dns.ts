export type TimeRangeMode = 'relative' | 'absolute';

export interface TimeScopeValue {
  mode: TimeRangeMode;
  /** Relative token such as "-1h", "-24h", "-7d" or epoch seconds for absolute */
  earliest: string | number;
  latest: string | number;
  /** Human-readable preset key if a quick range is selected */
  presetKey?: string;
  /** Display label for named ranges */
  label?: string;
  /** Timezone display mode */
  timezoneMode: 'local' | 'utc';
}

export interface DnsAppSettings {
  dataset: string;
  ocsfFilterEnabled: boolean;
  autoRefreshSec: number; // 0 = off
  nxdomainWarnPct: number;
  nxdomainCritPct: number;
  latencyWarnMs: number;
  entropyThreshold: number;
  minLabelLenSuspect: number;
  enumSubdomainThreshold: number;
  internalZones: string[];
  approvedResolvers: string[];
}

export const DEFAULT_SETTINGS: DnsAppSettings = {
  dataset: 'dnscap',
  ocsfFilterEnabled: true,
  autoRefreshSec: 0,
  nxdomainWarnPct: 10,
  nxdomainCritPct: 20,
  latencyWarnMs: 50,
  entropyThreshold: 3.4,
  minLabelLenSuspect: 28,
  enumSubdomainThreshold: 10,
  internalZones: ['corp.example.test', 'example.test', 'collector.test', 'local', 'internal'],
  approvedResolvers: [],
};

export const DEFAULT_TIMESCOPE: TimeScopeValue = {
  mode: 'relative',
  earliest: '-24h',
  latest: 'now',
  presetKey: '24h',
  label: 'Last 24 hours',
  timezoneMode: 'local',
};

export interface DnsSummaryRow {
  total: number;
  queries: number;
  responses: number;
  noerror: number;
  nxdomain: number;
  servfail: number;
  refused: number;
  other_err: number;
  tcp: number;
  udp: number;
  txt: number;
  wpad: number;
  ipv6: number;
  distinct_src: number;
  distinct_dst: number;
  distinct_hosts: number;
  distinct_sensors: number;
  earliest?: number;
  latest?: number;
}

export interface DnsTimeSeriesPoint {
  bucket: number; // unix epoch seconds
  queries: number;
  responses: number;
  noerror: number;
  nxdomain: number;
  other_err: number;
  tcp: number;
  txt: number;
  wpad: number;
}

export interface DnsLatencySummary {
  paired: number;
  p50: number;
  p95: number;
  p99: number;
  avg_ms: number;
  max_ms: number;
}

export interface DnsUnansweredSummary {
  total_tx: number;
  paired: number;
  unanswered: number;
  orphan_resp: number;
}

export interface DnsLatencyPoint {
  bucket: number;
  p50: number;
  p95: number;
  max_ms: number;
  avg_ms: number;
  pairs: number;
}

export interface DnsRcodeRow {
  rcode: string;
  rcode_id: number | null;
  cnt: number;
}

export interface DnsQueryTypeRow {
  qtype: string;
  cnt: number;
  tcp: number;
  udp: number;
}

export interface DnsTransportRow {
  proto: string;
  ip_ver: number | null;
  obs_leg: string;
  cnt: number;
}

export interface DnsResolverRow {
  resolver: string;
  port: number | null;
  queries: number;
  responses: number;
  noerror: number;
  nxdomain: number;
  errors: number;
  tcp: number;
  clients: number;
}

export interface DnsResolverLatencyRow {
  resolver: string;
  p50: number;
  p95: number;
  avg_ms: number;
  max_ms: number;
  paired: number;
}

export interface DnsClientRow {
  src_ip: string;
  sensor: string;
  queries: number;
  responses: number;
  noerror: number;
  nxdomain: number;
  other_err: number;
  tcp: number;
  txt: number;
  distinct_domains: number;
  distinct_resolvers: number;
  last_seen: number;
}

export interface DnsDomainRow {
  hostname: string;
  queries: number;
  responses: number;
  noerror: number;
  nxdomain: number;
  other_err: number;
  tcp: number;
  txt: number;
  clients: number;
  max_answers: number;
  types: string[] | string;
}

export interface DnsFailingDomainRow {
  hostname: string;
  rcode: string;
  qtype: string;
  cnt: number;
  clients: number;
}

export interface DnsAnswer {
  rdata?: string;
  type?: string;
  ttl?: number;
  class?: string;
}

export interface DnsRawEvent {
  _time: number;
  activity_id?: number;
  type_uid?: number;
  src_ip?: string;
  src_port?: number;
  dst_ip?: string;
  dst_port?: number;
  hostname?: string;
  qtype?: string;
  qclass?: string;
  opcode_id?: number;
  packet_uid?: number;
  rcode?: string;
  rcode_id?: number;
  answers?: DnsAnswer[];
  proto?: string;
  ip_ver?: number;
  query_time?: number;
  response_time?: number;
  sensor?: string;
  obs_leg?: string;
  capture_if?: string;
  session_id?: string;
  _raw?: string;
}

export type RiskSeverity = 'critical' | 'warning' | 'info';

export interface SecurityFinding {
  id: string;
  category: 'DGA / Entropy' | 'Subdomain Enumeration' | 'Tunneling / TXT' | 'Reconnaissance' | 'Resolver Hygiene' | 'High NXDomain';
  severity: RiskSeverity;
  indicator: string;
  evidence: string;
  count: number;
  drilldownParams: Record<string, string>;
}

export interface EntropySuspect {
  id: string;
  hostname: string;
  baseDomain: string;
  entropy: number;
  maxLabelLength: number;
  totalLength: number;
  digitRatio: number;
  queries: number;
  nxdomain: number;
  risk: RiskSeverity;
  reason: string;
}

export interface SubdomainEnumZone {
  id: string;
  baseDomain: string;
  uniqueSubdomains: number;
  singleHitSubdomains: number;
  totalQueries: number;
  nxdomainCount: number;
  nxdomainPct: number;
  txtQueries: number;
  tcpEvents: number;
  sampleSubdomains: string[];
  risk: RiskSeverity;
}

export interface TunnelingCandidate {
  id: string;
  hostname: string;
  txtQueries: number;
  totalQueries: number;
  tcpEvents: number;
  maxAnswers: number;
  hostnameLength: number;
  entropy: number;
  risk: RiskSeverity;
  reason: string;
}
