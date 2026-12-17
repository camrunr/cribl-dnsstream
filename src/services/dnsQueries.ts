import type { DnsAppSettings, TimeScopeValue } from '../types/dns';

function escapeKqlString(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/** Sentinel meaning "no resolver filter" */
export const ALL_RESOLVERS = 'all';

/** Base OCSF Category 4 Class 4003 filter pushed directly into the cribl scan clause.
 *  An active resolver filter is also pushed into the scan clause so it prunes early. */
export function buildBaseQuery(settings: DnsAppSettings, resolver?: string): string {
  const ds = escapeKqlString(settings.dataset.trim() || 'dnscap');
  const resolverTerm =
    resolver && resolver !== ALL_RESOLVERS
      ? ` dst_endpoint.ip="${escapeKqlString(resolver)}"`
      : '';
  if (settings.ocsfFilterEnabled) {
    return `cribl dataset="${ds}" category_uid=4 class_uid=4003${resolverTerm}`;
  }
  return `cribl dataset="${ds}"${resolverTerm}`;
}

/** Cheap discovery query for the resolver filter dropdown — always runs off the
 *  unfiltered base so the option list stays complete while a filter is active. */
export function buildResolverListQuery(settings: DnsAppSettings): string {
  return `${buildBaseQuery(settings)} | summarize cnt=count() by resolver=dst_endpoint.ip | sort by cnt desc | limit 50`;
}

/** Resolve one TimeScope bound to epoch seconds: number, 'now'/'', or '-Nu' offset */
function resolveBoundEpoch(bound: string | number, nowSec: number): number | null {
  if (typeof bound === 'number') return bound;
  const t = bound.trim();
  if (t === 'now' || t === '') return nowSec;
  const m = /^-(?<num>\d+)(?<unit>[smhdw])$/.exec(t);
  if (!m?.groups) return null;
  const mult = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }[m.groups.unit] ?? 0;
  return nowSec - Number(m.groups.num) * mult;
}

/** Resolve the active TimeScope's span in seconds (null if unresolvable).
 *  Uses both bounds so offset windows like "-75h to -74h" span 1h, not 75h. */
function resolveSpanSeconds(timeScope: TimeScopeValue): number | null {
  const nowSec = Math.floor(Date.now() / 1000);
  const earliest = resolveBoundEpoch(timeScope.earliest, nowSec);
  const latest = resolveBoundEpoch(timeScope.latest, nowSec);
  if (earliest === null || latest === null || latest <= earliest) return null;
  return Math.max(60, latest - earliest);
}

/** Choose a KQL bin interval for the active TimeScope, targeting roughly
 *  60–300 chart points: 1h window → 1m bins, 24h → 5m, 1w → 1h. */
export function selectBinInterval(timeScope: TimeScopeValue): string {
  const spanSec = resolveSpanSeconds(timeScope);
  if (spanSec === null) return '15m';
  const spanMin = spanSec / 60;
  if (spanMin <= 15) return '10s';
  if (spanMin <= 30) return '30s';
  if (spanMin <= 60) return '1m';
  if (spanMin <= 180) return '2m';
  if (spanMin <= 1440) return '5m';
  if (spanMin <= 4320) return '15m';
  if (spanMin <= 10080) return '1h';
  if (spanMin <= 43200) return '4h';
  return '1d';
}

export function buildSummaryQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} | summarize total=count(), queries=countif(activity_id==1), responses=countif(activity_id==2), noerror=countif(activity_id==2 and rcode=="NoError"), nxdomain=countif(activity_id==2 and rcode=="NXDomain"), servfail=countif(activity_id==2 and rcode=="ServFail"), refused=countif(activity_id==2 and rcode=="Refused"), other_err=countif(activity_id==2 and isnotnull(rcode) and rcode!="" and rcode!="NoError" and rcode!="NXDomain"), tcp=countif(connection_info.protocol_name=="tcp"), udp=countif(connection_info.protocol_name=="udp"), txt=countif(query.type=="TXT" and activity_id==1), wpad=countif(activity_id==1 and (query.hostname startswith "wpad." or query.hostname startswith "isatap.")), ipv6=countif(connection_info.protocol_ver_id==6), distinct_src=dcount(src_endpoint.ip), distinct_dst=dcount(dst_endpoint.ip), distinct_hosts=dcount(query.hostname), distinct_sensors=dcount(metadata.product.uid), earliest=min(_time), latest=max(_time)`;
}

export function buildTimeSeriesQuery(
  settings: DnsAppSettings,
  timeScope: TimeScopeValue,
  resolver?: string,
): string {
  const interval = selectBinInterval(timeScope);
  return `${buildBaseQuery(settings, resolver)} | summarize queries=countif(activity_id==1), responses=countif(activity_id==2), noerror=countif(activity_id==2 and rcode=="NoError"), nxdomain=countif(activity_id==2 and rcode=="NXDomain"), other_err=countif(activity_id==2 and isnotnull(rcode) and rcode!="" and rcode!="NoError" and rcode!="NXDomain"), tcp=countif(connection_info.protocol_name=="tcp"), txt=countif(query.type=="TXT" and activity_id==1), wpad=countif(activity_id==1 and (query.hostname startswith "wpad." or query.hostname startswith "isatap.")) by bucket=bin(_time, ${interval}) | sort by bucket asc`;
}

// query_time/response_time are 0 (not null) on the event leg that lacks them,
// so plain min()/max() would pull in epoch-zero and yield epoch-sized "RTTs".
// minif/maxif with > 0 restrict each side to real epoch-ms timestamps.
// Combines latency percentiles and query/response pairing into a single scan
// to avoid running two identical high-cardinality transaction group-bys.
export function buildLatencyAndPairingSummaryQuery(
  settings: DnsAppSettings,
  resolver?: string,
): string {
  const validPair =
    'q_cnt > 0 and r_cnt > 0 and isnotnull(q_time) and isnotnull(r_time) and r_time >= q_time';
  const rttExpr = `iff(${validPair}, r_time - q_time, null)`;
  return `${buildBaseQuery(settings, resolver)} | summarize q_time=minif(query_time, query_time > 0), r_time=maxif(response_time, response_time > 0), q_cnt=countif(activity_id==1), r_cnt=countif(activity_id==2) by tx=query.packet_uid, src=src_endpoint.ip, sport=src_endpoint.port, host=query.hostname | summarize total_tx=count(), paired=countif(q_cnt > 0 and r_cnt > 0), rtt_paired=countif(${validPair}), unanswered=countif(q_cnt > 0 and r_cnt == 0), orphan_resp=countif(q_cnt == 0 and r_cnt > 0), p50=percentile(${rttExpr}, 50), p95=percentile(${rttExpr}, 95), p99=percentile(${rttExpr}, 99), avg_ms=avg(${rttExpr}), max_ms=max(${rttExpr})`;
}

export function buildLatencyTimeSeriesQuery(
  settings: DnsAppSettings,
  timeScope: TimeScopeValue,
  resolver?: string,
): string {
  const interval = selectBinInterval(timeScope);
  return `${buildBaseQuery(settings, resolver)} | summarize q_time=minif(query_time, query_time > 0), r_time=maxif(response_time, response_time > 0), q_cnt=countif(activity_id==1), r_cnt=countif(activity_id==2), tx_time=min(_time) by tx=query.packet_uid, src=src_endpoint.ip, sport=src_endpoint.port, host=query.hostname | where q_cnt > 0 and r_cnt > 0 and isnotnull(q_time) and isnotnull(r_time) and r_time >= q_time | summarize p50=percentile(r_time - q_time, 50), p95=percentile(r_time - q_time, 95), max_ms=max(r_time - q_time), avg_ms=avg(r_time - q_time), pairs=count() by bucket=bin(tx_time, ${interval}) | sort by bucket asc`;
}

export function buildRcodeBreakdownQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} activity_id=2 rcode!="" | where isnotnull(rcode) | summarize cnt=count() by rcode, rcode_id | sort by cnt desc`;
}

export function buildQueryTypeBreakdownQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} activity_id=1 query.type!="" | where isnotnull(query.type) | summarize cnt=count(), tcp=countif(connection_info.protocol_name=="tcp"), udp=countif(connection_info.protocol_name=="udp") by qtype=query.type | sort by cnt desc | limit 20`;
}

export function buildTransportBreakdownQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} | summarize cnt=count() by proto=connection_info.protocol_name, ip_ver=connection_info.protocol_ver_id, obs_leg=unmapped.observation_leg | sort by cnt desc`;
}

export function buildResolversQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} | summarize queries=countif(activity_id==1), responses=countif(activity_id==2), noerror=countif(activity_id==2 and rcode=="NoError"), nxdomain=countif(activity_id==2 and rcode=="NXDomain"), errors=countif(activity_id==2 and isnotnull(rcode) and rcode!="" and rcode!="NoError"), tcp=countif(connection_info.protocol_name=="tcp"), clients=dcount(src_endpoint.ip) by resolver=dst_endpoint.ip, port=dst_endpoint.port | sort by queries desc | limit 30`;
}

export function buildResolverLatencyQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} | summarize q_time=minif(query_time, query_time > 0), r_time=maxif(response_time, response_time > 0), q_cnt=countif(activity_id==1), r_cnt=countif(activity_id==2) by tx=query.packet_uid, src=src_endpoint.ip, sport=src_endpoint.port, host=query.hostname, resolver=dst_endpoint.ip | where q_cnt > 0 and r_cnt > 0 and isnotnull(q_time) and isnotnull(r_time) and r_time >= q_time | summarize paired=count(), p50=percentile(r_time - q_time, 50), p95=percentile(r_time - q_time, 95), avg_ms=avg(r_time - q_time), max_ms=max(r_time - q_time) by resolver | sort by paired desc | limit 30`;
}

export function buildClientsQuery(settings: DnsAppSettings, resolver?: string): string {
  return `${buildBaseQuery(settings, resolver)} | summarize queries=countif(activity_id==1), responses=countif(activity_id==2), noerror=countif(activity_id==2 and rcode=="NoError"), nxdomain=countif(activity_id==2 and rcode=="NXDomain"), other_err=countif(activity_id==2 and isnotnull(rcode) and rcode!="" and rcode!="NoError" and rcode!="NXDomain"), tcp=countif(connection_info.protocol_name=="tcp"), txt=countif(query.type=="TXT" and activity_id==1), distinct_domains=dcount(query.hostname), distinct_resolvers=dcount(dst_endpoint.ip), last_seen=max(_time) by src_ip=src_endpoint.ip, sensor=metadata.product.uid | sort by queries desc | limit 50`;
}

// Avoid array_length(answers): Search v2 lacks a native v2 array_length() on Parquet lists,
// which forces a ~30x slower fallback that also zeroes nested struct columns (tcp/txt/clients/types).
// Counting `"rdata":` keys inside extract_json("$.answers", _raw) stays 100% in Search v2.
export function buildDomainsQuery(settings: DnsAppSettings, limit = 300, resolver?: string): string {
  const answersJson = 'extract_json("$.answers", _raw)';
  const answerCountExpr = `iff(activity_id==2, toint(coalesce((strlen(${answersJson}) - strlen(replace_regex(${answersJson}, '"rdata":', ''))) / 8, 0)), 0)`;
  return `${buildBaseQuery(settings, resolver)} | summarize queries=countif(activity_id==1), responses=countif(activity_id==2), noerror=countif(activity_id==2 and rcode=="NoError"), nxdomain=countif(activity_id==2 and rcode=="NXDomain"), other_err=countif(activity_id==2 and isnotnull(rcode) and rcode!="" and rcode!="NoError" and rcode!="NXDomain"), tcp=countif(connection_info.protocol_name=="tcp"), txt=countif(query.type=="TXT" and activity_id==1), clients=dcount(src_endpoint.ip), max_answers=max(${answerCountExpr}), types=values(query.type) by hostname=query.hostname | sort by queries desc | limit ${limit}`;
}

/** Resolve the midpoint of the active TimeScope as epoch seconds (null if unresolvable) */
export function resolveMidpointEpoch(timeScope: TimeScopeValue): number | null {
  const nowSec = Math.floor(Date.now() / 1000);
  const earliest = resolveBoundEpoch(timeScope.earliest, nowSec);
  const latest = resolveBoundEpoch(timeScope.latest, nowSec);
  if (earliest === null || latest === null || latest <= earliest) return null;
  return Math.floor((earliest + latest) / 2);
}

// Feeds the Overview registered-domain panels (common / rising / NXDomain / rare).
// Counts per full hostname split at the window midpoint; client-side rollup to
// registered domain happens in aggregateRegisteredDomains(). The high limit keeps
// the rare long tail intact — truncation only kicks in on very high-cardinality windows,
// and sort by queries desc keeps the common/rising panels exact when it does.
export function buildDomainTrendQuery(
  settings: DnsAppSettings,
  timeScope: TimeScopeValue,
  limit = 2000,
  resolver?: string,
): string {
  const mid = resolveMidpointEpoch(timeScope);
  const trendCols =
    mid !== null
      ? `, early=countif(activity_id==1 and _time < ${mid}), late=countif(activity_id==1 and _time >= ${mid})`
      : '';
  return `${buildBaseQuery(settings, resolver)} | summarize queries=countif(activity_id==1)${trendCols}, nxdomain=countif(activity_id==2 and rcode=="NXDomain") by hostname=query.hostname | sort by queries desc | limit ${limit}`;
}

export function buildFailingDomainsQuery(
  settings: DnsAppSettings,
  limit = 100,
  resolver?: string,
): string {
  return `${buildBaseQuery(settings, resolver)} activity_id=2 rcode!="NoError" rcode!="" | where isnotnull(rcode) | summarize cnt=count(), clients=dcount(src_endpoint.ip) by hostname=query.hostname, rcode, qtype=query.type | sort by cnt desc | limit ${limit}`;
}

export interface ExplorerFilters {
  search?: string;
  hostname?: string;
  src?: string;
  dst?: string;
  rcode?: string;
  qtype?: string;
  proto?: string;
  activity?: string; // '1' | '2' | ''
}

export function buildExplorerQuery(
  settings: DnsAppSettings,
  filters: ExplorerFilters,
  limit = 200,
  resolver?: string,
): string {
  // An explicit Explorer dst filter overrides the global resolver filter
  const effectiveResolver = filters.dst ? undefined : resolver;
  const inlineTerms: string[] = [];
  const whereClauses: string[] = [];

  if (filters.activity === '1') inlineTerms.push('activity_id=1');
  if (filters.activity === '2') inlineTerms.push('activity_id=2');

  if (filters.rcode) {
    inlineTerms.push(`rcode="${escapeKqlString(filters.rcode)}"`);
  }
  if (filters.qtype) {
    inlineTerms.push(`query.type="${escapeKqlString(filters.qtype)}"`);
  }
  if (filters.proto) {
    inlineTerms.push(`connection_info.protocol_name="${escapeKqlString(filters.proto)}"`);
  }
  if (filters.src) {
    inlineTerms.push(`src_endpoint.ip="${escapeKqlString(filters.src)}"`);
  }
  if (filters.dst) {
    inlineTerms.push(`dst_endpoint.ip="${escapeKqlString(filters.dst)}"`);
  }
  if (filters.hostname) {
    inlineTerms.push(`query.hostname="${escapeKqlString(filters.hostname)}"`);
  }
  if (filters.search?.trim()) {
    const q = escapeKqlString(filters.search.trim());
    whereClauses.push(
      `(query.hostname contains "${q}" or src_endpoint.ip contains "${q}" or dst_endpoint.ip contains "${q}" or rcode contains "${q}" or query.type contains "${q}" or metadata.product.uid contains "${q}")`,
    );
  }

  const inlinePart = inlineTerms.length > 0 ? ` ${inlineTerms.join(' ')}` : '';
  const wherePipe = whereClauses.length > 0 ? ` | where ${whereClauses.join(' and ')}` : '';
  return `${buildBaseQuery(settings, effectiveResolver)}${inlinePart}${wherePipe} | project _time, activity_id, type_uid, src_ip=src_endpoint.ip, src_port=src_endpoint.port, dst_ip=dst_endpoint.ip, dst_port=dst_endpoint.port, hostname=query.hostname, qtype=query.type, qclass=query.class, opcode_id=query.opcode_id, packet_uid=query.packet_uid, rcode, rcode_id, answers, proto=connection_info.protocol_name, ip_ver=connection_info.protocol_ver_id, query_time, response_time, sensor=metadata.product.uid, obs_leg=unmapped.observation_leg, capture_if=unmapped.capture_interface, session_id=unmapped.capture_session_id, _raw | sort by _time desc | limit ${limit}`;
}
