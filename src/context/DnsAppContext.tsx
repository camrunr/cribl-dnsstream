import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { kvDelete, kvGet, kvSet } from '../services/kvStore';
import { normalizeIgnorePattern } from '../utils/dnsSecurity';
import { runCriblSearch } from '../services/criblSearch';
import {
  ALL_RESOLVERS,
  buildClientsQuery,
  buildDomainsQuery,
  buildDomainTrendQuery,
  buildFailingDomainsQuery,
  buildLatencyAndPairingSummaryQuery,
  buildLatencyTimeSeriesQuery,
  buildQueryTypeBreakdownQuery,
  buildRcodeBreakdownQuery,
  buildResolverLatencyQuery,
  buildResolverListQuery,
  buildResolversQuery,
  buildSummaryQuery,
  buildTimeSeriesQuery,
  buildTransportBreakdownQuery,
} from '../services/dnsQueries';
import {
  DEFAULT_SETTINGS,
  DEFAULT_TIMESCOPE,
  type DnsAppSettings,
  type DnsClientRow,
  type DnsDomainRow,
  type DnsDomainTrendRow,
  type DnsFailingDomainRow,
  type DnsLatencyPoint,
  type DnsLatencySummary,
  type DnsQueryTypeRow,
  type DnsRcodeRow,
  type DnsResolverLatencyRow,
  type DnsResolverRow,
  type DnsSummaryRow,
  type DnsTimeSeriesPoint,
  type DnsTransportRow,
  type DnsUnansweredSummary,
  makeDefaultTimeScope,
  type TimeScopeValue,
} from '../types/dns';

const KV_SETTINGS_KEY = 'dnsstream/settings';
const KV_RESOLVER_FILTER_KEY = 'dnsstream/resolver-filter';
const KV_RESOLVERS_KEY = 'dnsstream/resolvers';
const KV_IGNORED_DOMAINS_KEY = 'dnsstream/ignored-domains';

// While a resolver filter is active, re-discover the full list at most this often
const RESOLVER_DISCOVERY_MIN_INTERVAL_MS = 5 * 60_000;

function mergeResolverLists(...lists: string[][]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of lists) {
    for (const entry of list) {
      const v = String(entry ?? '').trim();
      if (!v || seen.has(v)) continue;
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

export interface TelemetryData {
  summary: DnsSummaryRow | null;
  timeSeries: DnsTimeSeriesPoint[];
  latencySummary: DnsLatencySummary | null;
  unansweredSummary: DnsUnansweredSummary | null;
  latencySeries: DnsLatencyPoint[];
  rcodes: DnsRcodeRow[];
  queryTypes: DnsQueryTypeRow[];
  transports: DnsTransportRow[];
  resolvers: DnsResolverRow[];
  resolverLatencies: DnsResolverLatencyRow[];
  clients: DnsClientRow[];
  domains: DnsDomainRow[];
  domainTrends: DnsDomainTrendRow[];
  failingDomains: DnsFailingDomainRow[];
}

const EMPTY_TELEMETRY: TelemetryData = {
  summary: null,
  timeSeries: [],
  latencySummary: null,
  unansweredSummary: null,
  latencySeries: [],
  rcodes: [],
  queryTypes: [],
  transports: [],
  resolvers: [],
  resolverLatencies: [],
  clients: [],
  domains: [],
  domainTrends: [],
  failingDomains: [],
};

interface DnsAppContextValue {
  settings: DnsAppSettings;
  settingsLoaded: boolean;
  timeScope: TimeScopeValue;
  setTimeScope: (next: TimeScopeValue) => void;
  /** Active resolver filter: an IP, or ALL_RESOLVERS ('all') */
  resolverFilter: string;
  setResolverFilter: (next: string) => void;
  /** Cached union of every resolver IP seen; feeds the filter dropdown */
  knownResolvers: string[];
  /** Persisted ignore patterns (e.g. "*.apple.com") hidden from security alerts */
  ignoredDomains: string[];
  ignoreDomain: (pattern: string) => void;
  unignoreDomain: (pattern: string) => void;
  saveSettings: (next: DnsAppSettings) => Promise<boolean>;
  resetSettings: () => Promise<boolean>;
  telemetry: TelemetryData;
  isLoading: boolean;
  isRefreshing: boolean;
  error: string | null;
  partialErrors: string[];
  lastUpdated: Date | null;
  refresh: () => void;
  refreshNonce: number;
}

const DnsAppContext = createContext<DnsAppContextValue | null>(null);

function normalizeSummary(row: Record<string, unknown> | undefined): DnsSummaryRow | null {
  if (!row) return null;
  const num = (k: string) => Number(row[k] ?? 0) || 0;
  return {
    total: num('total'),
    queries: num('queries'),
    responses: num('responses'),
    noerror: num('noerror'),
    nxdomain: num('nxdomain'),
    servfail: num('servfail'),
    refused: num('refused'),
    other_err: num('other_err'),
    tcp: num('tcp'),
    udp: num('udp'),
    txt: num('txt'),
    wpad: num('wpad'),
    ipv6: num('ipv6'),
    distinct_src: num('distinct_src'),
    distinct_dst: num('distinct_dst'),
    distinct_hosts: num('distinct_hosts'),
    distinct_sensors: num('distinct_sensors'),
    earliest: row.earliest ? Number(row.earliest) : undefined,
    latest: row.latest ? Number(row.latest) : undefined,
  };
}

export function DnsAppProvider({ children }: { children: React.ReactNode }) {
  const [settings, setSettings] = useState<DnsAppSettings>(DEFAULT_SETTINGS);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [timeScope, setTimeScopeState] = useState<TimeScopeValue>(DEFAULT_TIMESCOPE);
  const [resolverFilter, setResolverFilterState] = useState<string>(ALL_RESOLVERS);
  const [knownResolvers, setKnownResolvers] = useState<string[]>([]);
  const [ignoredDomains, setIgnoredDomains] = useState<string[]>([]);
  const [telemetry, setTelemetry] = useState<TelemetryData>(EMPTY_TELEMETRY);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [partialErrors, setPartialErrors] = useState<string[]>([]);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const hasLoadedOnce = useRef(false);
  const lastScopeKey = useRef<string | null>(null);
  const lastResolverDiscovery = useRef(0);

  // Hydrate persisted settings, time scope, resolver filter, and the cached
  // resolver list from Cribl KV Store — the dropdown is usable before any search returns
  useEffect(() => {
    let active = true;
    async function hydrate() {
      const [savedSettings, savedFilter, savedResolvers, savedIgnores] = await Promise.all([
        kvGet<Partial<DnsAppSettings>>(KV_SETTINGS_KEY),
        kvGet<string>(KV_RESOLVER_FILTER_KEY),
        kvGet<string[]>(KV_RESOLVERS_KEY),
        kvGet<string[]>(KV_IGNORED_DOMAINS_KEY),
      ]);
      if (!active) return;
      if (typeof savedFilter === 'string' && savedFilter.trim()) {
        setResolverFilterState(savedFilter.trim());
      }
      if (Array.isArray(savedResolvers)) {
        setKnownResolvers(mergeResolverLists(savedResolvers));
      }
      if (Array.isArray(savedIgnores)) {
        setIgnoredDomains(
          Array.from(new Set(savedIgnores.map((p) => normalizeIgnorePattern(String(p ?? ''))).filter(Boolean))),
        );
      }
      if (savedSettings && typeof savedSettings === 'object') {
        const merged: DnsAppSettings = {
          ...DEFAULT_SETTINGS,
          ...savedSettings,
          internalZones: Array.isArray(savedSettings.internalZones)
            ? savedSettings.internalZones
            : DEFAULT_SETTINGS.internalZones,
          approvedResolvers: Array.isArray(savedSettings.approvedResolvers)
            ? savedSettings.approvedResolvers
            : DEFAULT_SETTINGS.approvedResolvers,
        };
        setSettings(merged);
        setTimeScopeState(makeDefaultTimeScope(merged.defaultWindow));
      }
      setSettingsLoaded(true);
    }
    void hydrate();
    return () => {
      active = false;
    };
  }, []);

  // Time scope changes from the picker are session-local; the persisted
  // Settings default window determines what the app loads with
  const setTimeScope = useCallback((next: TimeScopeValue) => {
    setTimeScopeState(next);
  }, []);

  const setResolverFilter = useCallback((next: string) => {
    const v = next.trim() || ALL_RESOLVERS;
    setResolverFilterState(v);
    void kvSet(KV_RESOLVER_FILTER_KEY, v);
  }, []);

  // Union freshly-seen resolvers into the cached list; persist only on change
  const absorbResolvers = useCallback((fresh: string[]) => {
    setKnownResolvers((prev) => {
      const merged = mergeResolverLists(fresh, prev);
      if (merged.length === prev.length && merged.every((v, i) => v === prev[i])) {
        return prev;
      }
      void kvSet(KV_RESOLVERS_KEY, merged);
      return merged;
    });
  }, []);

  // Ignore-list updates persist immediately but deliberately stay out of the
  // telemetry useEffect deps — alerts are filtered client-side, no re-query needed
  const ignoreDomain = useCallback((pattern: string) => {
    const p = normalizeIgnorePattern(pattern);
    if (!p) return;
    setIgnoredDomains((prev) => {
      if (prev.includes(p)) return prev;
      const next = [...prev, p];
      void kvSet(KV_IGNORED_DOMAINS_KEY, next);
      return next;
    });
  }, []);

  const unignoreDomain = useCallback((pattern: string) => {
    const p = normalizeIgnorePattern(pattern);
    setIgnoredDomains((prev) => {
      const next = prev.filter((x) => x !== p);
      if (next.length === prev.length) return prev;
      void kvSet(KV_IGNORED_DOMAINS_KEY, next);
      return next;
    });
  }, []);

  const saveSettings = useCallback(
    async (next: DnsAppSettings): Promise<boolean> => {
      const ok = await kvSet(KV_SETTINGS_KEY, next);
      if (next.defaultWindow !== settings.defaultWindow) {
        setTimeScopeState(makeDefaultTimeScope(next.defaultWindow));
      }
      setSettings(next);
      return ok;
    },
    [settings.defaultWindow],
  );

  const resetSettings = useCallback(async (): Promise<boolean> => {
    const ok = await kvDelete(KV_SETTINGS_KEY);
    setSettings(DEFAULT_SETTINGS);
    setTimeScopeState(makeDefaultTimeScope(DEFAULT_SETTINGS.defaultWindow));
    return ok;
  }, []);

  const refresh = useCallback(() => {
    setRefreshNonce((n) => n + 1);
  }, []);

  // Optional auto-refresh timer
  useEffect(() => {
    if (!settingsLoaded || !settings.autoRefreshSec || settings.autoRefreshSec <= 0) return;
    const id = window.setInterval(() => {
      setRefreshNonce((n) => n + 1);
    }, settings.autoRefreshSec * 1000);
    return () => window.clearInterval(id);
  }, [settings.autoRefreshSec, settingsLoaded]);

  // Execute unified telemetry queries whenever settings, timeScope, or refreshNonce change
  useEffect(() => {
    if (!settingsLoaded) return;

    const controller = new AbortController();
    const { signal } = controller;

    // A changed scope means the previous telemetry (and its bin interval) no longer
    // matches what's on screen — show skeletons instead of stale charts. Plain
    // refreshes of the same scope stay subtle via isRefreshing.
    const scopeKey = JSON.stringify([
      settings.dataset,
      settings.ocsfFilterEnabled,
      timeScope.earliest,
      timeScope.latest,
      resolverFilter,
    ]);

    async function loadAll() {
      if (!hasLoadedOnce.current || scopeKey !== lastScopeKey.current) {
        setIsLoading(true);
      } else {
        setIsRefreshing(true);
      }
      lastScopeKey.current = scopeKey;
      setError(null);
      setPartialErrors([]);

      const opts = { timeScope, signal };
      const errs: string[] = [];
      const resolver = resolverFilter === ALL_RESOLVERS ? undefined : resolverFilter;

      const safeRun = async <T,>(label: string, kql: string, limit = 300): Promise<T[]> => {
        try {
          const res = await runCriblSearch<T>(kql, { ...opts, limit });
          return res.rows;
        } catch (e) {
          if (signal.aborted) throw e;
          errs.push(`${label}: ${e instanceof Error ? e.message : String(e)}`);
          return [];
        }
      };

      try {
        interface LatencyAndPairingRow extends DnsUnansweredSummary {
          rtt_paired?: number;
          p50?: number | null;
          p95?: number | null;
          p99?: number | null;
          avg_ms?: number | null;
          max_ms?: number | null;
        }

        // Wave 1: Primary KPIs, traffic timeline, domains & breakdown (semaphore caps at 3 concurrent)
        const [
          summaryRows,
          timeSeriesRows,
          rcodeRows,
          qtypeRows,
          domainRows,
          domainTrendRows,
          latencyPairingRows,
          latencySeriesRows,
          resolverRows,
          resolverLatencyRows,
          transportRows,
          clientRows,
          failingDomainRows,
        ] = await Promise.all([
          safeRun<Record<string, unknown>>('Summary', buildSummaryQuery(settings, resolver), 10),
          safeRun<DnsTimeSeriesPoint>('Traffic Timeline', buildTimeSeriesQuery(settings, timeScope, resolver), 500),
          safeRun<DnsRcodeRow>('RCodes', buildRcodeBreakdownQuery(settings, resolver), 50),
          safeRun<DnsQueryTypeRow>('Query Types', buildQueryTypeBreakdownQuery(settings, resolver), 30),
          safeRun<DnsDomainRow>('Domains', buildDomainsQuery(settings, 300, resolver), 300),
          safeRun<DnsDomainTrendRow>(
            'Domain Trends',
            buildDomainTrendQuery(settings, timeScope, 2000, resolver),
            2000,
          ),
          safeRun<LatencyAndPairingRow>(
            'Latency & Pairing Summary',
            buildLatencyAndPairingSummaryQuery(settings, resolver),
            10,
          ),
          safeRun<DnsLatencyPoint>('Latency Timeline', buildLatencyTimeSeriesQuery(settings, timeScope, resolver), 500),
          safeRun<DnsResolverRow>('Resolvers', buildResolversQuery(settings, resolver), 50),
          safeRun<DnsResolverLatencyRow>('Resolver Latency', buildResolverLatencyQuery(settings, resolver), 50),
          safeRun<DnsTransportRow>('Transports', buildTransportBreakdownQuery(settings, resolver), 50),
          safeRun<DnsClientRow>('Clients', buildClientsQuery(settings, resolver), 100),
          safeRun<DnsFailingDomainRow>('Failing Domains', buildFailingDomainsQuery(settings, 100, resolver), 100),
        ]);

        if (signal.aborted) return;

        const summary = normalizeSummary(summaryRows[0]);
        const lpRow = latencyPairingRows[0];
        const latencySummary: DnsLatencySummary | null =
          lpRow && (lpRow.rtt_paired ?? 0) > 0
            ? {
                paired: Number(lpRow.rtt_paired ?? lpRow.paired ?? 0),
                p50: Number(lpRow.p50 ?? 0),
                p95: Number(lpRow.p95 ?? 0),
                p99: Number(lpRow.p99 ?? 0),
                avg_ms: Number(lpRow.avg_ms ?? 0),
                max_ms: Number(lpRow.max_ms ?? 0),
              }
            : null;
        const unansweredSummary: DnsUnansweredSummary | null = lpRow
          ? {
              total_tx: Number(lpRow.total_tx ?? 0),
              paired: Number(lpRow.paired ?? 0),
              unanswered: Number(lpRow.unanswered ?? 0),
              orphan_resp: Number(lpRow.orphan_resp ?? 0),
            }
          : null;

        if (errs.length >= 10 && !summary) {
          setError(errs[0] ?? 'Unable to query Cribl Search.');
        } else {
          setPartialErrors(errs);
        }

        setTelemetry({
          summary,
          timeSeries: timeSeriesRows,
          latencySummary,
          unansweredSummary,
          latencySeries: latencySeriesRows,
          rcodes: rcodeRows,
          queryTypes: qtypeRows,
          transports: transportRows,
          resolvers: resolverRows,
          resolverLatencies: resolverLatencyRows,
          clients: clientRows,
          domains: domainRows,
          domainTrends: domainTrendRows,
          failingDomains: failingDomainRows,
        });
        hasLoadedOnce.current = true;
        setLastUpdated(new Date());

        // Keep the resolver-filter dropdown list warm without burning extra cycles:
        // unfiltered loads harvest the Resolvers panel query we already ran; filtered
        // loads fire one cheap unfiltered group-by after the main wave, throttled.
        if (!resolver) {
          absorbResolvers(resolverRows.map((r) => String(r.resolver ?? '')));
        } else if (Date.now() - lastResolverDiscovery.current > RESOLVER_DISCOVERY_MIN_INTERVAL_MS) {
          lastResolverDiscovery.current = Date.now();
          void (async () => {
            try {
              const res = await runCriblSearch<{ resolver?: string }>(
                buildResolverListQuery(settings),
                { ...opts, limit: 50 },
              );
              if (!signal.aborted) {
                absorbResolvers(res.rows.map((r) => String(r.resolver ?? '')));
              }
            } catch {
              // Discovery is best-effort; the cached list stays in place
            }
          })();
        }
      } catch (e) {
        if (!signal.aborted) {
          setError(e instanceof Error ? e.message : String(e));
        }
      } finally {
        if (!signal.aborted) {
          setIsLoading(false);
          setIsRefreshing(false);
        }
      }
    }

    void loadAll();
    return () => {
      controller.abort();
    };
  }, [settings, timeScope, resolverFilter, refreshNonce, settingsLoaded, absorbResolvers]);

  const value = useMemo<DnsAppContextValue>(
    () => ({
      settings,
      settingsLoaded,
      timeScope,
      setTimeScope,
      resolverFilter,
      setResolverFilter,
      knownResolvers,
      ignoredDomains,
      ignoreDomain,
      unignoreDomain,
      saveSettings,
      resetSettings,
      telemetry,
      isLoading,
      isRefreshing,
      error,
      partialErrors,
      lastUpdated,
      refresh,
      refreshNonce,
    }),
    [
      settings,
      settingsLoaded,
      timeScope,
      setTimeScope,
      resolverFilter,
      setResolverFilter,
      knownResolvers,
      ignoredDomains,
      ignoreDomain,
      unignoreDomain,
      saveSettings,
      resetSettings,
      telemetry,
      isLoading,
      isRefreshing,
      error,
      partialErrors,
      lastUpdated,
      refresh,
      refreshNonce,
    ],
  );

  return <DnsAppContext.Provider value={value}>{children}</DnsAppContext.Provider>;
}

export function useDnsApp(): DnsAppContextValue {
  const ctx = useContext(DnsAppContext);
  if (!ctx) throw new Error('useDnsApp must be used inside DnsAppProvider');
  return ctx;
}
