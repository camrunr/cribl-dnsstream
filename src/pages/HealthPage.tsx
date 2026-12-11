import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type * as echarts from 'echarts';
import type { SortDescriptor } from 'react-aria-components';
import {
  Breadcrumb,
  Breadcrumbs,
  Button,
  Card,
  PageHeader,
  Pill,
  Table,
  Tag,
  Text,
  defineColumns,
} from '@capra/core';
import { useDnsApp } from '../context/DnsAppContext';
import { TimeScopeControl } from '../components/TimeScopeControl';
import { ResolverFilterControl } from '../components/ResolverFilterControl';
import { KpiCard } from '../components/KpiCard';
import { ChartCard } from '../components/ChartCard';
import {
  formatCompactNumber,
  formatLatencyMs,
  formatPercent,
  formatShortTime,
  formatTimestamp,
} from '../utils/dnsSecurity';
import { buildExplorerPath } from '../utils/explorerNavigation';

interface ResolverTableRow {
  id: string;
  resolver: string;
  port: number;
  queries: number;
  responses: number;
  successPct: number;
  nxdomain: number;
  tcpPct: number;
  clients: number;
  p50: number | null;
  p95: number | null;
  maxMs: number | null;
  status: 'Healthy' | 'Degraded' | 'Critical';
  [key: string]: unknown;
}

interface FailingDomainTableRow {
  id: string;
  hostname: string;
  rcode: string;
  qtype: string;
  cnt: number;
  clients: number;
  [key: string]: unknown;
}

interface ClientTableRow {
  id: string;
  src_ip: string;
  sensor: string;
  queries: number;
  nxdomain: number;
  tcp: number;
  distinct_domains: number;
  last_seen: number;
  [key: string]: unknown;
}

const resolverColumns = defineColumns<ResolverTableRow>([
  {
    id: 'resolver',
    label: 'Resolver IP',
    allowsSorting: true,
    render: (val, item) => (
      <span className="dns-mono">
        {String(val)}:{item.port}
      </span>
    ),
  },
  {
    id: 'status',
    label: 'Health',
    allowsSorting: true,
    render: (val) => (
      <Pill
        appearance={val === 'Critical' ? 'danger' : val === 'Degraded' ? 'warning' : 'success'}
        variant="muted"
      >
        {String(val)}
      </Pill>
    ),
  },
  {
    id: 'queries',
    label: 'Queries',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'successPct',
    label: 'NoError %',
    allowsSorting: true,
    render: (val) => `${Number(val).toFixed(1)}%`,
  },
  {
    id: 'nxdomain',
    label: 'NXDomain',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'tcpPct',
    label: 'TCP %',
    allowsSorting: true,
    render: (val) => `${Number(val).toFixed(1)}%`,
  },
  {
    id: 'p50',
    label: 'P50 RTT',
    allowsSorting: true,
    render: (val) => formatLatencyMs(val as number | null),
  },
  {
    id: 'p95',
    label: 'P95 RTT',
    allowsSorting: true,
    render: (val) => formatLatencyMs(val as number | null),
  },
  {
    id: 'maxMs',
    label: 'Max RTT',
    allowsSorting: true,
    render: (val) => formatLatencyMs(val as number | null),
  },
  {
    id: 'clients',
    label: 'Clients',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
]);

const failingDomainColumns = defineColumns<FailingDomainTableRow>([
  {
    id: 'hostname',
    label: 'Hostname',
    allowsSorting: true,
    render: (val) => <span className="dns-mono">{String(val)}</span>,
  },
  {
    id: 'rcode',
    label: 'RCode',
    allowsSorting: true,
    render: (val) => (
      <Pill appearance={val === 'NXDomain' ? 'warning' : 'danger'} variant="muted">
        {String(val)}
      </Pill>
    ),
  },
  {
    id: 'qtype',
    label: 'Type',
    allowsSorting: true,
    render: (val) => <Tag size="sm">{String(val || '--')}</Tag>,
  },
  {
    id: 'cnt',
    label: 'Failures',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'clients',
    label: 'Clients',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
]);

export function HealthPage() {
  const navigate = useNavigate();
  const { telemetry, settings, timeScope, isLoading } = useDnsApp();
  const {
    summary,
    timeSeries,
    latencySummary,
    unansweredSummary,
    latencySeries,
    rcodes,
    queryTypes,
    transports,
    resolvers,
    resolverLatencies,
    failingDomains,
    clients,
  } = telemetry;

  const [resolverSort, setResolverSort] = useState<SortDescriptor>({
    column: 'queries',
    direction: 'descending',
  });

  const openExplorer = (params: Record<string, string>) => {
    navigate(buildExplorerPath(params), { state: { explorerFilters: params } });
  };

  // Latency percentiles over time
  const latencyChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!latencySeries.length) return null;
    const labels = latencySeries.map((pt) => formatShortTime(pt.bucket, timeScope.timezoneMode));
    return {
      tooltip: {
        trigger: 'axis',
        valueFormatter: (val: unknown) => `${Number(val).toFixed(2)} ms`,
      },
      legend: { bottom: 0 },
      grid: { top: 20, left: 52, right: 20, bottom: 42 },
      xAxis: { type: 'category', data: labels, boundaryGap: false },
      yAxis: { type: 'value', name: 'ms' },
      series: [
        {
          name: 'P50 RTT',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: latencySeries.map((p) => Number((p.p50 ?? 0).toFixed(2))),
        },
        {
          name: 'Avg RTT',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: latencySeries.map((p) => Number((p.avg_ms ?? 0).toFixed(2))),
        },
        {
          name: 'P95 RTT',
          type: 'line',
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 2.5 },
          data: latencySeries.map((p) => Number((p.p95 ?? 0).toFixed(2))),
        },
        {
          name: 'Max RTT',
          type: 'line',
          smooth: true,
          showSymbol: false,
          lineStyle: { type: 'dotted' },
          data: latencySeries.map((p) => Number((p.max_ms ?? 0).toFixed(2))),
        },
      ],
    };
  }, [latencySeries, timeScope.timezoneMode]);

  // Error Rate % & Throughput over time
  const errorRateChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!timeSeries.length) return null;
    const labels = timeSeries.map((pt) => formatShortTime(pt.bucket, timeScope.timezoneMode));
    const errRate = timeSeries.map((pt) =>
      pt.responses > 0
        ? Number((((pt.nxdomain + pt.other_err) / pt.responses) * 100).toFixed(1))
        : 0,
    );
    return {
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { top: 20, left: 48, right: 52, bottom: 42 },
      xAxis: { type: 'category', data: labels },
      yAxis: [
        { type: 'value', name: 'Count' },
        { type: 'value', name: 'Error %', max: 100, axisLabel: { formatter: '{value}%' } },
      ],
      series: [
        {
          name: 'Queries',
          type: 'bar',
          barMaxWidth: 20,
          data: timeSeries.map((p) => p.queries),
        },
        {
          name: 'TCP Events',
          type: 'bar',
          barMaxWidth: 20,
          data: timeSeries.map((p) => p.tcp),
        },
        {
          name: 'Non-NoError %',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 2.5 },
          data: errRate,
        },
      ],
    };
  }, [timeSeries, timeScope.timezoneMode]);

  // Query Type breakdown stacked by UDP/TCP
  const qtypeChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!queryTypes.length) return null;
    const top = queryTypes.slice(0, 10);
    return {
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      legend: { bottom: 0 },
      grid: { top: 14, left: 56, right: 18, bottom: 38 },
      xAxis: { type: 'value' },
      yAxis: {
        type: 'category',
        inverse: true,
        data: top.map((q) => q.qtype),
      },
      series: [
        {
          name: 'UDP',
          type: 'bar',
          stack: 'proto',
          data: top.map((q) => q.udp ?? 0),
        },
        {
          name: 'TCP',
          type: 'bar',
          stack: 'proto',
          data: top.map((q) => q.tcp ?? 0),
        },
      ],
    };
  }, [queryTypes]);

  // RCode horizontal bar
  const rcodeBarOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!rcodes.length) return null;
    return {
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      grid: { top: 14, left: 86, right: 18, bottom: 26 },
      xAxis: { type: 'value' },
      yAxis: {
        type: 'category',
        inverse: true,
        data: rcodes.map((r) => r.rcode || 'Unknown'),
      },
      series: [
        {
          name: 'Responses',
          type: 'bar',
          barMaxWidth: 24,
          data: rcodes.map((r) => r.cnt),
        },
      ],
    };
  }, [rcodes]);

  // Transport & IP Version donut
  const transportChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!transports.length) return null;
    const grouped = new Map<string, number>();
    for (const row of transports) {
      const label = `${(row.proto || 'unknown').toUpperCase()} · IPv${row.ip_ver ?? '?'}${row.obs_leg ? ` (${row.obs_leg})` : ''}`;
      grouped.set(label, (grouped.get(label) ?? 0) + (row.cnt ?? 0));
    }
    return {
      tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
      legend: { bottom: 0, type: 'scroll' },
      series: [
        {
          name: 'Transport',
          type: 'pie',
          radius: ['46%', '72%'],
          center: ['50%', '42%'],
          label: { show: false },
          data: Array.from(grouped.entries()).map(([name, value]) => ({ name, value })),
        },
      ],
    };
  }, [transports]);

  const resolverRows = useMemo<ResolverTableRow[]>(() => {
    const latMap = new Map(resolverLatencies.map((l) => [l.resolver, l]));
    const rows: ResolverTableRow[] = resolvers.map((r) => {
      const lat = latMap.get(r.resolver);
      const totalEvents = (r.queries ?? 0) + (r.responses ?? 0);
      const successPct = r.responses > 0 ? (r.noerror / r.responses) * 100 : 100;
      const errPct = 100 - successPct;
      const tcpPct = totalEvents > 0 ? (r.tcp / totalEvents) * 100 : 0;
      const p95 = lat?.p95 ?? null;

      let status: 'Healthy' | 'Degraded' | 'Critical' = 'Healthy';
      if (errPct >= settings.nxdomainCritPct || (p95 !== null && p95 >= settings.latencyWarnMs * 2)) {
        status = 'Critical';
      } else if (errPct >= settings.nxdomainWarnPct || (p95 !== null && p95 >= settings.latencyWarnMs)) {
        status = 'Degraded';
      }

      return {
        id: `${r.resolver}:${r.port ?? 53}`,
        resolver: r.resolver || 'Unknown',
        port: r.port ?? 53,
        queries: r.queries ?? 0,
        responses: r.responses ?? 0,
        successPct,
        nxdomain: r.nxdomain ?? 0,
        tcpPct,
        clients: r.clients ?? 0,
        p50: lat?.p50 ?? null,
        p95,
        maxMs: lat?.max_ms ?? null,
        status,
      };
    });

    const col = String(resolverSort.column ?? 'queries');
    const dir = resolverSort.direction === 'ascending' ? 1 : -1;
    return rows.sort((a, b) => {
      const av = a[col];
      const bv = b[col];
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av ?? '').localeCompare(String(bv ?? '')) * dir;
    });
  }, [resolvers, resolverLatencies, resolverSort, settings]);

  const failingRows = useMemo<FailingDomainTableRow[]>(
    () =>
      failingDomains.slice(0, 20).map((f, idx) => ({
        id: `${f.hostname}-${f.rcode}-${f.qtype}-${idx}`,
        hostname: f.hostname || '--',
        rcode: f.rcode || 'Unknown',
        qtype: f.qtype || '--',
        cnt: f.cnt ?? 0,
        clients: f.clients ?? 0,
      })),
    [failingDomains],
  );

  const clientColumns = useMemo(
    () =>
      defineColumns<ClientTableRow>([
        {
          id: 'src_ip',
          label: 'Client IP',
          allowsSorting: true,
          render: (val) => <span className="dns-mono">{String(val)}</span>,
        },
        {
          id: 'sensor',
          label: 'Sensor',
          render: (val) => <span className="dns-mono">{String(val || '--')}</span>,
        },
        {
          id: 'queries',
          label: 'Queries',
          allowsSorting: true,
          render: (val) => Number(val).toLocaleString(),
        },
        {
          id: 'nxdomain',
          label: 'NXDomain',
          allowsSorting: true,
          render: (val) => Number(val).toLocaleString(),
        },
        {
          id: 'distinct_domains',
          label: 'Domains',
          allowsSorting: true,
          render: (val) => Number(val).toLocaleString(),
        },
        {
          id: 'last_seen',
          label: 'Last Seen',
          render: (val) => formatTimestamp(Number(val), timeScope.timezoneMode),
        },
      ]),
    [timeScope.timezoneMode],
  );

  const clientRows = useMemo<ClientTableRow[]>(
    () =>
      clients.slice(0, 20).map((c, idx) => ({
        id: `${c.src_ip}-${c.sensor}-${idx}`,
        src_ip: c.src_ip || '--',
        sensor: c.sensor || '--',
        queries: c.queries ?? 0,
        nxdomain: c.nxdomain ?? 0,
        tcp: c.tcp ?? 0,
        distinct_domains: c.distinct_domains ?? 0,
        last_seen: c.last_seen ?? 0,
      })),
    [clients],
  );

  const pairPct = unansweredSummary
    ? formatPercent(unansweredSummary.paired, unansweredSummary.total_tx)
    : '--';
  const tcpPct = summary && summary.total > 0 ? (summary.tcp / summary.total) * 100 : 0;

  return (
    <div className="dns-page">
      <PageHeader
        breadcrumbs={
          <Breadcrumbs>
            <Breadcrumb>Cribl DNSStream</Breadcrumb>
            <Breadcrumb>Health & Performance</Breadcrumb>
          </Breadcrumbs>
        }
        actions={
          <div className="dns-page-actions">
            <ResolverFilterControl />
            <TimeScopeControl />
          </div>
        }
      />

      <div className="dns-page-body">
        <div className="dns-page-intro">
          <div>
            <Text variant="heading-lg" as="h1">
              DNS Health & Performance
            </Text>
            <Text variant="body-sm-normal" color="subtle">
              End-to-end resolver latency, query/response pairing integrity, transport fallback, and failure diagnostics
            </Text>
          </div>
        </div>

        {/* Row 1: Health KPIs */}
        <div className="dns-grid-12">
          <div className="dns-col-3">
            <KpiCard
              label="Query-Response Pair Rate"
              value={pairPct}
              subtitle={`${formatCompactNumber(unansweredSummary?.paired)} paired · ${formatCompactNumber(unansweredSummary?.unanswered)} unanswered`}
              status={(unansweredSummary?.unanswered ?? 0) > 0 ? 'warning' : 'success'}
              statusLabel={(unansweredSummary?.unanswered ?? 0) > 0 ? 'Drops' : 'Complete'}
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="Median / P95 RTT"
              value={
                latencySummary
                  ? `${formatLatencyMs(latencySummary.p50)} / ${formatLatencyMs(latencySummary.p95)}`
                  : '--'
              }
              subtitle={`P99 ${formatLatencyMs(latencySummary?.p99)} · Max ${formatLatencyMs(latencySummary?.max_ms)}`}
              status={(latencySummary?.p95 ?? 0) >= settings.latencyWarnMs ? 'warning' : 'success'}
              statusLabel={(latencySummary?.p95 ?? 0) >= settings.latencyWarnMs ? 'High RTT' : 'Nominal'}
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="TCP Fallback Ratio"
              value={summary ? `${tcpPct.toFixed(1)}%` : '--'}
              subtitle={`${formatCompactNumber(summary?.tcp)} TCP · ${formatCompactNumber(summary?.udp)} UDP events`}
              status={tcpPct >= 25 ? 'warning' : 'info'}
              statusLabel={tcpPct >= 25 ? 'Elevated TCP' : 'Normal'}
              isLoading={isLoading}
              onClick={() => openExplorer({ proto: 'tcp' })}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="Non-NoError Responses"
              value={formatCompactNumber((summary?.nxdomain ?? 0) + (summary?.other_err ?? 0))}
              subtitle={`${formatCompactNumber(summary?.nxdomain)} NXDomain · ${formatCompactNumber(summary?.servfail)} ServFail · ${formatCompactNumber(summary?.refused)} Refused`}
              status={
                (summary?.servfail ?? 0) > 0 || (summary?.refused ?? 0) > 0
                  ? 'danger'
                  : (summary?.nxdomain ?? 0) > 0
                    ? 'warning'
                    : 'success'
              }
              statusLabel={
                (summary?.servfail ?? 0) > 0
                  ? 'ServFail'
                  : (summary?.nxdomain ?? 0) > 0
                    ? 'NXDomain'
                    : 'Clean'
              }
              isLoading={isLoading}
              onClick={() => openExplorer({ rcode: 'NXDomain' })}
            />
          </div>
        </div>

        {/* Row 2: Latency Percentiles & Error Rate Timeline */}
        <div className="dns-grid-12">
          <div className="dns-col-6">
            <ChartCard
              title="DNS Resolution Latency (RTT) Over Time"
              description="Computed from paired OCSF 4003 query_time and response_time per transaction ID"
              option={latencyChartOption}
              height={290}
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-6">
            <ChartCard
              title="Throughput, TCP Traffic & Error Rate %"
              description="Query volume and TCP fallback bars alongside percentage of non-NoError responses"
              option={errorRateChartOption}
              height={290}
              isLoading={isLoading}
            />
          </div>
        </div>

        {/* Row 3: Record Types, RCodes, Transport */}
        <div className="dns-grid-12">
          <div className="dns-col-4">
            <ChartCard
              title="Query Types (UDP vs TCP)"
              description="Click a record type bar to filter in Explorer"
              option={qtypeChartOption}
              height={270}
              isLoading={isLoading}
              onChartClick={(p) => {
                if (p.name) openExplorer({ qtype: p.name });
              }}
            />
          </div>
          <div className="dns-col-4">
            <ChartCard
              title="Response Codes"
              description="Distribution of DNS response outcomes"
              option={rcodeBarOption}
              height={270}
              palette="categorical.observable10"
              isLoading={isLoading}
              onChartClick={(p) => {
                if (p.name) openExplorer({ rcode: p.name });
              }}
            />
          </div>
          <div className="dns-col-4">
            <ChartCard
              title="Transport, IP Version & Capture Leg"
              description="Protocol and network observation breakdown"
              option={transportChartOption}
              height={270}
              palette="categorical.criblTonal"
              isLoading={isLoading}
            />
          </div>
        </div>

        {/* Row 4: Resolver Performance Table */}
        <Card className="dns-card">
          <Card.Header>
            <div className="dns-card-header-text">
              <Card.Title variant="heading-xs">Resolver Health & Latency Breakdown</Card.Title>
              <Card.Description>
                Per-resolver success rate, NXDomain volume, TCP fallback, and paired round-trip times
              </Card.Description>
            </div>
          </Card.Header>
          <Card.Content>
            <div className="dns-table-scroll">
              <Table
                items={resolverRows}
                columns={resolverColumns}
                visibleColumns={[
                  'resolver',
                  'status',
                  'queries',
                  'successPct',
                  'nxdomain',
                  'tcpPct',
                  'p50',
                  'p95',
                  'maxMs',
                  'clients',
                ]}
                sortDescriptor={resolverSort}
                onSortChange={setResolverSort}
                density="compact"
                isLoading={isLoading}
                renderActionColumn={
                  isLoading
                    ? undefined
                    : (item) => (
                        <Button
                          size="xs"
                          variant="tertiary"
                          onClick={() => openExplorer({ dst: item.resolver })}
                        >
                          Events
                        </Button>
                      )
                }
              />
            </div>
          </Card.Content>
        </Card>

        {/* Row 5: Failing Domains & Active Clients/Sensors */}
        <div className="dns-grid-12">
          <div className="dns-col-6-table">
            <Card className="dns-card">
              <Card.Header>
                <div className="dns-card-header-text">
                  <Card.Title variant="heading-xs">Top Failing Domains</Card.Title>
                  <Card.Description>
                    Most frequent non-NoError hostnames (NXDomain, ServFail, Refused)
                  </Card.Description>
                </div>
              </Card.Header>
              <Card.Content>
                <div className="dns-table-scroll">
                  <Table
                    items={failingRows}
                    columns={failingDomainColumns}
                    visibleColumns={['hostname', 'rcode', 'qtype', 'cnt', 'clients']}
                    density="compact"
                    isLoading={isLoading}
                    renderActionColumn={
                      isLoading
                        ? undefined
                        : (item) => (
                            <Button
                              size="xs"
                              variant="tertiary"
                              onClick={() =>
                                openExplorer({ hostname: item.hostname, rcode: item.rcode })
                              }
                            >
                              Inspect
                            </Button>
                          )
                    }
                  />
                </div>
              </Card.Content>
            </Card>
          </div>

          <div className="dns-col-6-table">
            <Card className="dns-card">
              <Card.Header>
                <div className="dns-card-header-text">
                  <Card.Title variant="heading-xs">Active Clients & Capture Sensors</Card.Title>
                  <Card.Description>
                    Top DNS client IPs and OCSF metadata sensor hosts
                  </Card.Description>
                </div>
              </Card.Header>
              <Card.Content>
                <div className="dns-table-scroll">
                  <Table
                    items={clientRows}
                    columns={clientColumns}
                    visibleColumns={[
                      'src_ip',
                      'sensor',
                      'queries',
                      'nxdomain',
                      'distinct_domains',
                      'last_seen',
                    ]}
                    density="compact"
                    isLoading={isLoading}
                    renderActionColumn={
                      isLoading
                        ? undefined
                        : (item) => (
                            <Button
                              size="xs"
                              variant="tertiary"
                              onClick={() => openExplorer({ src: item.src_ip })}
                            >
                              Events
                            </Button>
                          )
                    }
                  />
                </div>
              </Card.Content>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
