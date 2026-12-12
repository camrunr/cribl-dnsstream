import { useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import type * as echarts from 'echarts';
import {
  Breadcrumb,
  Breadcrumbs,
  Button,
  Card,
  EmptyState,
  PageHeader,
  Pill,
  Tag,
  Text,
} from '@capra/core';
import { ArrowRight, MonitoringOutlined, SecurityScan } from '@capra/icons';
import { useDnsApp } from '../context/DnsAppContext';
import { useHostTheme } from '../host-theme';
import { TimeScopeControl } from '../components/TimeScopeControl';
import { ResolverFilterControl } from '../components/ResolverFilterControl';
import { KpiCard } from '../components/KpiCard';
import { ChartCard } from '../components/ChartCard';
import { RankListCard, type RankListItem } from '../components/RankListCard';
import {
  aggregateRegisteredDomains,
  buildSecurityFindings,
  filterIgnoredDomains,
  formatCompactNumber,
  formatLatencyMs,
  formatPercent,
  formatShortTime,
} from '../utils/dnsSecurity';
import { buildExplorerPath } from '../utils/explorerNavigation';

export function OverviewPage() {
  const navigate = useNavigate();
  const themeMode = useHostTheme();
  const { telemetry, settings, timeScope, isLoading, lastUpdated, ignoredDomains } = useDnsApp();
  const { summary, timeSeries, latencySummary, unansweredSummary, rcodes, resolvers, domains, clients } =
    telemetry;

  const findings = useMemo(
    () =>
      buildSecurityFindings(summary, filterIgnoredDomains(domains, ignoredDomains), resolvers, clients, settings),
    [summary, domains, ignoredDomains, resolvers, clients, settings],
  );

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  const nxPct = summary && summary.responses > 0 ? (summary.nxdomain / summary.responses) * 100 : 0;
  const successPct =
    summary && summary.responses > 0 ? (summary.noerror / summary.responses) * 100 : 100;
  const tcpPct = summary && summary.total > 0 ? (summary.tcp / summary.total) * 100 : 0;

  const trafficChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!timeSeries.length) return null;
    const labels = timeSeries.map((pt) => formatShortTime(pt.bucket, timeScope.timezoneMode));
    return {
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { top: 18, left: 48, right: 20, bottom: 42 },
      xAxis: { type: 'category', data: labels, boundaryGap: false },
      yAxis: { type: 'value', name: 'Events' },
      series: [
        {
          name: 'NoError Responses',
          type: 'line',
          stack: 'responses',
          smooth: true,
          areaStyle: { opacity: 0.25 },
          showSymbol: false,
          data: timeSeries.map((p) => p.noerror),
        },
        {
          name: 'NXDomain',
          type: 'line',
          stack: 'responses',
          smooth: true,
          areaStyle: { opacity: 0.35 },
          showSymbol: false,
          data: timeSeries.map((p) => p.nxdomain),
        },
        {
          name: 'Other Errors',
          type: 'line',
          stack: 'responses',
          smooth: true,
          areaStyle: { opacity: 0.35 },
          showSymbol: false,
          data: timeSeries.map((p) => p.other_err),
        },
        {
          name: 'Queries',
          type: 'line',
          smooth: true,
          lineStyle: { type: 'dashed', width: 2 },
          showSymbol: false,
          data: timeSeries.map((p) => p.queries),
        },
      ],
    };
  }, [timeSeries, timeScope.timezoneMode]);

  const rcodeChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!rcodes.length) return null;
    return {
      tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
      legend: { bottom: 0, type: 'scroll' },
      series: [
        {
          name: 'Response Code',
          type: 'pie',
          radius: ['48%', '74%'],
          center: ['50%', '44%'],
          label: { show: false },
          emphasis: { label: { show: true, fontWeight: 'bold' } },
          data: rcodes.map((r) => ({ name: r.rcode || 'Unknown', value: r.cnt })),
        },
      ],
    };
  }, [rcodes]);

  const openExplorerOnDomain = useCallback(
    (domain: string, extra: Record<string, string> = {}) => {
      const params = { hostname: `*.${domain}`, ...extra };
      navigate(buildExplorerPath(params), { state: { explorerFilters: params } });
    },
    [navigate],
  );

  const domainStats = useMemo(() => aggregateRegisteredDomains(telemetry.domainTrends), [telemetry.domainTrends]);

  const commonDomainItems = useMemo<RankListItem[]>(
    () =>
      [...domainStats]
        .filter((d) => d.queries > 0)
        .sort((a, b) => b.queries - a.queries)
        .slice(0, 10)
        .map((d) => ({
          id: d.domain,
          label: d.domain,
          value: d.queries.toLocaleString(),
          detail: `${d.hostnames.toLocaleString()} hostname${d.hostnames === 1 ? '' : 's'}`,
          onClick: () => openExplorerOnDomain(d.domain),
        })),
    [domainStats, openExplorerOnDomain],
  );

  const risingDomainItems = useMemo<RankListItem[]>(
    () =>
      [...domainStats]
        .filter((d) => d.delta > 0)
        .sort((a, b) => b.delta - a.delta)
        .slice(0, 10)
        .map((d) => ({
          id: d.domain,
          label: d.domain,
          value: `+${d.delta.toLocaleString()}`,
          detail: `${d.early.toLocaleString()} → ${d.late.toLocaleString()} queries`,
          onClick: () => openExplorerOnDomain(d.domain),
        })),
    [domainStats, openExplorerOnDomain],
  );

  const nxdomainItems = useMemo<RankListItem[]>(
    () =>
      [...domainStats]
        .filter((d) => d.nxdomain > 0)
        .sort((a, b) => b.nxdomain - a.nxdomain)
        .slice(0, 10)
        .map((d) => ({
          id: d.domain,
          label: d.domain,
          value: d.nxdomain.toLocaleString(),
          detail: `${d.queries.toLocaleString()} quer${d.queries === 1 ? 'y' : 'ies'}`,
          onClick: () => openExplorerOnDomain(d.domain, { rcode: 'NXDomain' }),
        })),
    [domainStats, openExplorerOnDomain],
  );

  const rareDomainItems = useMemo<RankListItem[]>(
    () =>
      [...domainStats]
        .filter((d) => d.queries > 0)
        .sort((a, b) => a.queries - b.queries || a.domain.localeCompare(b.domain))
        .slice(0, 10)
        .map((d) => ({
          id: d.domain,
          label: d.domain,
          value: d.queries.toLocaleString(),
          detail: `${d.hostnames.toLocaleString()} hostname${d.hostnames === 1 ? '' : 's'}`,
          onClick: () => openExplorerOnDomain(d.domain),
        })),
    [domainStats, openExplorerOnDomain],
  );

  const openExplorer = (params: Record<string, string>) => {
    navigate(buildExplorerPath(params), { state: { explorerFilters: params } });
  };

  return (
    <div className="dns-page">
      <PageHeader
        breadcrumbs={
          <Breadcrumbs>
            <Breadcrumb>Cribl DNSStream</Breadcrumb>
            <Breadcrumb>Overview</Breadcrumb>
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
              DNS Operations Overview
            </Text>
            <Text variant="body-sm-normal" color="subtle">
              Dataset <span className="dns-mono">{settings.dataset}</span> · OCSF Network Activity
              (Category 4, Class 4003)
              {lastUpdated ? ` · Updated ${lastUpdated.toLocaleTimeString()}` : ''}
            </Text>
          </div>
          <div className="dns-intro-actions">
            <Button
              size="sm"
              variant="secondary"
              leadingIcon={MonitoringOutlined}
              onClick={() => navigate('/health')}
            >
              Health Dashboard
            </Button>
            <Button
              size="sm"
              variant="secondary"
              leadingIcon={SecurityScan}
              onClick={() => navigate('/security')}
            >
              Security Dashboard
            </Button>
          </div>
        </div>

        {/* Row 1: Primary KPI Cards */}
        <div className="dns-grid-12">
          <div className="dns-col-3">
            <KpiCard
              label="DNS Queries"
              value={formatCompactNumber(summary?.queries)}
              subtitle={`${formatCompactNumber(summary?.responses)} responses · ${formatCompactNumber(summary?.distinct_hosts)} domains`}
              status="info"
              statusLabel={`${summary?.distinct_sensors ?? 0} sensor${summary?.distinct_sensors === 1 ? '' : 's'}`}
              isLoading={isLoading}
              onClick={() => openExplorer({ activity: '1' })}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="Resolution Success"
              value={summary ? `${successPct.toFixed(1)}%` : '--'}
              subtitle={`${formatCompactNumber(summary?.nxdomain)} NXDomain (${nxPct.toFixed(1)}%) · ${formatCompactNumber(summary?.other_err)} other errors`}
              status={
                nxPct >= settings.nxdomainCritPct
                  ? 'danger'
                  : nxPct >= settings.nxdomainWarnPct
                    ? 'warning'
                    : 'success'
              }
              statusLabel={
                nxPct >= settings.nxdomainCritPct
                  ? 'Elevated'
                  : nxPct >= settings.nxdomainWarnPct
                    ? 'Watch'
                    : 'Healthy'
              }
              isLoading={isLoading}
              onClick={() => openExplorer({ rcode: 'NXDomain' })}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="Paired RTT (P95)"
              value={formatLatencyMs(latencySummary?.p95)}
              subtitle={`Avg ${formatLatencyMs(latencySummary?.avg_ms)} · Max ${formatLatencyMs(latencySummary?.max_ms)} (${formatCompactNumber(latencySummary?.paired)} pairs)`}
              status={
                (latencySummary?.p95 ?? 0) >= settings.latencyWarnMs ? 'warning' : 'success'
              }
              statusLabel={
                (latencySummary?.p95 ?? 0) >= settings.latencyWarnMs ? 'Slow' : 'Fast'
              }
              isLoading={isLoading}
              onClick={() => navigate('/health')}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="Security Findings"
              value={String(findings.length)}
              subtitle={`${criticalCount} critical · ${warningCount} warning · ${tcpPct.toFixed(1)}% TCP traffic`}
              status={criticalCount > 0 ? 'danger' : warningCount > 0 ? 'warning' : 'success'}
              statusLabel={criticalCount > 0 ? `${criticalCount} Critical` : warningCount > 0 ? 'Review' : 'Clear'}
              isLoading={isLoading}
              onClick={() => navigate('/security')}
            />
          </div>
        </div>

        {/* Row 2: Registered-Domain Panels (raw counts, rolled up from full hostnames) */}
        <div className="dns-grid-12">
          <div className="dns-col-3">
            <RankListCard
              title="Top Domains"
              description="Most queried registered domains (raw queries)"
              items={commonDomainItems}
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-3">
            <RankListCard
              title="Rising Domains"
              description="Largest query increase, 2nd vs 1st half of window"
              items={risingDomainItems}
              isLoading={isLoading}
              emptyText="No domain increased over the window"
            />
          </div>
          <div className="dns-col-3">
            <RankListCard
              title="NXDomain Hotspots"
              description="Most NXDomain responses by registered domain"
              items={nxdomainItems}
              isLoading={isLoading}
              emptyText="No NXDomain responses in window"
            />
          </div>
          <div className="dns-col-3">
            <RankListCard
              title="Rarest Domains"
              description="Least queried registered domains — hunting feed"
              items={rareDomainItems}
              isLoading={isLoading}
            />
          </div>
        </div>

        {/* Row 3: Main Traffic Timeline + Response Code Mix */}
        <div className="dns-grid-12">
          <div className="dns-col-8">
            <ChartCard
              title="DNS Query & Response Volume Over Time"
              description="Stacked response outcomes (NoError, NXDomain, Other Errors) overlaid with query volume"
              option={trafficChartOption}
              height={290}
              isLoading={isLoading}
              action={
                <Button size="xs" variant="tertiary" trailingIcon={ArrowRight} onClick={() => navigate('/health')}>
                  Health Details
                </Button>
              }
            />
          </div>
          <div className="dns-col-4">
            <ChartCard
              title="Response Code Mix"
              description="Click any RCode slice to inspect events in Query Explorer"
              option={rcodeChartOption}
              height={290}
              isLoading={isLoading}
              onChartClick={(p) => {
                if (p.name) openExplorer({ rcode: p.name });
              }}
            />
          </div>
        </div>

        {/* Row 4: Priority Security Detections + Health Posture Snapshot */}
        <div className="dns-grid-12">
          <div className="dns-col-6">
            <Card className="dns-card">
              <Card.Header>
                <div className="dns-card-header-text">
                  <Card.Title variant="heading-xs">Top Security Signals</Card.Title>
                  <Card.Description>
                    Automated detections across NXDomain bursts, subdomain enumeration, WPAD recon, and TXT/TCP tunneling
                  </Card.Description>
                </div>
                <Card.Action>
                  <Button
                    size="xs"
                    variant="tertiary"
                    trailingIcon={ArrowRight}
                    onClick={() => navigate('/security')}
                  >
                    {`All Findings (${findings.length})`}
                  </Button>
                </Card.Action>
              </Card.Header>
              <Card.Content>
                {findings.length === 0 ? (
                  <EmptyState
                    size="md"
                    theme={themeMode}
                    title="No active DNS security anomalies"
                    description="All monitored thresholds are within normal operating ranges."
                  />
                ) : (
                  <div className="dns-finding-list">
                    {findings.slice(0, 5).map((f) => (
                      <div key={f.id} className="dns-finding-row">
                        <div className="dns-finding-main">
                          <div className="dns-finding-head">
                            <Pill
                              appearance={
                                f.severity === 'critical'
                                  ? 'danger'
                                  : f.severity === 'warning'
                                    ? 'warning'
                                    : 'info'
                              }
                              variant="muted"
                            >
                              {f.severity === 'critical'
                                ? 'Critical'
                                : f.severity === 'warning'
                                  ? 'Warning'
                                  : 'Info'}
                            </Pill>
                            <Tag size="sm" color="default">
                              {f.category}
                            </Tag>
                            <span className="dns-mono-inline">
                              <Text variant="body-sm-semibold">{f.indicator}</Text>
                            </span>
                          </div>
                          <Text variant="body-xs-normal" color="subtle">
                            {f.evidence}
                          </Text>
                        </div>
                        <Button
                          size="xs"
                          variant="secondary"
                          onClick={() => openExplorer(f.drilldownParams)}
                        >
                          Inspect
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </Card.Content>
            </Card>
          </div>

          <div className="dns-col-6">
            <Card className="dns-card">
              <Card.Header>
                <div className="dns-card-header-text">
                  <Card.Title variant="heading-xs">DNS Infrastructure Health Summary</Card.Title>
                  <Card.Description>
                    Transaction pairing integrity, transport split, and active resolver footprint
                  </Card.Description>
                </div>
                <Card.Action>
                  <Button
                    size="xs"
                    variant="tertiary"
                    trailingIcon={ArrowRight}
                    onClick={() => navigate('/health')}
                  >
                    Full Health View
                  </Button>
                </Card.Action>
              </Card.Header>
              <Card.Content>
                <div className="dns-stat-grid">
                  <div className="dns-stat-box">
                    <Text variant="body-xs-normal" color="subtle">
                      Transaction Pair Rate
                    </Text>
                    <Text variant="metric-md">
                      {unansweredSummary
                        ? formatPercent(unansweredSummary.paired, unansweredSummary.total_tx)
                        : '--'}
                    </Text>
                    <Text variant="body-xs-normal" color="subtle">
                      {unansweredSummary?.unanswered ?? 0} unanswered queries
                    </Text>
                  </div>
                  <div className="dns-stat-box">
                    <Text variant="body-xs-normal" color="subtle">
                      RTT P50 / P95 / P99
                    </Text>
                    <Text variant="metric-md">
                      {latencySummary
                        ? `${formatLatencyMs(latencySummary.p50)} / ${formatLatencyMs(latencySummary.p95)}`
                        : '--'}
                    </Text>
                    <Text variant="body-xs-normal" color="subtle">
                      P99: {formatLatencyMs(latencySummary?.p99)} · Max:{' '}
                      {formatLatencyMs(latencySummary?.max_ms)}
                    </Text>
                  </div>
                  <div className="dns-stat-box">
                    <Text variant="body-xs-normal" color="subtle">
                      UDP vs TCP Transport
                    </Text>
                    <Text variant="metric-md">
                      {summary ? `${(100 - tcpPct).toFixed(1)}% / ${tcpPct.toFixed(1)}%` : '--'}
                    </Text>
                    <Text variant="body-xs-normal" color="subtle">
                      {formatCompactNumber(summary?.udp)} UDP · {formatCompactNumber(summary?.tcp)} TCP
                    </Text>
                  </div>
                  <div className="dns-stat-box">
                    <Text variant="body-xs-normal" color="subtle">
                      Active Footprint
                    </Text>
                    <Text variant="metric-md">
                      {summary ? `${summary.distinct_src} / ${summary.distinct_dst}` : '--'}
                    </Text>
                    <Text variant="body-xs-normal" color="subtle">
                      Clients / Resolvers · {formatCompactNumber(summary?.txt)} TXT queries
                    </Text>
                  </div>
                </div>
              </Card.Content>
            </Card>
          </div>
        </div>

      </div>
    </div>
  );
}
