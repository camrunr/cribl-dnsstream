import { useMemo } from 'react';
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
  Table,
  Tag,
  Text,
  Tooltip,
  defineColumns,
} from '@capra/core';
import { useDnsApp } from '../context/DnsAppContext';
import { useHostTheme } from '../host-theme';
import { TimeScopeControl } from '../components/TimeScopeControl';
import { ResolverFilterControl } from '../components/ResolverFilterControl';
import { KpiCard } from '../components/KpiCard';
import { ChartCard } from '../components/ChartCard';
import {
  analyzeEntropySuspects,
  analyzeSubdomainEnumeration,
  analyzeTunnelingCandidates,
  buildIgnorePatternForHost,
  buildSecurityFindings,
  filterIgnoredDomains,
  formatCompactNumber,
  formatShortTime,
} from '../utils/dnsSecurity';
import { buildExplorerPath } from '../utils/explorerNavigation';
import type {
  EntropySuspect,
  RiskSeverity,
  SecurityFinding,
  SubdomainEnumZone,
  TunnelingCandidate,
} from '../types/dns';

function severityToPill(sev: RiskSeverity): { appearance: 'danger' | 'warning' | 'info'; label: string } {
  if (sev === 'critical') return { appearance: 'danger', label: 'Critical' };
  if (sev === 'warning') return { appearance: 'warning', label: 'Warning' };
  return { appearance: 'info', label: 'Info' };
}

interface FindingRow extends SecurityFinding {
  [key: string]: unknown;
}
interface EnumRow extends SubdomainEnumZone {
  samplesText: string;
  [key: string]: unknown;
}
interface TunnelRow extends TunnelingCandidate {
  [key: string]: unknown;
}
interface EntropyRow extends EntropySuspect {
  [key: string]: unknown;
}

const findingColumns = defineColumns<FindingRow>([
  {
    id: 'severity',
    label: 'Severity',
    allowsSorting: true,
    render: (val) => {
      const p = severityToPill(val as RiskSeverity);
      return (
        <Pill appearance={p.appearance} variant="muted">
          {p.label}
        </Pill>
      );
    },
  },
  {
    id: 'category',
    label: 'Detection Category',
    allowsSorting: true,
    render: (val) => <Tag size="sm">{String(val)}</Tag>,
  },
  {
    id: 'indicator',
    label: 'Indicator',
    allowsSorting: true,
    render: (val) => <span className="dns-mono">{String(val)}</span>,
  },
  {
    id: 'evidence',
    label: 'Evidence & Context',
    render: (val) => <span className="dns-wrap-cell">{String(val)}</span>,
  },
  {
    id: 'count',
    label: 'Count',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
]);

const enumColumns = defineColumns<EnumRow>([
  {
    id: 'baseDomain',
    label: 'Base Zone',
    allowsSorting: true,
    render: (val) => <span className="dns-mono">{String(val)}</span>,
  },
  {
    id: 'risk',
    label: 'Risk',
    render: (val) => {
      const p = severityToPill(val as RiskSeverity);
      return (
        <Pill appearance={p.appearance} variant="muted">
          {p.label}
        </Pill>
      );
    },
  },
  {
    id: 'uniqueSubdomains',
    label: 'Unique Hosts',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'singleHitSubdomains',
    label: 'Low-Freq / 1-Hit',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'nxdomainPct',
    label: 'NXDomain %',
    allowsSorting: true,
    render: (val) => `${Number(val).toFixed(1)}%`,
  },
  {
    id: 'samplesText',
    label: 'Sample Subdomains',
    render: (val) => <span className="dns-mono dns-wrap-cell">{String(val || '--')}</span>,
  },
]);

const tunnelColumns = defineColumns<TunnelRow>([
  {
    id: 'hostname',
    label: 'Hostname',
    allowsSorting: true,
    render: (val) => <span className="dns-mono">{String(val)}</span>,
  },
  {
    id: 'risk',
    label: 'Risk',
    render: (val) => {
      const p = severityToPill(val as RiskSeverity);
      return (
        <Pill appearance={p.appearance} variant="muted">
          {p.label}
        </Pill>
      );
    },
  },
  {
    id: 'txtQueries',
    label: 'TXT Queries',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'maxAnswers',
    label: 'Max Answers',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'tcpEvents',
    label: 'TCP Events',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'reason',
    label: 'Indicators',
    render: (val) => <span className="dns-wrap-cell">{String(val)}</span>,
  },
]);

const entropyColumns = defineColumns<EntropyRow>([
  {
    id: 'hostname',
    label: 'Hostname',
    allowsSorting: true,
    render: (val) => <span className="dns-mono">{String(val)}</span>,
  },
  {
    id: 'risk',
    label: 'Risk',
    render: (val) => {
      const p = severityToPill(val as RiskSeverity);
      return (
        <Pill appearance={p.appearance} variant="muted">
          {p.label}
        </Pill>
      );
    },
  },
  {
    id: 'entropy',
    label: 'Entropy (bits)',
    allowsSorting: true,
    render: (val) => Number(val).toFixed(2),
  },
  {
    id: 'digitRatio',
    label: 'Digits %',
    allowsSorting: true,
    render: (val) => `${Number(val)}%`,
  },
  {
    id: 'nxdomain',
    label: 'NXDomain',
    allowsSorting: true,
    render: (val) => Number(val).toLocaleString(),
  },
  {
    id: 'reason',
    label: 'Heuristics Triggered',
    render: (val) => <span className="dns-wrap-cell">{String(val)}</span>,
  },
]);

export function SecurityPage() {
  const navigate = useNavigate();
  const themeMode = useHostTheme();
  const { telemetry, settings, timeScope, isLoading, ignoredDomains, ignoreDomain } = useDnsApp();
  const { summary, timeSeries, domains, resolvers, clients } = telemetry;

  const visibleDomains = useMemo(
    () => filterIgnoredDomains(domains, ignoredDomains),
    [domains, ignoredDomains],
  );
  const ignoredDomainCount = domains.length - visibleDomains.length;

  const findings = useMemo<FindingRow[]>(
    () =>
      buildSecurityFindings(summary, visibleDomains, resolvers, clients, settings).map((f) => ({
        ...f,
      })),
    [summary, visibleDomains, resolvers, clients, settings],
  );

  const enumZones = useMemo<EnumRow[]>(
    () =>
      analyzeSubdomainEnumeration(visibleDomains, settings).map((z) => ({
        ...z,
        samplesText: z.sampleSubdomains.slice(0, 2).join(', '),
      })),
    [visibleDomains, settings],
  );

  const tunnelingCandidates = useMemo<TunnelRow[]>(
    () =>
      analyzeTunnelingCandidates(visibleDomains, settings).map((t) => ({
        ...t,
      })),
    [visibleDomains, settings],
  );

  const entropySuspects = useMemo<EntropyRow[]>(
    () =>
      analyzeEntropySuspects(visibleDomains, settings)
        .slice(0, 30)
        .map((e) => ({
          ...e,
        })),
    [visibleDomains, settings],
  );

  const openExplorer = (params: Record<string, string>) => {
    navigate(buildExplorerPath(params), { state: { explorerFilters: params } });
  };

  // Security signal timeline (NXDomain, TXT, TCP, WPAD/ISATAP)
  const signalTimelineOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!timeSeries.length) return null;
    const labels = timeSeries.map((pt) => formatShortTime(pt.bucket, timeScope.timezoneMode));
    return {
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { top: 20, left: 48, right: 20, bottom: 42 },
      xAxis: { type: 'category', data: labels, boundaryGap: false },
      yAxis: { type: 'value', name: 'Events' },
      series: [
        {
          name: 'NXDomain',
          type: 'line',
          smooth: true,
          areaStyle: { opacity: 0.25 },
          showSymbol: false,
          data: timeSeries.map((p) => p.nxdomain),
        },
        {
          name: 'TXT Queries',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: timeSeries.map((p) => p.txt),
        },
        {
          name: 'TCP DNS Events',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: timeSeries.map((p) => p.tcp),
        },
        {
          name: 'WPAD / ISATAP Recon',
          type: 'bar',
          barMaxWidth: 16,
          data: timeSeries.map((p) => p.wpad),
        },
      ],
    };
  }, [timeSeries, timeScope.timezoneMode]);

  // Findings by category bar chart
  const categoryChartOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!findings.length) return null;
    const counts = new Map<string, number>();
    for (const f of findings) {
      counts.set(f.category, (counts.get(f.category) ?? 0) + 1);
    }
    const entries = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
    return {
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      grid: { top: 14, left: 132, right: 24, bottom: 26 },
      xAxis: { type: 'value', minInterval: 1 },
      yAxis: {
        type: 'category',
        inverse: true,
        data: entries.map(([cat]) => cat),
      },
      series: [
        {
          name: 'Detections',
          type: 'bar',
          barMaxWidth: 24,
          data: entries.map(([, val]) => val),
        },
      ],
    };
  }, [findings]);

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const nxPct = summary && summary.responses > 0 ? (summary.nxdomain / summary.responses) * 100 : 0;

  return (
    <div className="dns-page">
      <PageHeader
        breadcrumbs={
          <Breadcrumbs>
            <Breadcrumb>Cribl DNSStream</Breadcrumb>
            <Breadcrumb>Security & Threats</Breadcrumb>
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
              DNS Security & Threat Detection
            </Text>
            <Text variant="body-sm-normal" color="subtle">
              Automated detections for DGA & high-entropy domains, subdomain enumeration, TXT/TCP tunneling, WPAD/AD recon, and resolver hygiene
            </Text>
            {ignoredDomains.length > 0 && (
              <Text variant="body-xs-normal" color="subtle">
                {ignoredDomainCount.toLocaleString()} domain{ignoredDomainCount === 1 ? '' : 's'} hidden by{' '}
                {ignoredDomains.length.toLocaleString()} ignore pattern{ignoredDomains.length === 1 ? '' : 's'} — manage
                in Settings
              </Text>
            )}
          </div>
          <Button size="sm" variant="secondary" onClick={() => navigate('/settings')}>
            Tune Thresholds
          </Button>
        </div>

        {/* Row 1: Security KPIs */}
        <div className="dns-grid-12">
          <div className="dns-col-3">
            <KpiCard
              label="Active Security Findings"
              value={String(findings.length)}
              subtitle={`${criticalCount} critical · ${findings.filter((f) => f.severity === 'warning').length} warning`}
              status={criticalCount > 0 ? 'danger' : findings.length > 0 ? 'warning' : 'success'}
              statusLabel={criticalCount > 0 ? 'Action Required' : findings.length > 0 ? 'Review' : 'Clean'}
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="NXDomain Ratio"
              value={summary ? `${nxPct.toFixed(1)}%` : '--'}
              subtitle={`${formatCompactNumber(summary?.nxdomain)} NXDomain responses (warn ${settings.nxdomainWarnPct}% / crit ${settings.nxdomainCritPct}%)`}
              status={
                nxPct >= settings.nxdomainCritPct
                  ? 'danger'
                  : nxPct >= settings.nxdomainWarnPct
                    ? 'warning'
                    : 'success'
              }
              statusLabel={
                nxPct >= settings.nxdomainCritPct
                  ? 'Critical'
                  : nxPct >= settings.nxdomainWarnPct
                    ? 'Elevated'
                    : 'Normal'
              }
              isLoading={isLoading}
              onClick={() => openExplorer({ rcode: 'NXDomain' })}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="High-Entropy / DGA Suspects"
              value={String(entropySuspects.length)}
              subtitle={`Threshold ≥ ${settings.entropyThreshold} bits or label ≥ ${settings.minLabelLenSuspect} chars`}
              status={
                entropySuspects.some((s) => s.risk === 'critical')
                  ? 'danger'
                  : entropySuspects.length > 0
                    ? 'warning'
                    : 'success'
              }
              statusLabel={entropySuspects.length > 0 ? 'Flagged' : 'None'}
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-3">
            <KpiCard
              label="Tunneling / Recon Signals"
              value={formatCompactNumber((summary?.txt ?? 0) + (summary?.wpad ?? 0))}
              subtitle={`${formatCompactNumber(summary?.txt)} TXT queries · ${formatCompactNumber(summary?.wpad)} WPAD/ISATAP`}
              status={(summary?.wpad ?? 0) > 0 ? 'warning' : 'info'}
              statusLabel={(summary?.wpad ?? 0) > 0 ? 'WPAD Seen' : 'Monitored'}
              isLoading={isLoading}
              onClick={() => openExplorer({ qtype: 'TXT' })}
            />
          </div>
        </div>

        {/* Row 2: Security Signal Timeline + Detections by Category */}
        <div className="dns-grid-12">
          <div className="dns-col-8">
            <ChartCard
              title="Security Signal Timeline"
              description="Temporal correlation of NXDomain spikes, TXT payload queries, TCP fallback, and WPAD/ISATAP recon"
              option={signalTimelineOption}
              height={285}
              palette="diverging.criblCyanOrange"
              isLoading={isLoading}
            />
          </div>
          <div className="dns-col-4">
            <ChartCard
              title="Findings by Threat Category"
              description="Active security detections grouped by analytic"
              option={categoryChartOption}
              height={285}
              palette="categorical.observable10"
              isLoading={isLoading}
              emptyTitle="Zero active findings"
              emptyDescription="No security thresholds triggered in the selected window."
            />
          </div>
        </div>

        {/* Row 3: Prioritized Security Findings */}
        <Card className="dns-card">
          <Card.Header>
            <div className="dns-card-header-text">
              <Card.Title variant="heading-xs">Prioritized Security Findings</Card.Title>
              <Card.Description>
                Actionable detections ranked by severity. Use Investigate to jump straight into matching OCSF 4003 events.
              </Card.Description>
            </div>
          </Card.Header>
          <Card.Content>
            {findings.length === 0 && !isLoading ? (
              <EmptyState
                size="md"
                theme={themeMode}
                title="No security findings detected"
                description="All DNS telemetry in this window passed entropy, enumeration, tunneling, and resolver checks."
              />
            ) : (
              <div className="dns-table-scroll">
                <Table
                  items={findings}
                  columns={findingColumns}
                  visibleColumns={['severity', 'category', 'indicator', 'evidence', 'count']}
                  density="compact"
                  isLoading={isLoading}
                  renderActionColumn={
                    isLoading
                      ? undefined
                      : (item) => {
                          const host = item.drilldownParams.hostname;
                          const pattern = host ? buildIgnorePatternForHost(host) : '';
                          return (
                            <div className="dns-row-actions">
                              <Button
                                size="xs"
                                variant="secondary"
                                onClick={() => openExplorer(item.drilldownParams)}
                              >
                                Investigate
                              </Button>
                              {pattern && (
                                <Tooltip title={`Hide ${pattern} from security alerts`}>
                                  <Button size="xs" variant="tertiary" onClick={() => ignoreDomain(pattern)}>
                                    Ignore
                                  </Button>
                                </Tooltip>
                              )}
                            </div>
                          );
                        }
                  }
                />
              </div>
            )}
          </Card.Content>
        </Card>

        {/* Row 4: Subdomain Enumeration & Tunneling Candidates */}
        <div className="dns-grid-12">
          <div className="dns-col-6-table">
            <Card className="dns-card">
              <Card.Header>
                <div className="dns-card-header-text">
                  <Card.Title variant="heading-xs">Subdomain Enumeration & Burst Zones</Card.Title>
                  <Card.Description>
                    Base zones ranked by unique subdomains and single-hit / NXDomain spray patterns
                  </Card.Description>
                </div>
              </Card.Header>
              <Card.Content>
                <div className="dns-table-scroll">
                  <Table
                    items={enumZones.slice(0, 15)}
                    columns={enumColumns}
                    visibleColumns={[
                      'baseDomain',
                      'risk',
                      'uniqueSubdomains',
                      'singleHitSubdomains',
                      'nxdomainPct',
                      'samplesText',
                    ]}
                    density="compact"
                    isLoading={isLoading}
                    renderActionColumn={
                      isLoading
                        ? undefined
                        : (item) => (
                            <div className="dns-row-actions">
                              <Button
                                size="xs"
                                variant="tertiary"
                                onClick={() => openExplorer({ hostname: `*.${item.baseDomain}` })}
                              >
                                Inspect
                              </Button>
                              <Tooltip title={`Hide *.${item.baseDomain} from security alerts`}>
                                <Button
                                  size="xs"
                                  variant="tertiary"
                                  onClick={() => ignoreDomain(`*.${item.baseDomain}`)}
                                >
                                  Ignore
                                </Button>
                              </Tooltip>
                            </div>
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
                  <Card.Title variant="heading-xs">TXT Payload & TCP Tunneling Candidates</Card.Title>
                  <Card.Description>
                    Domains exhibiting heavy TXT queries, oversized multi-answer responses, or TCP fallback
                  </Card.Description>
                </div>
              </Card.Header>
              <Card.Content>
                {tunnelingCandidates.length === 0 && !isLoading ? (
                  <EmptyState
                    size="md"
                    theme={themeMode}
                    title="No tunneling candidates"
                    description="No TXT-heavy, oversized answer, or TCP-fallback domains detected."
                  />
                ) : (
                  <div className="dns-table-scroll">
                    <Table
                      items={tunnelingCandidates.slice(0, 15)}
                      columns={tunnelColumns}
                      visibleColumns={[
                        'hostname',
                        'risk',
                        'txtQueries',
                        'maxAnswers',
                        'tcpEvents',
                        'reason',
                      ]}
                      density="compact"
                      isLoading={isLoading}
                      renderActionColumn={
                        isLoading
                          ? undefined
                          : (item) => (
                              <div className="dns-row-actions">
                                <Button
                                  size="xs"
                                  variant="tertiary"
                                  onClick={() => openExplorer({ hostname: item.hostname })}
                                >
                                  Inspect
                                </Button>
                                <Tooltip title={`Hide ${buildIgnorePatternForHost(item.hostname)} from security alerts`}>
                                  <Button
                                    size="xs"
                                    variant="tertiary"
                                    onClick={() => ignoreDomain(buildIgnorePatternForHost(item.hostname))}
                                  >
                                    Ignore
                                  </Button>
                                </Tooltip>
                              </div>
                            )
                      }
                    />
                  </div>
                )}
              </Card.Content>
            </Card>
          </div>
        </div>

        {/* Row 5: High-Entropy / DGA Suspects */}
        <Card className="dns-card">
          <Card.Header>
            <div className="dns-card-header-text">
              <Card.Title variant="heading-xs">High-Entropy & DGA Hostname Analysis</Card.Title>
              <Card.Description>
                Shannon entropy, digit ratio, and label length heuristics evaluated across observed hostnames
              </Card.Description>
            </div>
          </Card.Header>
          <Card.Content>
            {entropySuspects.length === 0 && !isLoading ? (
              <EmptyState
                size="md"
                theme={themeMode}
                title="No high-entropy hostnames flagged"
                description={`No observed hostnames exceeded ${settings.entropyThreshold} bits of entropy or ${settings.minLabelLenSuspect} characters per label.`}
              />
            ) : (
              <div className="dns-table-scroll">
                <Table
                  items={entropySuspects}
                  columns={entropyColumns}
                  visibleColumns={['hostname', 'risk', 'entropy', 'digitRatio', 'nxdomain', 'reason']}
                  density="compact"
                  isLoading={isLoading}
                  renderActionColumn={
                    isLoading
                      ? undefined
                      : (item) => (
                          <div className="dns-row-actions">
                            <Button
                              size="xs"
                              variant="tertiary"
                              onClick={() => openExplorer({ hostname: item.hostname })}
                            >
                              Inspect
                            </Button>
                            <Tooltip title={`Hide ${buildIgnorePatternForHost(item.hostname)} from security alerts`}>
                              <Button
                                size="xs"
                                variant="tertiary"
                                onClick={() => ignoreDomain(buildIgnorePatternForHost(item.hostname))}
                              >
                                Ignore
                              </Button>
                            </Tooltip>
                          </div>
                        )
                  }
                />
              </div>
            )}
          </Card.Content>
        </Card>
      </div>
    </div>
  );
}
