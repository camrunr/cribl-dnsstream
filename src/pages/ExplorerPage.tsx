import { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Alert,
  Breadcrumb,
  Breadcrumbs,
  Button,
  Card,
  Collapse,
  EmptyState,
  PageHeader,
  Pill,
  SelectPillter,
  Table,
  Tag,
  Text,
  TextField,
  defineColumns,
} from '@capra/core';
import { CopyOutlined, SearchOutlined } from '@capra/icons';
import { useDnsApp } from '../context/DnsAppContext';
import { useHostTheme } from '../host-theme';
import { runCriblSearch } from '../services/criblSearch';
import { buildExplorerQuery, type ExplorerFilters } from '../services/dnsQueries';
import type { DnsRawEvent } from '../types/dns';
import { formatTimestamp } from '../utils/dnsSecurity';
import { buildExplorerPath, parseExplorerFilters } from '../utils/explorerNavigation';
import { TimeScopeControl } from '../components/TimeScopeControl';
import { ResolverFilterControl } from '../components/ResolverFilterControl';
import { EventDetailDrawer } from '../components/EventDetailDrawer';

interface ExplorerTableRow {
  id: string;
  _time: number;
  activity: string;
  hostname: string;
  qtype: string;
  rcode: string;
  proto: string;
  src_ip: string;
  dst_ip: string;
  answersCount: number;
  sensor: string;
  raw: DnsRawEvent;
  [key: string]: unknown;
}

const ACTIVITY_OPTIONS = [
  { label: 'Query (400301)', value: '1' },
  { label: 'Response (400302)', value: '2' },
];

const RCODE_OPTIONS = [
  { label: 'NoError', value: 'NoError' },
  { label: 'NXDomain', value: 'NXDomain' },
  { label: 'ServFail', value: 'ServFail' },
  { label: 'Refused', value: 'Refused' },
  { label: 'FormErr', value: 'FormErr' },
];

const QTYPE_OPTIONS = [
  { label: 'A', value: 'A' },
  { label: 'AAAA', value: 'AAAA' },
  { label: 'TXT', value: 'TXT' },
  { label: 'MX', value: 'MX' },
  { label: 'SRV', value: 'SRV' },
  { label: 'CNAME', value: 'CNAME' },
  { label: 'PTR', value: 'PTR' },
  { label: 'SOA', value: 'SOA' },
  { label: 'NS', value: 'NS' },
];

const PROTO_OPTIONS = [
  { label: 'UDP', value: 'udp' },
  { label: 'TCP', value: 'tcp' },
];

export function ExplorerPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const themeMode = useHostTheme();
  const { settings, settingsLoaded, timeScope, refreshNonce, resolverFilter } = useDnsApp();

  const filters: ExplorerFilters = useMemo(
    () => parseExplorerFilters(location.pathname, searchParams, location.state),
    [location.pathname, searchParams, location.state],
  );

  const [searchInput, setSearchInput] = useState(filters.search ?? '');
  const [prevFilterSearch, setPrevFilterSearch] = useState(filters.search ?? '');
  if ((filters.search ?? '') !== prevFilterSearch) {
    setPrevFilterSearch(filters.search ?? '');
    setSearchInput(filters.search ?? '');
  }

  const [rows, setRows] = useState<DnsRawEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<DnsRawEvent | null>(null);
  const [copiedKql, setCopiedKql] = useState(false);

  const activeKql = useMemo(
    () => buildExplorerQuery(settings, filters, 200, resolverFilter),
    [settings, filters, resolverFilter],
  );

  useEffect(() => {
    if (!settingsLoaded) return;
    const controller = new AbortController();
    async function fetchEvents() {
      setLoading(true);
      setErr(null);
      try {
        const res = await runCriblSearch<DnsRawEvent>(activeKql, {
          timeScope,
          limit: 200,
          signal: controller.signal,
        });
        if (!controller.signal.aborted) {
          setRows(res.rows);
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          setErr(e instanceof Error ? e.message : String(e));
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }
    void fetchEvents();
    return () => controller.abort();
  }, [activeKql, timeScope, refreshNonce, settingsLoaded]);

  const updateParam = (key: keyof ExplorerFilters, value: string) => {
    const next: ExplorerFilters = {
      ...filters,
      [key]: value.trim(),
    };
    navigate(buildExplorerPath(next), {
      replace: true,
      state: { explorerFilters: next },
    });
  };

  const clearAllFilters = () => {
    setSearchInput('');
    navigate('/explorer', { replace: true, state: null });
  };

  const hasAnyFilter = Object.values(filters).some((v) => Boolean(v));

  const tableRows = useMemo<ExplorerTableRow[]>(
    () =>
      rows.map((ev, idx) => ({
        id: `${ev._time ?? 0}-${ev.packet_uid ?? idx}-${ev.activity_id ?? 0}-${idx}`,
        _time: ev._time ?? 0,
        activity: ev.activity_id === 1 ? 'Query' : ev.activity_id === 2 ? 'Response' : 'Other',
        hostname: ev.hostname || '--',
        qtype: ev.qtype || '--',
        rcode: ev.rcode || (ev.activity_id === 1 ? '—' : '--'),
        proto: (ev.proto || '--').toUpperCase(),
        src_ip: ev.src_ip || '--',
        dst_ip: ev.dst_ip || '--',
        answersCount: Array.isArray(ev.answers) ? ev.answers.length : 0,
        sensor: ev.sensor || '--',
        raw: ev,
      })),
    [rows],
  );

  const columns = useMemo(
    () =>
      defineColumns<ExplorerTableRow>([
        {
          id: '_time',
          label: 'Timestamp',
          render: (val) => (
            <span className="dns-mono">
              {formatTimestamp(Number(val), timeScope.timezoneMode)}
            </span>
          ),
        },
        {
          id: 'activity',
          label: 'Direction',
          render: (val) => (
            <Tag size="sm" color={val === 'Query' ? 'blue' : 'criblTeal'}>
              {String(val)}
            </Tag>
          ),
        },
        {
          id: 'hostname',
          label: 'Hostname',
          render: (val) => <span className="dns-mono">{String(val)}</span>,
        },
        {
          id: 'qtype',
          label: 'Type',
          render: (val) => <Tag size="sm">{String(val)}</Tag>,
        },
        {
          id: 'rcode',
          label: 'RCode',
          render: (val) => {
            const s = String(val);
            if (s === '—' || s === '--') return <Text color="subtle">{s}</Text>;
            const appearance =
              s === 'NoError' ? 'success' : s === 'NXDomain' ? 'warning' : 'danger';
            return (
              <Pill appearance={appearance} variant="muted">
                {s}
              </Pill>
            );
          },
        },
        {
          id: 'proto',
          label: 'Proto',
          render: (val) => (
            <Tag size="sm" color={val === 'TCP' ? 'orange' : 'default'}>
              {String(val)}
            </Tag>
          ),
        },
        {
          id: 'src_ip',
          label: 'Client IP',
          render: (val) => <span className="dns-mono">{String(val)}</span>,
        },
        {
          id: 'dst_ip',
          label: 'Resolver IP',
          render: (val) => <span className="dns-mono">{String(val)}</span>,
        },
        {
          id: 'answersCount',
          label: 'Answers',
          render: (val) => Number(val).toLocaleString(),
        },
      ]),
    [timeScope.timezoneMode],
  );

  const handleCopyKql = async () => {
    try {
      await navigator.clipboard.writeText(activeKql);
      setCopiedKql(true);
      window.setTimeout(() => setCopiedKql(false), 1800);
    } catch {
      // Clipboard may be restricted
    }
  };

  return (
    <div className="dns-page">
      <PageHeader
        breadcrumbs={
          <Breadcrumbs>
            <Breadcrumb>Cribl DNSStream</Breadcrumb>
            <Breadcrumb>Query Explorer</Breadcrumb>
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
              DNS Query Explorer
            </Text>
            <Text variant="body-sm-normal" color="subtle">
              Filter and inspect raw OCSF 4003 DNS transactions from <span className="dns-mono">{settings.dataset}</span>
            </Text>
          </div>
          <Text variant="body-sm-semibold" color="subtle">
            {loading ? 'Searching…' : `${tableRows.length} event${tableRows.length === 1 ? '' : 's'} shown (max 200)`}
          </Text>
        </div>

        <Card className="dns-card">
          <Card.Content>
            <div className="dns-filter-bar">
              <form
                className="dns-search-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  updateParam('search', searchInput.trim());
                }}
              >
                <TextField
                  aria-label="Search DNS events"
                  size="sm"
                  placeholder="Search hostname, client IP, resolver IP, sensor..."
                  value={searchInput}
                  onChange={setSearchInput}
                />
                <Button type="submit" size="sm" variant="primary" leadingIcon={SearchOutlined}>
                  Search
                </Button>
              </form>

              <div className="dns-pillter-row">
                <SelectPillter
                  label="Direction"
                  options={ACTIVITY_OPTIONS}
                  selectedValues={filters.activity ? [filters.activity] : []}
                  onChange={(vals) => updateParam('activity', vals[0] ?? '')}
                />
                <SelectPillter
                  label="RCode"
                  options={RCODE_OPTIONS}
                  selectedValues={filters.rcode ? [filters.rcode] : []}
                  onChange={(vals) => updateParam('rcode', vals[0] ?? '')}
                />
                <SelectPillter
                  label="Record Type"
                  options={QTYPE_OPTIONS}
                  selectedValues={filters.qtype ? [filters.qtype] : []}
                  onChange={(vals) => updateParam('qtype', vals[0] ?? '')}
                />
                <SelectPillter
                  label="Protocol"
                  options={PROTO_OPTIONS}
                  selectedValues={filters.proto ? [filters.proto] : []}
                  onChange={(vals) => updateParam('proto', vals[0] ?? '')}
                />

                {hasAnyFilter && (
                  <Button size="xs" variant="tertiary" onClick={clearAllFilters}>
                    Clear all
                  </Button>
                )}
              </div>
            </div>

            {(filters.hostname || filters.src || filters.dst || filters.search) && (
              <div className="dns-active-chips">
                {filters.hostname && (
                  <Tag color="criblTeal" onDelete={() => updateParam('hostname', '')}>
                    {`hostname: ${filters.hostname}`}
                  </Tag>
                )}
                {filters.src && (
                  <Tag color="blue" onDelete={() => updateParam('src', '')}>
                    {`client: ${filters.src}`}
                  </Tag>
                )}
                {filters.dst && (
                  <Tag color="indigo" onDelete={() => updateParam('dst', '')}>
                    {`resolver: ${filters.dst}`}
                  </Tag>
                )}
                {filters.search && (
                  <Tag color="purple" onDelete={() => updateParam('search', '')}>
                    {`search: ${filters.search}`}
                  </Tag>
                )}
              </div>
            )}

            <div className="dns-kql-disclosure">
              <Collapse
                title="View Generated Cribl Search KQL"
                defaultExpanded={false}
                headerTrailingContentSlot={
                  <Button
                    size="xs"
                    variant="tertiary"
                    leadingIcon={CopyOutlined}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleCopyKql();
                    }}
                  >
                    {copiedKql ? 'Copied' : 'Copy KQL'}
                  </Button>
                }
              >
                <pre className="dns-code-block">{activeKql}</pre>
              </Collapse>
            </div>
          </Card.Content>
        </Card>

        {err && (
          <Alert appearance="danger" title="Explorer query failed">
            {err}
          </Alert>
        )}

        <Card className="dns-card">
          <Card.Content>
            {!loading && tableRows.length === 0 ? (
              <EmptyState
                size="lg"
                theme={themeMode}
                title="No matching DNS events"
                description="Try broadening the active filters or expanding the selected time range."
              >
                {hasAnyFilter && (
                  <Button size="sm" variant="secondary" onClick={clearAllFilters}>
                    Clear Filters
                  </Button>
                )}
              </EmptyState>
            ) : (
              <div className="dns-table-scroll">
                <Table
                  items={tableRows}
                  columns={columns}
                  visibleColumns={[
                    '_time',
                    'activity',
                    'hostname',
                    'qtype',
                    'rcode',
                    'proto',
                    'src_ip',
                    'dst_ip',
                    'answersCount',
                  ]}
                  density="compact"
                  isLoading={loading}
                  renderActionColumn={
                    loading
                      ? undefined
                      : (item) => (
                          <Button
                            size="xs"
                            variant="secondary"
                            onClick={() => setSelectedEvent(item.raw)}
                          >
                            Details
                          </Button>
                        )
                  }
                />
              </div>
            )}
          </Card.Content>
        </Card>
      </div>

      <EventDetailDrawer
        event={selectedEvent}
        timezoneMode={timeScope.timezoneMode}
        onClose={() => setSelectedEvent(null)}
        onFilterBy={(field, value) => updateParam(field, value)}
      />
    </div>
  );
}
