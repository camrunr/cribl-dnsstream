import { useEffect, useState } from 'react';
import {
  Alert,
  Breadcrumb,
  Breadcrumbs,
  Button,
  Card,
  Divider,
  Modal,
  NumberField,
  PageHeader,
  SelectField,
  Switch,
  Text,
  TextArea,
  TextField,
} from '@capra/core';
import { useDnsApp } from '../context/DnsAppContext';
import { listCriblDatasets, type CriblDatasetSummary } from '../services/criblSearch';
import { normalizeIgnorePattern } from '../utils/dnsSecurity';
import { DEFAULT_SETTINGS, TIME_WINDOW_PRESETS, type DnsAppSettings } from '../types/dns';

const REFRESH_OPTIONS = [
  { id: '0', label: 'Off (manual refresh)' },
  { id: '30', label: 'Every 30 seconds' },
  { id: '60', label: 'Every 1 minute' },
  { id: '300', label: 'Every 5 minutes' },
];

export function SettingsPage() {
  const { settings, saveSettings, resetSettings, ignoredDomains, ignoreDomain, unignoreDomain } =
    useDnsApp();

  const [syncedSettings, setSyncedSettings] = useState<DnsAppSettings>(settings);
  const [draft, setDraft] = useState<DnsAppSettings>(settings);
  const [internalZonesText, setInternalZonesText] = useState(settings.internalZones.join('\n'));
  const [approvedResolversText, setApprovedResolversText] = useState(
    settings.approvedResolvers.join('\n'),
  );
  const [datasets, setDatasets] = useState<CriblDatasetSummary[]>([]);
  const [newIgnorePattern, setNewIgnorePattern] = useState('');
  const [saveModalOpen, setSaveModalOpen] = useState(false);
  const [resetModalOpen, setResetModalOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [statusBanner, setStatusBanner] = useState<{
    appearance: 'success' | 'danger';
    message: string;
  } | null>(null);

  if (syncedSettings !== settings) {
    setSyncedSettings(settings);
    setDraft(settings);
    setInternalZonesText(settings.internalZones.join('\n'));
    setApprovedResolversText(settings.approvedResolvers.join('\n'));
  }

  useEffect(() => {
    const controller = new AbortController();
    listCriblDatasets(controller.signal)
      .then((items) => {
        if (!controller.signal.aborted) setDatasets(items);
      })
      .catch(() => {
        // Optional helper dropdown; fall back cleanly to manual TextField
      });
    return () => controller.abort();
  }, []);

  const buildNextSettings = (): DnsAppSettings => ({
    ...draft,
    dataset: draft.dataset.trim() || DEFAULT_SETTINGS.dataset,
    internalZones: internalZonesText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean),
    approvedResolvers: approvedResolversText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean),
  });

  const handleConfirmSave = async () => {
    setSaving(true);
    setStatusBanner(null);
    const next = buildNextSettings();
    const ok = await saveSettings(next);
    setSaving(false);
    setSaveModalOpen(false);
    setStatusBanner(
      ok
        ? {
            appearance: 'success',
            message: `Saved configuration to app KV store (dataset "${next.dataset}"). Dashboards refreshed.`,
          }
        : {
            appearance: 'danger',
            message: 'Applied locally, but writing to Cribl KV Store failed. Verify app permissions.',
          },
    );
  };

  const handleConfirmReset = async () => {
    setSaving(true);
    setStatusBanner(null);
    const ok = await resetSettings();
    setSaving(false);
    setResetModalOpen(false);
    setStatusBanner(
      ok
        ? {
            appearance: 'success',
            message: 'Deleted custom configuration from KV store and restored factory defaults.',
          }
        : {
            appearance: 'danger',
            message: 'Restored defaults locally, but deleting the KV store key returned an error.',
          },
    );
  };

  const handleAddIgnorePattern = () => {
    const pattern = normalizeIgnorePattern(newIgnorePattern);
    if (!pattern) return;
    ignoreDomain(pattern);
    setNewIgnorePattern('');
  };

  return (
    <div className="dns-page">
      <PageHeader
        breadcrumbs={
          <Breadcrumbs>
            <Breadcrumb>Cribl DNSStream</Breadcrumb>
            <Breadcrumb>Settings</Breadcrumb>
          </Breadcrumbs>
        }
        actions={
          <div className="dns-intro-actions">
            <Button size="sm" variant="secondary" appearance="danger" onClick={() => setResetModalOpen(true)}>
              Reset to Defaults
            </Button>
            <Button size="sm" variant="primary" onClick={() => setSaveModalOpen(true)}>
              Save Changes
            </Button>
          </div>
        }
      />

      <div className="dns-page-body">
        <div className="dns-page-intro">
          <div>
            <Text variant="heading-lg" as="h1">
              DNSStream Configuration
            </Text>
            <Text variant="body-sm-normal" color="subtle">
              Configure the target Cribl Lake dataset, health thresholds, and DNS security heuristics. Settings persist in the app-scoped Cribl KV Store.
            </Text>
          </div>
        </div>

        {statusBanner && (
          <Alert appearance={statusBanner.appearance} onDismiss={() => setStatusBanner(null)}>
            {statusBanner.message}
          </Alert>
        )}

        <div className="dns-settings-stack">
          {/* Data Source */}
          <Card className="dns-card">
            <Card.Header>
              <div className="dns-card-header-text">
                <Card.Title variant="heading-xs">Data Source & Query Scope</Card.Title>
                <Card.Description>
                  Select the Cribl Lake or Search dataset containing OCSF Category 4, Class 4003 DNS Activity events
                </Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <div className="dns-form-grid">
                <TextField
                  label="Dataset ID"
                  helperText="Default is dnscap. Must be accessible to default_search."
                  value={draft.dataset}
                  onChange={(v) => setDraft({ ...draft, dataset: v })}
                />

                {datasets.length > 0 && (
                  <SelectField
                    label="Available Cribl Datasets"
                    helperText="Pick from discovered Search datasets to populate Dataset ID"
                    placeholder="Choose a dataset..."
                    value={datasets.some((d) => d.id === draft.dataset) ? draft.dataset : null}
                    onChange={(key) => {
                      if (key) setDraft({ ...draft, dataset: String(key) });
                    }}
                  >
                    {datasets.map((ds) => (
                      <SelectField.Item key={ds.id} id={ds.id} textValue={ds.id}>
                        {ds.id} {ds.type ? `(${ds.type})` : ''}
                      </SelectField.Item>
                    ))}
                  </SelectField>
                )}

                <SelectField
                  label="Default Time Window"
                  helperText="Time range dashboards load with. The header time picker adjusts it per session."
                  value={draft.defaultWindow}
                  onChange={(key) => {
                    if (key !== null) setDraft({ ...draft, defaultWindow: String(key) });
                  }}
                >
                  {TIME_WINDOW_PRESETS.map((opt) => (
                    <SelectField.Item key={opt.earliest} id={opt.earliest} textValue={opt.label}>
                      {opt.label}
                    </SelectField.Item>
                  ))}
                </SelectField>

                <SelectField
                  label="Auto-Refresh Interval"
                  helperText="Automatically re-run dashboard queries in the background"
                  value={String(draft.autoRefreshSec)}
                  onChange={(key) => {
                    if (key !== null) setDraft({ ...draft, autoRefreshSec: Number(key) });
                  }}
                >
                  {REFRESH_OPTIONS.map((opt) => (
                    <SelectField.Item key={opt.id} id={opt.id} textValue={opt.label}>
                      {opt.label}
                    </SelectField.Item>
                  ))}
                </SelectField>

                <div className="dns-switch-field">
                  <div>
                    <Text variant="body-sm-semibold">Strict OCSF 4003 Filter</Text>
                    <Text variant="body-xs-normal" color="subtle">
                      Enforce <code>category_uid == 4 and class_uid == 4003</code> on all queries
                    </Text>
                  </div>
                  <Switch
                    aria-label="Enforce strict OCSF 4003 filter"
                    checked={draft.ocsfFilterEnabled}
                    onChange={(e) =>
                      setDraft({ ...draft, ocsfFilterEnabled: e.target.checked })
                    }
                  />
                </div>
              </div>
            </Card.Content>
          </Card>

          {/* Thresholds */}
          <Card className="dns-card">
            <Card.Header>
              <div className="dns-card-header-text">
                <Card.Title variant="heading-xs">Health & Security Detection Thresholds</Card.Title>
                <Card.Description>
                  Tune alerting sensitivity for NXDomain ratios, resolver latency, Shannon entropy, and subdomain bursts
                </Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <div className="dns-form-grid">
                <NumberField
                  label="NXDomain Warning (%)"
                  helperText="Triggers warning status when NXDomain exceeds this percentage"
                  min={1}
                  max={100}
                  step={1}
                  value={draft.nxdomainWarnPct}
                  onChange={(v) => setDraft({ ...draft, nxdomainWarnPct: Number.isNaN(v) ? 10 : v })}
                />
                <NumberField
                  label="NXDomain Critical (%)"
                  helperText="Triggers critical status when NXDomain exceeds this percentage"
                  min={1}
                  max={100}
                  step={1}
                  value={draft.nxdomainCritPct}
                  onChange={(v) => setDraft({ ...draft, nxdomainCritPct: Number.isNaN(v) ? 20 : v })}
                />
                <NumberField
                  label="Resolver P95 RTT Warning (ms)"
                  helperText="Marks resolvers degraded when P95 paired RTT exceeds this threshold"
                  min={5}
                  max={5000}
                  step={5}
                  value={draft.latencyWarnMs}
                  onChange={(v) => setDraft({ ...draft, latencyWarnMs: Number.isNaN(v) ? 50 : v })}
                />
                <NumberField
                  label="Shannon Entropy Threshold (bits)"
                  helperText="Hostnames above this entropy score are flagged as DGA/encoded suspects"
                  min={2}
                  max={5}
                  step={0.1}
                  value={draft.entropyThreshold}
                  onChange={(v) =>
                    setDraft({ ...draft, entropyThreshold: Number.isNaN(v) ? 3.4 : v })
                  }
                />
                <NumberField
                  label="Suspicious Label Length (chars)"
                  helperText="Single DNS label length threshold for tunneling/exfiltration detection"
                  min={12}
                  max={63}
                  step={1}
                  value={draft.minLabelLenSuspect}
                  onChange={(v) =>
                    setDraft({ ...draft, minLabelLenSuspect: Number.isNaN(v) ? 28 : v })
                  }
                />
                <NumberField
                  label="Subdomain Enumeration Count"
                  helperText="Unique low-frequency subdomains per zone to flag enumeration bursts"
                  min={3}
                  max={500}
                  step={1}
                  value={draft.enumSubdomainThreshold}
                  onChange={(v) =>
                    setDraft({ ...draft, enumSubdomainThreshold: Number.isNaN(v) ? 10 : v })
                  }
                />
              </div>
            </Card.Content>
          </Card>

          {/* Policy Lists */}
          <Card className="dns-card">
            <Card.Header>
              <div className="dns-card-header-text">
                <Card.Title variant="heading-xs">Environment Policy Lists</Card.Title>
                <Card.Description>
                  Define approved DNS resolvers (for shadow-DNS detection) and internal domain suffixes
                </Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <div className="dns-form-grid">
                <TextArea
                  label="Approved DNS Resolver IPs (one per line)"
                  helperText="Leave empty to disable shadow-DNS alerts. Any resolver not listed here will trigger a critical Resolver Hygiene finding."
                  placeholder={'172.31.31.166\n10.0.0.2'}
                  value={approvedResolversText}
                  onChange={setApprovedResolversText}
                />
                <TextArea
                  label="Internal Domain Zones (one per line)"
                  helperText="Internal suffixes used to contextualize corporate vs external lookups"
                  placeholder={'corp.example.test\ninternal'}
                  value={internalZonesText}
                  onChange={setInternalZonesText}
                />
              </div>
            </Card.Content>
          </Card>

          {/* Ignored Alert Domains */}
          <Card className="dns-card">
            <Card.Header>
              <div className="dns-card-header-text">
                <Card.Title variant="heading-xs">Ignored Alert Domains</Card.Title>
                <Card.Description>
                  Domains hidden from security findings and threat tables. Use <code>*.apple.com</code> to
                  suppress apple.com and every subdomain, or a bare hostname for an exact match. Changes
                  save to the app KV store immediately — no Save Changes required.
                </Card.Description>
              </div>
            </Card.Header>
            <Card.Content>
              <div className="dns-ignore-manager">
                <div className="dns-ignore-add-row">
                  <TextField
                    label="Add Ignore Pattern"
                    placeholder="*.apple.com"
                    value={newIgnorePattern}
                    onChange={setNewIgnorePattern}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') handleAddIgnorePattern();
                    }}
                  />
                  <Button
                    size="md"
                    variant="secondary"
                    disabled={!normalizeIgnorePattern(newIgnorePattern)}
                    onClick={handleAddIgnorePattern}
                  >
                    Add
                  </Button>
                </div>
                {ignoredDomains.length === 0 ? (
                  <Text variant="body-sm-normal" color="subtle">
                    No ignored domains. Use the Ignore action on the Security page, or add a pattern above.
                  </Text>
                ) : (
                  <ul className="dns-ignore-list">
                    {ignoredDomains.map((pattern) => (
                      <li key={pattern} className="dns-ignore-item">
                        <span className="dns-mono">{pattern}</span>
                        <Button size="xs" variant="tertiary" onClick={() => unignoreDomain(pattern)}>
                          Remove
                        </Button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </Card.Content>
          </Card>
        </div>
      </div>

      {/* Explicit Confirmation Modal for Overwriting KV Store Settings */}
      <Modal
        isOpen={saveModalOpen}
        onIsOpenChange={setSaveModalOpen}
        title="Overwrite Saved Configuration?"
        confirmButtonText={saving ? 'Saving...' : 'Save to KV Store'}
        cancelButtonText="Cancel"
        onConfirm={() => {
          void handleConfirmSave();
        }}
        onClose={() => setSaveModalOpen(false)}
      >
        <div className="dns-modal-body">
          <Text variant="body-sm-normal">
            This will overwrite the app-scoped KV Store key{' '}
            <span className="dns-mono">dnsstream/settings</span> for all users sharing this app
            instance and re-run dashboard queries against dataset{' '}
            <span className="dns-mono">{draft.dataset.trim() || DEFAULT_SETTINGS.dataset}</span>.
          </Text>
          <Divider />
          <Text variant="body-xs-normal" color="subtle">
            Action: PUT /kvstore/dnsstream/settings
          </Text>
        </div>
      </Modal>

      {/* Explicit Confirmation Modal for Deleting KV Store Settings */}
      <Modal
        isOpen={resetModalOpen}
        onIsOpenChange={setResetModalOpen}
        title="Reset Configuration to Defaults?"
        confirmButtonText={saving ? 'Resetting...' : 'Delete & Restore Defaults'}
        cancelButtonText="Cancel"
        onConfirm={() => {
          void handleConfirmReset();
        }}
        onClose={() => setResetModalOpen(false)}
      >
        <div className="dns-modal-body">
          <Text variant="body-sm-normal">
            This will permanently delete <span className="dns-mono">dnsstream/settings</span> from
            the app KV store and restore default dataset and threshold settings. This action cannot
            be undone.
          </Text>
          <Divider />
          <Text variant="body-xs-normal" color="subtle">
            Action: DELETE /kvstore/dnsstream/settings
          </Text>
        </div>
      </Modal>
    </div>
  );
}
