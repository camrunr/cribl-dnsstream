import { useState } from 'react';
import {
  Button,
  Divider,
  Popover,
  Text,
  TextField,
  ToggleButtonGroup,
} from '@capra/core';
import { ClockOutlined, ReloadOutlined } from '@capra/icons';
import { useDnsApp } from '../context/DnsAppContext';
import type { TimeScopeValue } from '../types/dns';

interface Preset {
  key: string;
  label: string;
  earliest: string;
}

const QUICK_PRESETS: Preset[] = [
  { key: '15m', label: 'Last 15 minutes', earliest: '-15m' },
  { key: '1h', label: 'Last 1 hour', earliest: '-1h' },
  { key: '6h', label: 'Last 6 hours', earliest: '-6h' },
  { key: '24h', label: 'Last 24 hours', earliest: '-24h' },
  { key: '7d', label: 'Last 7 days', earliest: '-7d' },
  { key: '30d', label: 'Last 30 days', earliest: '-30d' },
];

function formatScopeLabel(scope: TimeScopeValue): string {
  if (scope.label) return scope.label;
  if (scope.mode === 'relative') {
    const found = QUICK_PRESETS.find((p) => p.earliest === scope.earliest);
    if (found) return found.label;
    return `${scope.earliest} to ${scope.latest}`;
  }
  const fmt = (v: string | number) => {
    const ms = typeof v === 'number' ? v * 1000 : Date.parse(v);
    if (Number.isNaN(ms)) return String(v);
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: scope.timezoneMode === 'utc' ? 'UTC' : undefined,
    }).format(new Date(ms));
  };
  return `${fmt(scope.earliest)} – ${fmt(scope.latest)}`;
}

export function TimeScopeControl() {
  const { timeScope, setTimeScope, refresh, isRefreshing, isLoading } = useDnsApp();
  const [isOpen, setIsOpen] = useState(false);
  const [customEarliest, setCustomEarliest] = useState(
    typeof timeScope.earliest === 'string' ? timeScope.earliest : '-24h',
  );
  const [customLatest, setCustomLatest] = useState(
    typeof timeScope.latest === 'string' ? timeScope.latest : 'now',
  );
  const [tzMode, setTzMode] = useState<'local' | 'utc'>(timeScope.timezoneMode);
  const [validationErr, setValidationErr] = useState<string | null>(null);

  const handlePresetClick = (preset: Preset) => {
    setValidationErr(null);
    setCustomEarliest(preset.earliest);
    setCustomLatest('now');
    setTimeScope({
      mode: 'relative',
      earliest: preset.earliest,
      latest: 'now',
      presetKey: preset.key,
      label: preset.label,
      timezoneMode: tzMode,
    });
    setIsOpen(false);
  };

  const handleApplyCustom = () => {
    const e = customEarliest.trim();
    const l = customLatest.trim() || 'now';
    if (!e) {
      setValidationErr('Enter an earliest time (e.g. -2h, -3d, or ISO timestamp).');
      return;
    }

    const isRel = /^-\d+[smhdw]$/.test(e);
    if (isRel) {
      setValidationErr(null);
      setTimeScope({
        mode: 'relative',
        earliest: e,
        latest: l,
        label: `${e} to ${l}`,
        timezoneMode: tzMode,
      });
      setIsOpen(false);
      return;
    }

    const eMs = Date.parse(e);
    const lMs = l === 'now' ? Date.now() : Date.parse(l);
    if (Number.isNaN(eMs) || Number.isNaN(lMs)) {
      setValidationErr('Use relative syntax (-15m, -6h, -7d) or valid ISO timestamps.');
      return;
    }
    if (eMs >= lMs) {
      setValidationErr('Start time must be earlier than end time.');
      return;
    }
    setValidationErr(null);
    setTimeScope({
      mode: 'absolute',
      earliest: Math.floor(eMs / 1000),
      latest: Math.floor(lMs / 1000),
      timezoneMode: tzMode,
    });
    setIsOpen(false);
  };

  const handleTzChange = (keys: Set<string | number>) => {
    const first = Array.from(keys)[0];
    if (first === 'local' || first === 'utc') {
      setTzMode(first);
      setTimeScope({ ...timeScope, timezoneMode: first });
    }
  };

  const triggerLabel = `${formatScopeLabel(timeScope)} (${timeScope.timezoneMode === 'utc' ? 'UTC' : 'Local'})`;

  return (
    <div className="dns-timescope-group">
      <Popover
        isOpen={isOpen}
        onOpenChange={setIsOpen}
        placement="bottomRight"
        content={
          <div className="dns-timescope-popover">
            <div className="dns-timescope-section">
              <Text variant="body-xs-semibold" color="subtle">
                Quick Ranges
              </Text>
              <div className="dns-timescope-presets">
                {QUICK_PRESETS.map((preset) => {
                  const active =
                    timeScope.mode === 'relative' && timeScope.earliest === preset.earliest;
                  return (
                    <Button
                      key={preset.key}
                      size="sm"
                      variant={active ? 'primary' : 'secondary'}
                      onClick={() => handlePresetClick(preset)}
                    >
                      {preset.label}
                    </Button>
                  );
                })}
              </div>
            </div>

            <Divider />

            <div className="dns-timescope-section">
              <Text variant="body-xs-semibold" color="subtle">
                Custom Range (Relative or ISO)
              </Text>
              <div className="dns-timescope-custom-row">
                <TextField
                  label="Earliest"
                  size="sm"
                  value={customEarliest}
                  onChange={setCustomEarliest}
                  placeholder="-24h or 2026-12-09T00:00:00Z"
                />
                <TextField
                  label="Latest"
                  size="sm"
                  value={customLatest}
                  onChange={setCustomLatest}
                  placeholder="now"
                />
              </div>
              {validationErr && (
                <Text variant="body-xs-normal" color="warning">
                  {validationErr}
                </Text>
              )}
              <div className="dns-timescope-footer">
                <ToggleButtonGroup
                  aria-label="Timezone display"
                  size="sm"
                  disallowEmptySelection
                  selectedKeys={[tzMode]}
                  onSelectionChange={handleTzChange}
                  items={[
                    { key: 'local', text: 'Local' },
                    { key: 'utc', text: 'UTC' },
                  ]}
                />
                <Button size="sm" variant="primary" onClick={handleApplyCustom}>
                  Apply
                </Button>
              </div>
            </div>
          </div>
        }
      >
        <Button size="sm" variant="secondary" leadingIcon={ClockOutlined}>
          {triggerLabel}
        </Button>
      </Popover>

      <Button
        size="sm"
        variant="secondary"
        leadingIcon={ReloadOutlined}
        pending={isRefreshing || isLoading}
        onClick={refresh}
      >
        Refresh
      </Button>
    </div>
  );
}
