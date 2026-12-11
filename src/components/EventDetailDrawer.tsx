import { useState } from 'react';
import { Button, Collapse, Divider, Drawer, Pill, Tag, Text } from '@capra/core';
import { CopyOutlined } from '@capra/icons';
import type { DnsRawEvent } from '../types/dns';
import { formatLatencyMs, formatTimestamp } from '../utils/dnsSecurity';

interface EventDetailDrawerProps {
  event: DnsRawEvent | null;
  timezoneMode: 'local' | 'utc';
  onClose: () => void;
  onFilterBy?: (field: 'hostname' | 'src' | 'dst' | 'rcode', value: string) => void;
}

function getRcodeAppearance(rcode?: string): 'success' | 'warning' | 'danger' | 'default' {
  if (!rcode) return 'default';
  if (rcode === 'NoError') return 'success';
  if (rcode === 'NXDomain') return 'warning';
  return 'danger';
}

export function EventDetailDrawer({
  event,
  timezoneMode,
  onClose,
  onFilterBy,
}: EventDetailDrawerProps) {
  const [copied, setCopied] = useState(false);

  // query_time/response_time are 0 on the leg that lacks them; both must be
  // real epoch values or the "RTT" would just be the other leg's timestamp.
  const rttMs =
    event?.query_time !== undefined &&
    event?.response_time !== undefined &&
    event.query_time > 0 &&
    event.response_time > 0 &&
    event.response_time >= event.query_time
      ? event.response_time - event.query_time
      : null;

  const rawJson = (() => {
    if (!event) return '';
    if (event._raw) {
      try {
        return JSON.stringify(JSON.parse(event._raw), null, 2);
      } catch {
        return event._raw;
      }
    }
    return JSON.stringify(event, null, 2);
  })();

  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(rawJson);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard may be blocked in sandboxed iframes
    }
  };

  return (
    <Drawer
      isOpen={Boolean(event)}
      onClose={onClose}
      placement="right"
      width={560}
      title={
        event ? (
          <Drawer.ExpandedTitleLayout>
            <Drawer.Heading>{event.hostname || 'DNS Event'}</Drawer.Heading>
            <Drawer.Description>
              {event.activity_id === 1 ? 'DNS Query (400301)' : event.activity_id === 2 ? 'DNS Response (400302)' : `OCSF 4003 (activity ${event.activity_id ?? '--'})`}
              {' · '}
              {formatTimestamp(event._time, timezoneMode)}
            </Drawer.Description>
          </Drawer.ExpandedTitleLayout>
        ) : undefined
      }
      footer={
        event ? (
          <div className="dns-drawer-footer">
            <Button size="sm" variant="secondary" leadingIcon={CopyOutlined} onClick={handleCopyJson}>
              {copied ? 'Copied JSON' : 'Copy Raw OCSF JSON'}
            </Button>
            <Button size="sm" variant="primary" onClick={onClose}>
              Close
            </Button>
          </div>
        ) : undefined
      }
    >
      {event && (
        <div className="dns-drawer-body">
          <div className="dns-drawer-badges">
            <Tag color={event.activity_id === 1 ? 'blue' : 'criblTeal'}>
              {event.activity_id === 1 ? 'Query' : event.activity_id === 2 ? 'Response' : 'Traffic'}
            </Tag>
            {event.qtype && <Tag color="indigo">{event.qtype}</Tag>}
            {event.proto && <Tag color={event.proto === 'tcp' ? 'orange' : 'default'}>{event.proto.toUpperCase()}</Tag>}
            {event.rcode && (
              <Pill appearance={getRcodeAppearance(event.rcode)} variant="muted">
                {event.rcode}
              </Pill>
            )}
          </div>

          {onFilterBy && (
            <div className="dns-drawer-quick-filters">
              {event.hostname && (
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => {
                    onFilterBy('hostname', event.hostname!);
                    onClose();
                  }}
                >
                  Filter by Hostname
                </Button>
              )}
              {event.src_ip && (
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => {
                    onFilterBy('src', event.src_ip!);
                    onClose();
                  }}
                >
                  Filter by Client IP
                </Button>
              )}
              {event.dst_ip && (
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => {
                    onFilterBy('dst', event.dst_ip!);
                    onClose();
                  }}
                >
                  Filter by Resolver IP
                </Button>
              )}
            </div>
          )}

          <Divider />

          <div className="dns-kv-section">
            <Text variant="heading-xs">DNS Query & Transaction</Text>
            <dl className="dns-dl">
              <dt>Hostname</dt>
              <dd className="dns-mono">{event.hostname || '--'}</dd>
              <dt>Record Type / Class</dt>
              <dd>{`${event.qtype || '--'} / ${event.qclass || 'IN'}`}</dd>
              <dt>Packet / Tx UID</dt>
              <dd className="dns-mono">{event.packet_uid ?? '--'}</dd>
              <dt>RCode</dt>
              <dd>{event.rcode ? `${event.rcode} (${event.rcode_id ?? '--'})` : '--'}</dd>
              <dt>Opcode ID</dt>
              <dd>{event.opcode_id ?? '--'}</dd>
              {rttMs !== null && (
                <>
                  <dt>Observed RTT</dt>
                  <dd>{formatLatencyMs(rttMs)}</dd>
                </>
              )}
            </dl>
          </div>

          <Divider />

          <div className="dns-kv-section">
            <Text variant="heading-xs">Network Endpoints & Capture Sensor</Text>
            <dl className="dns-dl">
              <dt>Client (Source)</dt>
              <dd className="dns-mono">
                {event.src_ip ? `${event.src_ip}:${event.src_port ?? '--'}` : '--'}
              </dd>
              <dt>Resolver (Destination)</dt>
              <dd className="dns-mono">
                {event.dst_ip ? `${event.dst_ip}:${event.dst_port ?? '--'}` : '--'}
              </dd>
              <dt>Protocol / IP Version</dt>
              <dd>{`${(event.proto || '--').toUpperCase()} / IPv${event.ip_ver ?? '?'}`}</dd>
              <dt>Sensor Host</dt>
              <dd className="dns-mono">{event.sensor || '--'}</dd>
              <dt>Observation Leg</dt>
              <dd>{event.obs_leg || '--'}</dd>
              <dt>Capture Interface</dt>
              <dd className="dns-mono">{event.capture_if || '--'}</dd>
              <dt>Session ID</dt>
              <dd className="dns-mono">{event.session_id || '--'}</dd>
            </dl>
          </div>

          {Array.isArray(event.answers) && event.answers.length > 0 && (
            <>
              <Divider />
              <div className="dns-kv-section">
                <Text variant="heading-xs">Answers ({event.answers.length})</Text>
                <div className="dns-answers-list">
                  {event.answers.map((ans, idx) => (
                    <div key={`${ans.rdata ?? ''}-${idx}`} className="dns-answer-item dns-mono">
                      {ans.rdata ?? JSON.stringify(ans)}
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          <Divider />

          <Collapse title="Raw OCSF 4003 Event JSON" defaultExpanded={false}>
            <pre className="dns-code-block">{rawJson}</pre>
          </Collapse>
        </div>
      )}
    </Drawer>
  );
}
