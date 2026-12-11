import { Card, Pill, Skeleton, Text } from '@capra/core';

export type KpiStatus = 'default' | 'success' | 'warning' | 'danger' | 'info' | 'highlight';

interface KpiCardProps {
  label: string;
  value: string;
  subtitle?: string;
  status?: KpiStatus;
  statusLabel?: string;
  isLoading?: boolean;
  onClick?: () => void;
}

export function KpiCard({
  label,
  value,
  subtitle,
  status,
  statusLabel,
  isLoading = false,
  onClick,
}: KpiCardProps) {
  const content = (
    <Card className={onClick ? 'dns-kpi-card dns-kpi-card--clickable' : 'dns-kpi-card'}>
      <Card.Content>
        <div className="dns-kpi-inner">
          <div className="dns-kpi-top">
            <Text variant="body-sm-semibold" color="subtle">
              {label}
            </Text>
            {statusLabel && status && (
              <Pill appearance={status} variant="muted">
                {statusLabel}
              </Pill>
            )}
          </div>
          {isLoading ? (
            <div className="dns-kpi-skeleton">
              <Skeleton active title={{ width: '55%' }} paragraph={{ rows: 1, width: '80%' }} />
            </div>
          ) : (
            <>
              <Text variant="metric-lg" color="default">
                {value}
              </Text>
              {subtitle && (
                <Text variant="body-xs-normal" color="subtle">
                  {subtitle}
                </Text>
              )}
            </>
          )}
        </div>
      </Card.Content>
    </Card>
  );

  if (onClick) {
    return (
      <button type="button" className="dns-kpi-button-wrap" onClick={onClick}>
        {content}
      </button>
    );
  }
  return content;
}
