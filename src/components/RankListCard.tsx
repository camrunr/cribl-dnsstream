import { Card, Skeleton, Text } from '@capra/core';

export interface RankListItem {
  id: string;
  label: string;
  value: string;
  detail?: string;
  onClick?: () => void;
}

interface RankListCardProps {
  title: string;
  description?: string;
  items: RankListItem[];
  isLoading?: boolean;
  emptyText?: string;
}

/** Compact top-N / bottom-N ranked list card used by the Overview domain panels */
export function RankListCard({
  title,
  description,
  items,
  isLoading = false,
  emptyText = 'No data in selected window',
}: RankListCardProps) {
  return (
    <Card className="dns-card">
      <Card.Header>
        <div className="dns-card-header-text">
          <Card.Title variant="heading-xs">{title}</Card.Title>
          {description && <Card.Description>{description}</Card.Description>}
        </div>
      </Card.Header>
      <Card.Content>
        {isLoading ? (
          <Skeleton active title={false} paragraph={{ rows: 6 }} />
        ) : items.length === 0 ? (
          <div className="dns-rank-empty">
            <Text variant="body-sm-normal" color="subtle">
              {emptyText}
            </Text>
          </div>
        ) : (
          <ol className="dns-rank-list">
            {items.map((item, idx) => (
              <li key={item.id}>
                <button
                  type="button"
                  className="dns-rank-row"
                  onClick={item.onClick}
                  disabled={!item.onClick}
                  title={item.label}
                >
                  <span className="dns-rank-index">{idx + 1}</span>
                  <span className="dns-rank-main">
                    <span className="dns-rank-domain dns-mono">{item.label}</span>
                    {item.detail && <span className="dns-rank-detail">{item.detail}</span>}
                  </span>
                  <span className="dns-rank-value">{item.value}</span>
                </button>
              </li>
            ))}
          </ol>
        )}
      </Card.Content>
    </Card>
  );
}
