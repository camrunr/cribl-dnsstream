import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import { getEchartsTheme } from '@capra/theme/visualizations';
import { Card, EmptyState, SkeletonGroup } from '@capra/core';
import { useHostTheme } from '../host-theme';

export type CapraPalette =
  | 'categorical.criblColor'
  | 'categorical.observable10'
  | 'categorical.criblTonal'
  | 'sequentialSingleHue.criblTeal'
  | 'diverging.criblCyanOrange';

interface ChartCardProps {
  title: string;
  description?: string;
  action?: React.ReactNode;
  option: echarts.EChartsCoreOption | null;
  height?: number;
  palette?: CapraPalette;
  isLoading?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  onChartClick?: (params: { name?: string; seriesName?: string; value?: unknown }) => void;
}

export function ChartCard({
  title,
  description,
  action,
  option,
  height = 280,
  palette = 'categorical.criblColor',
  isLoading = false,
  emptyTitle = 'No DNS data in selected window',
  emptyDescription = 'Adjust the time range or verify events are arriving in the dnscap dataset.',
  onChartClick,
}: ChartCardProps) {
  const themeMode = useHostTheme();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const clickHandlerRef = useRef(onChartClick);
  const optionRef = useRef(option);
  const hasOption = Boolean(option);

  useEffect(() => {
    clickHandlerRef.current = onChartClick;
  }, [onChartClick]);

  useEffect(() => {
    optionRef.current = option;
    if (chartRef.current && option && !isLoading) {
      chartRef.current.setOption({ backgroundColor: 'transparent', ...option }, { notMerge: true });
    }
  }, [option, isLoading]);

  // Initialize / re-initialize ECharts whenever Capra light/dark theme or palette changes
  useEffect(() => {
    const el = containerRef.current;
    if (!el || isLoading || !hasOption) return;

    const themeObj = getEchartsTheme({ palette, mode: themeMode });
    const chart = echarts.init(el, themeObj, { renderer: 'canvas' });
    chartRef.current = chart;

    if (optionRef.current) {
      chart.setOption({ backgroundColor: 'transparent', ...optionRef.current }, { notMerge: true });
    }

    const handleClick = (params: unknown) => {
      if (clickHandlerRef.current && params && typeof params === 'object') {
        const p = params as { name?: string; seriesName?: string; value?: unknown };
        clickHandlerRef.current(p);
      }
    };
    chart.on('click', handleClick);

    const resizeObserver = new ResizeObserver(() => {
      chart.resize();
    });
    resizeObserver.observe(el);

    return () => {
      resizeObserver.disconnect();
      chart.off('click', handleClick);
      chart.dispose();
      chartRef.current = null;
    };
  }, [themeMode, palette, isLoading, hasOption]);

  return (
    <Card className="dns-card">
      <Card.Header>
        <div className="dns-card-header-text">
          <Card.Title variant="heading-xs">{title}</Card.Title>
          {description && <Card.Description>{description}</Card.Description>}
        </div>
        {action && <Card.Action>{action}</Card.Action>}
      </Card.Header>
      <Card.Content>
        {isLoading ? (
          <div className="dns-chart-skeleton" style={{ height }}>
            <SkeletonGroup.Node active style={{ width: '100%', height: height - 16 }} />
          </div>
        ) : !option ? (
          <div className="dns-chart-empty" style={{ minHeight: height }}>
            <EmptyState
              size="md"
              theme={themeMode}
              title={emptyTitle}
              description={emptyDescription}
            />
          </div>
        ) : (
          <div ref={containerRef} className="dns-chart-canvas" style={{ height }} />
        )}
      </Card.Content>
    </Card>
  );
}
