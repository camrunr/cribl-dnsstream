import React from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { Alert, Tag, Text, VerticalNavigation } from '@capra/core';
import {
  BookOutlined,
  Cog,
  DashboardOutlined,
  Globe,
  MonitoringOutlined,
  SearchOutlined,
  SecurityScan,
} from '@capra/icons';
import { useDnsApp } from '../context/DnsAppContext';
import { isExplorerPath } from '../utils/explorerNavigation';

export function AppShell({ children }: { children: React.ReactNode }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { settings, error, partialErrors, refresh } = useDnsApp();

  const isActive = (path: string) => {
    if (path === '/') return location.pathname === '/' || location.pathname === '';
    if (path === '/explorer') return isExplorerPath(location.pathname);
    return location.pathname === path || location.pathname.startsWith(`${path}/`);
  };

  return (
    <div className="dns-shell">
      <VerticalNavigation aria-label="Cribl DNSStream navigation" defaultCollapsed={false}>
        <div className="dns-nav-brand">
          <div className="dns-nav-brand-icon">
            <Globe />
          </div>
          <div className="dns-nav-brand-text">
            <Text variant="heading-xs">DNSStream</Text>
            <div className="dns-nav-brand-meta">
              <Tag size="sm" color="criblTeal">
                OCSF 4003
              </Tag>
            </div>
          </div>
        </div>

        <VerticalNavigation.ItemList>
          <VerticalNavigation.Item
            icon={<DashboardOutlined />}
            label="Overview"
            isActive={isActive('/')}
            onClick={() => navigate('/')}
          />
          <VerticalNavigation.Item
            icon={<MonitoringOutlined />}
            label="Health & Performance"
            isActive={isActive('/health')}
            onClick={() => navigate('/health')}
          />
          <VerticalNavigation.Item
            icon={<SecurityScan />}
            label="Security & Threats"
            isActive={isActive('/security')}
            onClick={() => navigate('/security')}
          />
          <VerticalNavigation.Item
            icon={<SearchOutlined />}
            label="Query Explorer"
            isActive={isActive('/explorer')}
            onClick={() => navigate('/explorer')}
          />
        </VerticalNavigation.ItemList>

        <VerticalNavigation.Footer>
          <VerticalNavigation.Item
            icon={<Cog />}
            label="Settings"
            isActive={isActive('/settings')}
            onClick={() => navigate('/settings')}
          />
          <VerticalNavigation.Item
            icon={<BookOutlined />}
            label="Documentation"
            isActive={isActive('/docs')}
            onClick={() => navigate('/docs')}
          />
          <VerticalNavigation.Collapse />
        </VerticalNavigation.Footer>
      </VerticalNavigation>

      <main className="dns-main">
        {error && (
          <div className="dns-banner-wrap">
            <Alert
              appearance="danger"
              title={`Unable to query dataset "${settings.dataset}"`}
              action={{ label: 'Retry', onClick: refresh }}
            >
              {error}
            </Alert>
          </div>
        )}
        {!error && partialErrors.length > 0 && (
          <div className="dns-banner-wrap">
            <Alert
              appearance="warning"
              title={`${partialErrors.length} panel query warning${partialErrors.length === 1 ? '' : 's'}`}
              action={{ label: 'Retry', onClick: refresh }}
            >
              {partialErrors[0]}
            </Alert>
          </div>
        )}
        <div className="dns-main-scroll">{children}</div>
      </main>
    </div>
  );
}
