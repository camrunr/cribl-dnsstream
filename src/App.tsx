import { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useHref, useLocation, useNavigate } from 'react-router-dom';
import { RouterProvider } from '@capra/core';
import { ThemeContext, getHostTheme, subscribeHostTheme, type HostTheme } from './host-theme';
import { DnsAppProvider } from './context/DnsAppContext';
import { AppShell } from './components/AppShell';
import { OverviewPage } from './pages/OverviewPage';
import { HealthPage } from './pages/HealthPage';
import { SecurityPage } from './pages/SecurityPage';
import { ExplorerPage } from './pages/ExplorerPage';
import { SettingsPage } from './pages/SettingsPage';
import { DocsPage } from './pages/DocsPage';
import { isExplorerPath } from './utils/explorerNavigation';
import './App.css';

function FallbackRoute() {
  const location = useLocation();
  if (isExplorerPath(location.pathname)) {
    return <ExplorerPage />;
  }
  return <Navigate to="/" replace />;
}

function RoutedApp() {
  const navigate = useNavigate();

  return (
    <RouterProvider navigate={navigate} useHref={useHref}>
      <DnsAppProvider>
        <AppShell>
          <Routes>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/health" element={<HealthPage />} />
            <Route path="/security" element={<SecurityPage />} />
            <Route path="/explorer" element={<ExplorerPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/docs" element={<DocsPage />} />
            <Route path="*" element={<FallbackRoute />} />
          </Routes>
        </AppShell>
      </DnsAppProvider>
    </RouterProvider>
  );
}

export function App() {
  const [theme, setTheme] = useState<HostTheme>(getHostTheme);

  useEffect(() => {
    return subscribeHostTheme(setTheme);
  }, []);

  const basename = window.CRIBL_BASE_PATH || '/';

  return (
    <ThemeContext.Provider value={theme}>
      <BrowserRouter basename={basename}>
        <RoutedApp />
      </BrowserRouter>
    </ThemeContext.Provider>
  );
}

export default App;
