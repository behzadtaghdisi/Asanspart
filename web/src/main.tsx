import '@fontsource-variable/vazirmatn';
import '@mantine/core/styles.css';
import '@mantine/notifications/styles.css';
import './styles.css';

import { DirectionProvider, MantineProvider, localStorageColorSchemeManager, useDirection } from '@mantine/core';
import { ModalsProvider } from '@mantine/modals';
import { Notifications } from '@mantine/notifications';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { StrictMode, useEffect, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import { App } from './App';
import { ErrorBoundary } from './components/Trouble';
import { BASE } from './lib/api';
import { I18nProvider, useI18n } from './lib/i18n';
import { AccentProvider, useAccent } from './lib/accent';
import { makeResolver, makeTheme } from './theme';

const queryClient = new QueryClient({
  defaultOptions: {
    // "always": browsers report "offline" wrongly when a VPN switches, and
    // requests would then wait without an end.
    queries: { retry: 1, staleTime: 10_000, refetchOnWindowFocus: false, networkMode: 'always' },
    mutations: { networkMode: 'always' },
  },
});

function DirSync() {
  const { dir } = useI18n();
  const { setDirection } = useDirection();
  useEffect(() => setDirection(dir), [dir, setDirection]);
  return null;
}

function Root() {
  const { dir, lang } = useI18n();
  const { accent } = useAccent();
  const theme = useMemo(() => makeTheme(accent), [accent]);
  const resolver = useMemo(() => makeResolver(accent), [accent]);
  useEffect(() => document.documentElement.setAttribute('data-accent', accent), [accent]);
  return (
    <DirectionProvider initialDirection={dir} detectDirection={false}>
      <DirSync />
      <MantineProvider
        theme={theme}
        cssVariablesResolver={resolver}
        defaultColorScheme="dark"
        colorSchemeManager={localStorageColorSchemeManager({
          key: 'asp-color-scheme',
        })}
      >
        <Notifications position={dir === 'rtl' ? 'bottom-left' : 'bottom-right'} />
        <ModalsProvider
          labels={{
            confirm: lang === 'fa' ? 'تأیید' : 'Confirm',
            cancel: lang === 'fa' ? 'انصراف' : 'Cancel',
          }}
        >
          <BrowserRouter basename={BASE || '/'}>
            <ErrorBoundary>
              <App />
            </ErrorBoundary>
          </BrowserRouter>
        </ModalsProvider>
      </MantineProvider>
    </DirectionProvider>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <I18nProvider>
        <AccentProvider>
          <Root />
        </AccentProvider>
      </I18nProvider>
    </QueryClientProvider>
  </StrictMode>,
);
