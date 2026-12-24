import { Alert, Button, Center, Group, Stack, Text } from '@mantine/core';
import { IconCloudOff, IconRefresh } from '@tabler/icons-react';
import { useQueryClient, type Query } from '@tanstack/react-query';
import { Component, useEffect, useSyncExternalStore, type ReactNode } from 'react';
import { ApiError } from '../lib/api';
import { errorText } from '../lib/errors';
import { useI18n } from '../lib/i18n';

function Problem({ title, detail, action }: { title: string; detail?: string; action: ReactNode }) {
  return (
    <Center mih="60vh" p="md">
      <Stack align="center" gap="sm" maw={420}>
        <IconCloudOff size={44} stroke={1.5} />
        <Text fw={700} fz="lg" ta="center">
          {title}
        </Text>
        {detail && (
          <Text size="sm" c="dimmed" ta="center">
            {detail}
          </Text>
        )}
        {action}
      </Stack>
    </Center>
  );
}

/** NoConnection is shown when the panel does not answer at the start. */
export function NoConnection({ error, retry, busy }: { error: unknown; retry: () => void; busy: boolean }) {
  const i = useI18n();
  return (
    <Problem
      title={i.t('پنل جواب نمی‌دهد', 'The panel does not answer')}
      detail={`${errorText(error, i)} — ${i.t('هر چند ثانیه خودکار دوباره امتحان می‌شود.', 'trying again every few seconds.')}`}
      action={
        <Button variant="gradient" leftSection={<IconRefresh size={17} />} onClick={retry} loading={busy}>
          {i.t('تلاش دوباره', 'Try again')}
        </Button>
      }
    />
  );
}

function Crash() {
  const i = useI18n();
  return (
    <Problem
      title={i.t('این صفحه باز نشد', 'This page did not open')}
      detail={i.t('صفحه را تازه کن. اگر تکرار شد، آدرس همین صفحه را گزارش بده.', 'Reload the page. If it happens again, report the address of this page.')}
      action={
        <Button variant="gradient" leftSection={<IconRefresh size={17} />} onClick={() => location.reload()}>
          {i.t('تازه کردن صفحه', 'Reload')}
        </Button>
      }
    />
  );
}

/** ErrorBoundary shows a message instead of a blank page. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidCatch(error: unknown) {
    console.error(error);
  }
  render() {
    return this.state.failed ? <Crash /> : this.props.children;
  }
}

/** stuck: a query the open page waits for, which failed on the way. */
function stuck(q: Query): boolean {
  const e = q.state.error;
  return q.isActive() && q.state.data === undefined && e instanceof ApiError && (e.status === 0 || e.status >= 500);
}

/**
 * LoadTrouble says why a page stays empty. Pages show placeholders until
 * their data comes; when it could not be read, this offers to try again, and
 * tries by itself too.
 */
export function LoadTrouble() {
  const i = useI18n();
  const qc = useQueryClient();
  const cache = qc.getQueryCache();
  const first = useSyncExternalStore(
    (changed) => cache.subscribe(changed),
    () => cache.getAll().find(stuck),
  );
  const busy = first?.state.fetchStatus === 'fetching';
  const failed = !!first;
  useEffect(() => {
    if (!failed) return;
    const id = setInterval(() => qc.refetchQueries({ predicate: stuck }, { cancelRefetch: false }), 10_000);
    return () => clearInterval(id);
  }, [failed, qc]);
  if (!first) return null;
  return (
    <Alert color="orange" mb="md" radius="md" icon={<IconCloudOff size={18} />}>
      <Group justify="space-between" gap="sm">
        <Text size="sm" fw={600}>
          {i.t('اطلاعات این صفحه خوانده نشد: ', 'The data of this page could not be read: ')}
          {errorText(first.state.error, i)}
        </Text>
        <Button size="xs" color="orange" variant="light" leftSection={<IconRefresh size={15} />} loading={busy} onClick={() => qc.refetchQueries({ predicate: stuck })}>
          {i.t('تلاش دوباره', 'Try again')}
        </Button>
      </Group>
    </Alert>
  );
}
