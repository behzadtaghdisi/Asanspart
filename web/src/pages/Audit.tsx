import { Badge, Button, Card, Code, Group, Modal, ScrollArea, Skeleton, Table, Text, TextInput } from '@mantine/core';
import { useDebouncedValue } from '@mantine/hooks';
import { IconHistory, IconSearch } from '@tabler/icons-react';
import { useInfiniteQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Empty, PageHeader } from '../components/ui';
import { get, qs } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AuditEntry } from '../lib/types';

const PAGE = 50;

function actionColor(a: string) {
  if (a.endsWith('.delete') || a.includes('fail') || a.includes('revoke')) return 'red';
  if (a.endsWith('.create') || a.includes('enable')) return 'teal';
  if (a.startsWith('auth.') || a.startsWith('account.')) return 'blue';
  return 'brand';
}

export default function Audit() {
  const i = useI18n();
  const { t } = i;
  const [action, setAction] = useState('');
  const [debounced] = useDebouncedValue(action, 300);
  const [details, setDetails] = useState<AuditEntry | null>(null);
  const q = useInfiniteQuery({
    queryKey: ['audit', debounced],
    queryFn: ({ pageParam }) => get<AuditEntry[]>(`/audit${qs({ action: debounced, before: pageParam, limit: PAGE })}`),
    initialPageParam: 0,
    getNextPageParam: (last) => (last.length === PAGE ? last[last.length - 1].id : undefined),
  });
  const rows = q.data?.pages.flat() ?? [];

  return (
    <>
      <PageHeader icon={<IconHistory size={24} />} title={t('لاگ فعالیت', 'Activity log')} subtitle={t('هر تغییری که در پنل انجام شده', 'Every change made in the panel')} />
      <Card className="glass table-card">
        <Group p="md" style={{ borderBottom: '1px solid var(--asp-border)' }}>
          <TextInput
            placeholder={t('فیلتر کار، مثلاً user.create', 'Filter by action, e.g. user.create')}
            leftSection={<IconSearch size={16} />}
            value={action}
            onChange={(e) => setAction(e.currentTarget.value.trim())}
            w={320}
            classNames={{ input: 'ltr' }}
          />
        </Group>
        {!q.data ? (
          <Skeleton h={200} m="md" />
        ) : rows.length === 0 ? (
          <Empty title={t('چیزی ثبت نشده', 'Nothing logged')} />
        ) : (
          <ScrollArea>
            <Table miw={820}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('زمان', 'Time')}</Table.Th>
                  <Table.Th>{t('حساب', 'Account')}</Table.Th>
                  <Table.Th>{t('کار', 'Action')}</Table.Th>
                  <Table.Th>{t('روی', 'Target')}</Table.Th>
                  <Table.Th>IP</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((e) => (
                  <Table.Tr key={e.id} className={e.details ? 'row-click' : undefined} onClick={() => e.details && setDetails(e)}>
                    <Table.Td>
                      <Text size="sm">{i.dateTime(e.at)}</Text>
                      <Text size="xs" c="dimmed">
                        {i.ago(e.at)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" fw={600} className="ltr">
                        {e.adminName || '—'}
                      </Text>
                      {e.via && e.via !== 'session' && (
                        <Text size="xs" c="dimmed">
                          {e.via}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Badge color={actionColor(e.action)} variant="light" className="ltr">
                        {e.action}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" className="ltr">
                        {e.targetName || (e.targetId ? `${e.targetType} #${e.targetId}` : '—')}
                      </Text>
                    </Table.Td>
                    <Table.Td className="mono">{e.ip || '—'}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
        {q.hasNextPage && (
          <Group justify="center" p="md">
            <Button variant="default" loading={q.isFetchingNextPage} onClick={() => q.fetchNextPage()}>
              {t('بیشتر', 'Load more')}
            </Button>
          </Group>
        )}
      </Card>
      <Modal opened={!!details} onClose={() => setDetails(null)} title={details?.action} size="lg">
        <Code block className="ltr" style={{ whiteSpace: 'pre-wrap' }}>
          {JSON.stringify(details?.details, null, 2)}
        </Code>
      </Modal>
    </>
  );
}
