import { Alert, Badge, Button, Card, Group, Loader, Modal, Stack, Text } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconDownload, IconShieldLock, IconTrash } from '@tabler/icons-react';
import { post } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { Node } from '../lib/types';

// CoresModal shows a node's VPN cores: WireGuard, built into the node, and
// OpenVPN, which is installed on the server only when asked.
export function CoresModal({ node, onClose }: { node: Node; onClose: () => void }) {
  const { t } = useI18n();
  const action = useAction((a: string) => post(`/nodes/${node.id}/actions/${a}`), {
    invalidate: ['nodes'],
    success: t('دستور به نود رفت؛ چند دقیقه طول می‌کشد', 'Sent to the node; it takes a few minutes'),
  });
  const c = node.cores;
  const ov = c?.openvpn;
  const busy = ov?.installing || ov?.removing;
  return (
    <Modal opened onClose={onClose} title={t(`هسته‌های «${node.name}»`, `Cores of “${node.name}”`)} size="lg" centered>
      {!c ? (
        <Alert color="yellow">
          {t(
            'این نود هنوز وضعیت هسته‌ها را نفرستاده. نسخه‌ی نود را به‌روز کن یا صبر کن وصل شود.',
            'The node has not reported its cores yet. Update the node or wait for it to connect.',
          )}
        </Alert>
      ) : (
        <Stack>
          <Card withBorder>
            <Group justify="space-between">
              <Group gap="xs">
                <IconShieldLock size={20} />
                <Text fw={700}>WireGuard</Text>
                <Badge variant="light" color="teal">
                  {t('داخل نود', 'Built in')}
                </Badge>
              </Group>
              {(c.wireguard.running ?? []).length > 0 && (
                <Badge variant="dot" color="teal">
                  {t(`${c.wireguard.running!.length} اینباند فعال`, `${c.wireguard.running!.length} inbound(s) running`)}
                </Badge>
              )}
            </Group>
            <Text size="sm" c="dimmed" mt="xs">
              {t(
                'وایرگارد داخل خود برنامه‌ی نود است و نصب جدایی ندارد؛ فقط وقتی اینباند WireGuard به این نود بدهی روشن می‌شود. هر کاربر کلید و IP خودش را دارد و حجم، تاریخ، سرعت و تعداد دستگاه همزمانش کنترل می‌شود.',
                'WireGuard is part of the node program and needs no install; it runs only when this node has a WireGuard inbound. Each user has their own key and address, with traffic, expiry, speed and concurrent-device limits enforced.',
              )}
            </Text>
          </Card>

          <Card withBorder>
            <Group justify="space-between">
              <Group gap="xs">
                <IconShieldLock size={20} />
                <Text fw={700}>OpenVPN</Text>
                {ov?.installed ? (
                  <Badge variant="light" color="teal">
                    {t('نصب شده', 'Installed')} {ov.version}
                  </Badge>
                ) : (
                  <Badge variant="light" color="gray">
                    {t('نصب نیست', 'Not installed')}
                  </Badge>
                )}
                {busy && <Loader size="xs" />}
              </Group>
              {ov?.installed ? (
                <Button
                  color="red"
                  variant="light"
                  size="xs"
                  leftSection={<IconTrash size={15} />}
                  disabled={busy}
                  loading={action.isPending}
                  onClick={() =>
                    modals.openConfirmModal({
                      title: t('حذف OpenVPN از نود', 'Remove OpenVPN from the node'),
                      children: (
                        <Text size="sm">
                          {t(
                            'سرورهای OpenVPN این نود متوقف و برنامه‌ی openvpn از سرور پاک می‌شود. کاربرهای OpenVPN این نود قطع می‌شوند.',
                            'The node’s OpenVPN servers stop and openvpn is removed from the server. OpenVPN users of this node are disconnected.',
                          )}
                        </Text>
                      ),
                      confirmProps: { color: 'red' },
                      onConfirm: () => action.mutate('openvpn-uninstall'),
                    })
                  }
                >
                  {t('حذف هسته', 'Remove core')}
                </Button>
              ) : (
                <Button
                  size="xs"
                  leftSection={<IconDownload size={15} />}
                  disabled={busy || !node.connected}
                  loading={action.isPending}
                  onClick={() => action.mutate('openvpn-install')}
                >
                  {t('نصب روی این نود', 'Install on this node')}
                </Button>
              )}
            </Group>
            {ov?.installing && (
              <Text size="sm" mt="xs">
                {t('در حال نصب… (apt/dnf روی سرور)', 'Installing… (apt/dnf on the server)')}
              </Text>
            )}
            {ov?.removing && (
              <Text size="sm" mt="xs">
                {t('در حال حذف…', 'Removing…')}
              </Text>
            )}
            {(ov?.running ?? []).length > 0 && (
              <Group gap={6} mt="xs">
                <Text size="xs" c="dimmed">
                  {t('در حال اجرا:', 'Running:')}
                </Text>
                {ov!.running!.map((tag) => (
                  <Badge key={tag} size="sm" variant="dot" color="teal">
                    {tag}
                  </Badge>
                ))}
              </Group>
            )}
            {ov?.error && (
              <Alert color="red" mt="xs" p="xs">
                <Text size="xs">{ov.error}</Text>
              </Alert>
            )}
            <Text size="sm" c="dimmed" mt="xs">
              {t(
                'OpenVPN فقط روی نودهایی نصب می‌شود که خودت بخواهی. بعد از نصب، اینباند OpenVPN را به نود بده. کاربر با نام کاربری و رمز خودش وصل می‌شود و فایل .ovpn را از صفحه‌ی اشتراکش می‌گیرد؛ حجم، تاریخ و تعداد دستگاه همزمان کنترل می‌شود.',
                'OpenVPN is installed only on the nodes you choose. After installing, give the node an OpenVPN inbound. Users sign in with their username and password and get the .ovpn file from their subscription page; traffic, expiry and concurrent devices are enforced.',
              )}
            </Text>
          </Card>
          <Alert color="blue" variant="light">
            {t(
              'برای تانل: در «هاست‌ها» آدرس اینباند را IP یا دامنه‌ی سرور ایران بگذار؛ فایل‌های .conf و .ovpn کاربران به همان آدرس وصل می‌شوند.',
              'For tunnels: in Hosts, set the inbound’s address to your Iran server’s IP or domain; users’ .conf and .ovpn files then connect there.',
            )}
          </Alert>
        </Stack>
      )}
    </Modal>
  );
}
