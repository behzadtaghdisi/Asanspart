import { Alert, Badge, Button, Card, FileButton, Group, Loader, Modal, Stack, Text } from '@mantine/core';
import { modals } from '@mantine/modals';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { IconBox, IconCloudDownload, IconDownload, IconRefresh, IconShieldLock, IconTrash, IconUpload } from '@tabler/icons-react';
import { useState } from 'react';
import { get, post, upload } from '../lib/api';
import { notifyError, notifyOk } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { CoreVersions, Node } from '../lib/types';

/** newer reports whether version a (such as v0.8.1 or 1.14.8) is newer than b. */
export function newer(a?: string, b?: string): boolean {
  if (!a || !b) return false;
  const p = (v: string) => v.replace(/^v/, '').split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : 0));
  const x = p(a);
  const y = p(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
  }
  return false;
}

// CoresModal shows a node's cores: Xray and WireGuard, built into the node
// program; OpenVPN and sing-box, installed on the server only when asked.
export function CoresModal({ node, onClose }: { node: Node; onClose: () => void }) {
  const i = useI18n();
  const { t } = i;
  const qc = useQueryClient();
  const [checking, setChecking] = useState(false);
  const [uploading, setUploading] = useState(false);
  const versions = useQuery({ queryKey: ['core-versions'], queryFn: () => get<CoreVersions>('/cores/versions') });
  const action = useAction((a: string) => post(`/nodes/${node.id}/actions/${a}`), {
    invalidate: ['nodes'],
    success: t('دستور به نود رفت؛ چند دقیقه طول می‌کشد', 'Sent to the node; it takes a few minutes'),
  });
  const check = async () => {
    setChecking(true);
    try {
      qc.setQueryData(['core-versions'], await get<CoreVersions>('/cores/versions?check=1'));
    } catch (e) {
      notifyError(e, i);
    } finally {
      setChecking(false);
    }
  };
  const uploadSingBox = async (f: File | null) => {
    if (!f) return;
    setUploading(true);
    try {
      await upload(`/nodes/${node.id}/singbox/upload`, f);
      notifyOk(t('فایل به نود رفت؛ نصب چند ثانیه طول می‌کشد', 'Sent to the node; installing takes a few seconds'));
      qc.invalidateQueries({ queryKey: ['nodes'] });
    } catch (e) {
      notifyError(e, i);
    } finally {
      setUploading(false);
    }
  };
  const v = versions.data;
  const c = node.cores;
  const ov = c?.openvpn;
  const sb = c?.singbox;
  const busy = ov?.installing || ov?.removing;
  const sbBusy = sb?.installing || sb?.removing;
  const nodeBehind = !!v && !!node.nodeVersion && node.nodeVersion !== v.panel;
  const panelBehind = !!v && newer(v.latest, v.panel);
  const sbBehind = !!sb?.installed && newer(v?.singbox, sb.version);

  return (
    <Modal opened onClose={onClose} title={t(`هسته‌های «${node.name}»`, `Cores of “${node.name}”`)} size="lg" centered>
      <Stack>
        <Card withBorder>
          <Group justify="space-between">
            <Group gap="xs">
              <IconBox size={20} />
              <Text fw={700}>Xray</Text>
              {node.xrayVersion && (
                <Badge variant="light" color="teal" className="ltr">
                  {node.xrayVersion}
                </Badge>
              )}
              {node.nodeVersion && (
                <Badge variant="light" color="gray" className="ltr">
                  asanspart {node.nodeVersion}
                </Badge>
              )}
            </Group>
            <Button size="xs" variant="light" leftSection={<IconRefresh size={15} />} loading={checking} onClick={check}>
              {t('بررسی به‌روزرسانی', 'Check for updates')}
            </Button>
          </Group>
          <Text size="sm" c="dimmed" mt="xs">
            {t(
              'Xray داخل برنامه‌ی نود است؛ با به‌روزرسانی نود، Xray هم هم‌نسخه‌ی پنل می‌شود.',
              'Xray is built into the node program; updating the node brings it to the panel’s Xray.',
            )}
          </Text>
          {v && (
            <Stack gap={6} mt="xs">
              <Text size="xs" className="ltr" ta="start">
                {t('پنل: ', 'Panel: ')}
                {v.panel} · Xray {v.xray}
                {v.latest ? ` · ${t('آخرین نسخه‌ی منتشرشده: ', 'latest release: ')}${v.latest}` : ''}
              </Text>
              {nodeBehind ? (
                <Alert color="orange" variant="light" p="xs">
                  <Group justify="space-between">
                    <Text size="xs">
                      {t(
                        `نسخه‌ی نود (${node.nodeVersion}) با پنل (${v.panel}) فرق دارد. با دکمه، برنامه‌ی خود پنل به نود فرستاده و نصب می‌شود (نود به GitHub نیاز ندارد).`,
                        `The node (${node.nodeVersion}) differs from the panel (${v.panel}). The button sends the panel’s own program to the node and installs it (the node needs no GitHub).`,
                      )}
                    </Text>
                    <Button
                      size="xs"
                      leftSection={<IconCloudDownload size={15} />}
                      disabled={!node.connected}
                      loading={action.isPending}
                      onClick={() => action.mutate('update')}
                    >
                      {t('به‌روزرسانی نود', 'Update the node')}
                    </Button>
                  </Group>
                </Alert>
              ) : (
                node.nodeVersion && (
                  <Text size="xs" c="teal">
                    {t('نود هم‌نسخه‌ی پنل است.', 'The node runs the panel’s version.')}
                  </Text>
                )
              )}
              {panelBehind && (
                <Alert color="blue" variant="light" p="xs">
                  <Text size="xs">
                    {t(
                      `نسخه‌ی ${v.latest} (با Xray جدیدتر) منتشر شده. اول خود پنل را از «نگه‌داری ← به‌روزرسانی» به‌روز کن، بعد نودها را.`,
                      `${v.latest} (with a newer Xray) is out. Update the panel first under Maintenance → Update, then the nodes.`,
                    )}
                  </Text>
                </Alert>
              )}
            </Stack>
          )}
        </Card>

        {!c ? (
          <Alert color="yellow">
            {t(
              'این نود هنوز وضعیت هسته‌ها را نفرستاده. نسخه‌ی نود را به‌روز کن یا صبر کن وصل شود.',
              'The node has not reported its cores yet. Update the node or wait for it to connect.',
            )}
          </Alert>
        ) : (
          <>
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
                {t('داخلی (با استتار AmneziaWG)؛ نصب نمی‌خواهد.', 'Built in (with AmneziaWG obfuscation); nothing to install.')}
              </Text>
            </Card>

            <Card withBorder>
              <Group justify="space-between">
                <Group gap="xs">
                  <IconBox size={20} />
                  <Text fw={700}>sing-box</Text>
                  {sb?.installed ? (
                    <Badge variant="light" color="teal" className="ltr">
                      {sb.version}
                    </Badge>
                  ) : (
                    <Badge variant="light" color="gray">
                      {t('نصب نیست', 'Not installed')}
                    </Badge>
                  )}
                  {sb?.installed && (
                    <Badge variant="dot" color={sb.running ? 'teal' : 'gray'}>
                      {sb.running ? t('در حال اجرا', 'Running') : t('بیکار', 'Idle')}
                    </Badge>
                  )}
                  {sbBusy && <Loader size="xs" />}
                </Group>
                <Group gap="xs">
                  {sb?.installed ? (
                    <>
                      {sbBehind && (
                        <Button size="xs" leftSection={<IconCloudDownload size={15} />} disabled={sbBusy || !node.connected} loading={action.isPending} onClick={() => action.mutate('singbox-update')}>
                          {t(`به‌روزرسانی به ${v?.singbox}`, `Update to ${v?.singbox}`)}
                        </Button>
                      )}
                      <Button
                        color="red"
                        variant="light"
                        size="xs"
                        leftSection={<IconTrash size={15} />}
                        disabled={sbBusy}
                        onClick={() =>
                          modals.openConfirmModal({
                            title: t('حذف sing-box از نود', 'Remove sing-box from the node'),
                            children: (
                              <Text size="sm">
                                {t(
                                  'اینباندهای sing-box این نود متوقف می‌شوند و WireGuardهای روی sing-box به WireGuard داخلی برمی‌گردند.',
                                  'The node’s sing-box inbounds stop, and WireGuard inbounds on sing-box go back to the built-in WireGuard.',
                                )}
                              </Text>
                            ),
                            confirmProps: { color: 'red' },
                            onConfirm: () => action.mutate('singbox-uninstall'),
                          })
                        }
                      >
                        {t('حذف', 'Remove')}
                      </Button>
                    </>
                  ) : (
                    <>
                      <Button size="xs" leftSection={<IconDownload size={15} />} disabled={sbBusy || !node.connected} loading={action.isPending} onClick={() => action.mutate('singbox-install')}>
                        {t('نصب روی این نود', 'Install on this node')}
                      </Button>
                      <FileButton onChange={uploadSingBox} accept=".gz,.tgz,application/gzip,application/octet-stream">
                        {(props) => (
                          <Button {...props} size="xs" variant="light" leftSection={<IconUpload size={15} />} loading={uploading} disabled={sbBusy || !node.connected}>
                            {t('آپلود فایل', 'Upload a file')}
                          </Button>
                        )}
                      </FileButton>
                    </>
                  )}
                </Group>
              </Group>
              {sb?.installing && (
                <Text size="sm" mt="xs">
                  {t('در حال نصب…', 'Installing…')}
                </Text>
              )}
              {(sb?.inbounds ?? []).length > 0 && (
                <Group gap={6} mt="xs">
                  <Text size="xs" c="dimmed">
                    {t('اینباندها:', 'Inbounds:')}
                  </Text>
                  {sb!.inbounds!.map((tag) => (
                    <Badge key={tag} size="sm" variant="dot" color="teal">
                      {tag}
                    </Badge>
                  ))}
                </Group>
              )}
              {sb?.error && (
                <Alert color="red" mt="xs" p="xs">
                  <Text size="xs">{sb.error}</Text>
                </Alert>
              )}
              <Text size="sm" c="dimmed" mt="xs">
                {t(
                  'برای Hysteria2، TUIC، AnyTLS، NaiveProxy و WireGuard روی sing-box. نود آخرین نسخه را از GitHub می‌گیرد؛ اگر نود به GitHub دسترسی ندارد، فایل sing-box-…-linux-amd64.tar.gz را از صفحه‌ی Releases بگیر و «آپلود فایل» بزن.',
                  'For Hysteria2, TUIC, AnyTLS, NaiveProxy and WireGuard on sing-box. The node downloads the newest release from GitHub; if it cannot reach GitHub, get sing-box-…-linux-amd64.tar.gz from the Releases page and use “Upload a file”.',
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
                    {t('حذف', 'Remove')}
                  </Button>
                ) : (
                  <Button size="xs" leftSection={<IconDownload size={15} />} disabled={busy || !node.connected} loading={action.isPending} onClick={() => action.mutate('openvpn-install')}>
                    {t('نصب روی این نود', 'Install on this node')}
                  </Button>
                )}
              </Group>
              {ov?.installing && (
                <Text size="sm" mt="xs">
                  {t('در حال نصب… (apt/dnf روی سرور)', 'Installing… (apt/dnf on the server)')}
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
            </Card>
          </>
        )}
      </Stack>
    </Modal>
  );
}
