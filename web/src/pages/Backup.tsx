import { Alert, Badge, Button, Card, Code, FileButton, Group, List, Select, SimpleGrid, Stack, Switch, Text } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconArrowBackUp, IconDatabaseExport, IconDatabaseImport, IconDownload, IconRefresh, IconTransfer, IconUpload } from '@tabler/icons-react';
import { useState } from 'react';
import { PageHeader } from '../components/ui';
import { useQuery } from '@tanstack/react-query';
import { download, get, post, upload } from '../lib/api';
import { notifyError, notifyOk } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAdmins, useGroups } from '../lib/queries';
import type { Node } from '../lib/types';

interface UpdateInfo {
  version: string;
  latest?: string;
  available: boolean;
  pending: boolean;
  last?: string;
  lastLog?: string;
}

interface ImportReport {
  created: number;
  updated: number;
  skipped: number;
  groups: string[];
  devices: number;
  subPath?: string;
  problems: string[];
  dryRun: boolean;
}

const SCRIPT_URL = 'https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/scripts/remnawave-export.sh';

export default function Backup() {
  const i = useI18n();
  const { t } = i;
  const admins = useAdmins();
  const groups = useGroups();
  const [busy, setBusy] = useState('');
  const [rwFile, setRwFile] = useState<File | null>(null);
  const [existing, setExisting] = useState('skip');
  const [ownerId, setOwnerId] = useState<string | null>(null);
  const [groupId, setGroupId] = useState<string | null>(null);
  const [setPath, setSetPath] = useState(true);
  const [report, setReport] = useState<ImportReport | null>(null);
  const upd = useQuery({ queryKey: ['system-update'], queryFn: () => get<UpdateInfo>('/system/update'), refetchInterval: (q) => (q.state.data?.pending ? 3000 : false) });
  const nodes = useQuery({ queryKey: ['nodes'], queryFn: () => get<Node[]>('/nodes') });

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      notifyError(e, i);
    } finally {
      setBusy('');
    }
  };

  const restore = (file: File | null) => {
    if (!file) return;
    modals.openConfirmModal({
      title: t('بازگردانی بکاپ', 'Restore a backup'),
      children: (
        <Text size="sm">
          {t(
            `همه‌ی اطلاعات این پنل (کاربرها، نماینده‌ها، نودها، تنظیمات) با «${file.name}» جایگزین می‌شود و پنل ری‌استارت می‌شود. بعد با حساب‌های داخل بکاپ وارد شو.`,
            `Everything in this panel (users, resellers, nodes, settings) is replaced by "${file.name}" and the panel restarts. Then sign in with the accounts in the backup.`,
          )}
        </Text>
      ),
      labels: { confirm: t('جایگزین کن', 'Replace'), cancel: t('انصراف', 'Cancel') },
      confirmProps: { color: 'red' },
      onConfirm: () =>
        run('restore', async () => {
          await upload('/system/restore?confirm=replace-everything', file);
          notifyOk(t('بازگردانی شد؛ پنل ری‌استارت می‌شود…', 'Restored; the panel is restarting…'));
          setTimeout(() => window.location.reload(), 6000);
        }),
    });
  };

  const importRW = (dryRun: boolean) =>
    run(dryRun ? 'dry' : 'import', async () => {
      if (!rwFile) return;
      const q = new URLSearchParams({ existing, setPath: setPath ? '1' : '0', dryRun: dryRun ? '1' : '0' });
      if (ownerId) q.set('ownerId', ownerId);
      if (groupId) q.set('groupId', groupId);
      const r = await upload<ImportReport>(`/migrate/remnawave?${q}`, rwFile);
      setReport(r);
      if (!dryRun) notifyOk(t(`${i.num(r.created)} کاربر منتقل شد`, `${r.created} users moved`));
    });

  return (
    <>
      <PageHeader
        icon={<IconDatabaseExport size={24} />}
        title={t('نگه‌داری', 'Maintenance')}
        subtitle={t('به‌روزرسانی، بکاپ کامل، انتقال از Remnawave و برگشت به آن', 'Updates, full backups, moving from Remnawave and back')}
      />
      <Stack>
        <Card>
          <Stack gap="sm">
            <Group justify="space-between">
              <Group gap="xs">
                <IconRefresh size={18} />
                <Text fw={800}>{t('به‌روزرسانی', 'Updates')}</Text>
              </Group>
              <Group gap="xs">
                <Badge variant="light" className="ltr">
                  {t('نسخه‌ی فعلی ', 'now ')}
                  {upd.data?.version ?? '…'}
                </Badge>
                {upd.data?.latest && (
                  <Badge color={upd.data.latest === upd.data.version ? 'teal' : 'orange'} className="ltr">
                    {t('آخرین ', 'latest ')}
                    {upd.data.latest}
                  </Badge>
                )}
              </Group>
            </Group>
            {upd.data && !upd.data.available && (
              <Alert color="yellow" variant="light" p="xs">
                <Text size="xs">
                  {t(
                    'به‌روزرسانی از پنل روی این سرور هنوز فعال نیست. یک بار روی سرور این را بزن (یا asp ← به‌روزرسانی):',
                    'Updating from the panel is not set up on this server yet. Run this once on the server (or asp → Update):',
                  )}
                </Text>
                <Code block className="ltr" mt={4}>
                  bash &lt;(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh) update
                </Code>
              </Alert>
            )}
            <Group>
              <Button
                leftSection={<IconRefresh size={16} />}
                disabled={!upd.data?.available || upd.data?.pending}
                loading={busy === 'update' || upd.data?.pending}
                onClick={() =>
                  modals.openConfirmModal({
                    title: t('به‌روزرسانی پنل', 'Update the panel'),
                    children: (
                      <Text size="sm">
                        {t(
                          'آخرین نسخه روی همین سرور نصب و پنل ری‌استارت می‌شود (چند ثانیه). کاربرها قطع نمی‌شوند؛ نودها جدا به‌روز می‌شوند.',
                          'The newest version is installed on this server and the panel restarts (a few seconds). Users stay connected; nodes update separately.',
                        )}
                      </Text>
                    ),
                    onConfirm: () =>
                      run('update', async () => {
                        await post('/system/update', { target: 'both' });
                        notifyOk(t('درخواست شد؛ پنل چند ثانیه دیگر ری‌استارت می‌شود', 'Requested; the panel restarts in a few seconds'));
                        upd.refetch();
                      }),
                  })
                }
              >
                {t('به‌روزرسانی پنل', 'Update the panel')}
              </Button>
              <FileButton
                onChange={(f) =>
                  f &&
                  modals.openConfirmModal({
                    title: t('به‌روزرسانی با فایل', 'Update from a file'),
                    children: (
                      <Text size="sm">
                        {t(
                          `«${f.name}» روی این سرور نصب و پنل ری‌استارت می‌شود. برای سروری که به GitHub دسترسی ندارد: فایل asanspart-linux-amd64 را از صفحه‌ی Releases بگیر.`,
                          `"${f.name}" is installed on this server and the panel restarts. For a server that cannot reach GitHub: get asanspart-linux-amd64 from the Releases page.`,
                        )}
                      </Text>
                    ),
                    onConfirm: () =>
                      run('upload-update', async () => {
                        await upload('/system/update/upload?target=both', f);
                        notifyOk(t('فایل رسید؛ پنل چند ثانیه دیگر ری‌استارت می‌شود', 'Received; the panel restarts in a few seconds'));
                        upd.refetch();
                      }),
                  })
                }
              >
                {(props) => (
                  <Button {...props} variant="default" leftSection={<IconUpload size={16} />} disabled={!upd.data?.available || upd.data?.pending} loading={busy === 'upload-update'}>
                    {t('آپلود فایل برنامه', 'Upload the program')}
                  </Button>
                )}
              </FileButton>
              <Button
                variant="light"
                disabled={!nodes.data?.length}
                loading={busy === 'nodes'}
                onClick={() =>
                  run('nodes', async () => {
                    let ok = 0;
                    const failed: string[] = [];
                    for (const n of nodes.data ?? []) {
                      try {
                        await post(`/nodes/${n.id}/actions/update`);
                        ok++;
                      } catch {
                        failed.push(n.name);
                      }
                    }
                    notifyOk(
                      t(`${i.num(ok)} نود به‌روز می‌شود`, `${ok} nodes are updating`) +
                        (failed.length ? t(`؛ ناموفق: ${failed.join('، ')}`, `; failed: ${failed.join(', ')}`) : ''),
                    );
                  })
                }
              >
                {t('به‌روزرسانی همه‌ی نودها', 'Update every node')}
              </Button>
            </Group>
            {upd.data?.last && (
              <Text size="xs" c={upd.data.last.startsWith('ok') ? 'teal' : 'red'} className="ltr">
                {t('آخرین به‌روزرسانی: ', 'Last update: ')}
                {upd.data.last}
              </Text>
            )}
            {upd.data?.last?.startsWith('failed') && upd.data.lastLog && (
              <Code block className="ltr" style={{ maxHeight: 200, overflow: 'auto' }}>
                {upd.data.lastLog}
              </Code>
            )}
          </Stack>
        </Card>

        <SimpleGrid cols={{ base: 1, md: 2 }}>
          <Card>
            <Stack gap="sm">
              <Group gap="xs">
                <IconDownload size={18} />
                <Text fw={800}>{t('گرفتن بکاپ', 'Make a backup')}</Text>
              </Group>
              <Text size="sm" c="dimmed">
                {t(
                  'یک فایل با همه‌چیز: کاربرها با لینک و مصرفشان، نماینده‌ها و سهمیه‌ها، نودها، پروفایل‌ها، هاست‌ها، پلن‌ها، گواهی‌ها و تنظیمات.',
                  'One file with everything: users with their links and usage, resellers and pools, nodes, profiles, hosts, plans, certificates and settings.',
                )}
              </Text>
              <Button leftSection={<IconDownload size={16} />} loading={busy === 'backup'} onClick={() => run('backup', () => download('/system/backup', 'asanspart-backup.json.gz'))}>
                {t('دانلود بکاپ', 'Download a backup')}
              </Button>
              <Text size="xs" c="dimmed">
                {t('از خط فرمان:', 'From the command line:')}
              </Text>
              <Code block className="ltr">
                asanspart panel backup -out /root/asanspart.json.gz
              </Code>
              <Alert color="yellow" variant="light" p="xs">
                <Text size="xs">
                  {t(
                    'فایل کلید رمزنگاری پنل و رمز همه‌ی کاربرها را دارد؛ جای امن نگهش دار.',
                    "The file holds the panel's encryption key and every user's secrets; keep it safe.",
                  )}
                </Text>
              </Alert>
            </Stack>
          </Card>

          <Card>
            <Stack gap="sm">
              <Group gap="xs">
                <IconUpload size={18} />
                <Text fw={800}>{t('بازگردانی بکاپ (سرور جدید)', 'Restore a backup (new server)')}</Text>
              </Group>
              <List size="sm" spacing={4}>
                <List.Item>{t('روی سرور جدید پنل را نصب کن و وارد شو.', 'Install the panel on the new server and sign in.')}</List.Item>
                <List.Item>{t('فایل بکاپ را اینجا بده؛ همه‌چیز جایگزین و پنل ری‌استارت می‌شود.', 'Give the backup here; everything is replaced and the panel restarts.')}</List.Item>
                <List.Item>
                  {t(
                    'دامنه‌ی اشتراک را به IP سرور جدید ببر. نودها خودشان به پنل جدید وصل می‌شوند اگر آدرس پنل همان باشد؛ وگرنه از «نودها» دستور نصب را دوباره بزن.',
                    'Point the subscription domain at the new server. Nodes reconnect on their own if the panel address is the same; otherwise rerun the install command from Nodes.',
                  )}
                </List.Item>
              </List>
              <FileButton onChange={restore} accept=".gz,.json,application/gzip,application/json">
                {(props) => (
                  <Button {...props} color="red" variant="light" leftSection={<IconDatabaseImport size={16} />} loading={busy === 'restore'}>
                    {t('انتخاب فایل بکاپ…', 'Choose a backup file…')}
                  </Button>
                )}
              </FileButton>
              <Code block className="ltr">
                asanspart panel restore -in /root/asanspart.json.gz -yes
              </Code>
            </Stack>
          </Card>
        </SimpleGrid>

        <Card>
          <Stack gap="sm">
            <Group gap="xs">
              <IconTransfer size={18} />
              <Text fw={800}>{t('انتقال از Remnawave', 'Move from Remnawave')}</Text>
            </Group>
            <Text size="sm">
              {t('توکن و لینک اشتراک، UUID، رمزها، حجم و مصرف، انقضا، ریست، حد دستگاه، دستگاه‌ها و اسکوادها (به‌صورت گروه) منتقل می‌شوند.', 'Subscription token and link, UUID, passwords, traffic and usage, expiry, reset, device limit, devices and squads (as groups) are moved.')}
            </Text>
            <Text size="sm" fw={700}>
              {t('۱. روی سرور Remnawave (به‌عنوان root) اجرا کن:', '1. On the Remnawave server (as root) run:')}
            </Text>
            <Code block className="ltr">{`bash <(curl -fsSL ${SCRIPT_URL})`}</Code>
            <Group gap="xs">
              <Text size="xs" c="dimmed">
                {t('اگر GitHub در دسترس نیست، اسکریپت را دانلود و آنجا اجرا کن:', 'If GitHub is not reachable, download the script and run it there:')}
              </Text>
              <Button size="compact-xs" variant="light" loading={busy === 'script'} onClick={() => run('script', () => download('/migrate/remnawave/script', 'remnawave-export.sh'))}>
                remnawave-export.sh
              </Button>
            </Group>
            <Text size="xs" c="dimmed">
              {t(
                'فقط می‌خواند و فایل remnawave-export.json می‌سازد. اسم کانتینر دیتابیس پیش‌فرض remnawave-db است (DB_CONTAINER=… برای تغییر).',
                'It only reads and writes remnawave-export.json. The database container is remnawave-db by default (DB_CONTAINER=… to change).',
              )}
            </Text>

            <Text size="sm" fw={700} mt="xs">
              {t('۲. فایل را اینجا بده:', '2. Give the file here:')}
            </Text>
            <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }}>
              <FileButton onChange={(f) => (setRwFile(f), setReport(null))} accept=".json,application/json">
                {(props) => (
                  <Button {...props} variant="default" leftSection={<IconUpload size={16} />} style={{ alignSelf: 'end' }}>
                    {rwFile ? rwFile.name : t('remnawave-export.json', 'remnawave-export.json')}
                  </Button>
                )}
              </FileButton>
              <Select
                label={t('کاربر تکراری (هم‌نام)', 'Users that already exist')}
                allowDeselect={false}
                data={[
                  { value: 'skip', label: t('رد شود', 'Skip') },
                  { value: 'update', label: t('با اطلاعات Remnawave به‌روز شود', 'Update from Remnawave') },
                ]}
                value={existing}
                onChange={(v) => setExisting(v ?? 'skip')}
              />
              <Select
                label={t('مالک کاربرها', 'Owner of the users')}
                placeholder={t('خودم', 'Me')}
                clearable
                data={(admins.data ?? []).map((a) => ({ value: String(a.id), label: a.username }))}
                value={ownerId}
                onChange={setOwnerId}
              />
              <Select
                label={t('گروه اضافه برای همه', 'Extra group for all')}
                placeholder={t('هیچ', 'None')}
                clearable
                data={(groups.data ?? []).map((g) => ({ value: String(g.id), label: g.name }))}
                value={groupId}
                onChange={setGroupId}
              />
            </SimpleGrid>
            <Switch
              checked={setPath}
              onChange={(e) => setSetPath(e.currentTarget.checked)}
              label={t('مسیر لینک اشتراک Remnawave را هم تنظیم کن', "Also use Remnawave's subscription link path")}
              description={t(
                'تا لینک قبلی کاربرها بدون تغییر کار کند؛ فقط دامنه‌ی اشتراک را به این سرور ببر.',
                "So users' old links keep working; just point the subscription domain at this server.",
              )}
            />
            <Group>
              <Button variant="default" disabled={!rwFile} loading={busy === 'dry'} onClick={() => importRW(true)}>
                {t('بررسی (بدون ذخیره)', 'Check (saves nothing)')}
              </Button>
              <Button disabled={!rwFile} loading={busy === 'import'} onClick={() => importRW(false)}>
                {t('انتقال', 'Migrate')}
              </Button>
            </Group>
            {report && (
              <Alert color={report.problems.length ? 'yellow' : 'teal'} variant="light" title={report.dryRun ? t('نتیجه‌ی بررسی', 'Check result') : t('انجام شد', 'Done')}>
                <Stack gap={6}>
                  <Group gap="xs">
                    <Badge color="teal">{t(`${i.num(report.created)} جدید`, `${report.created} new`)}</Badge>
                    <Badge color="blue">{t(`${i.num(report.updated)} به‌روز`, `${report.updated} updated`)}</Badge>
                    <Badge color="gray">{t(`${i.num(report.skipped)} رد شده`, `${report.skipped} skipped`)}</Badge>
                    <Badge color="grape">{t(`${i.num(report.devices)} دستگاه`, `${report.devices} devices`)}</Badge>
                  </Group>
                  {report.groups.length > 0 && (
                    <Text size="sm">
                      {t('گروه‌های جدید (اینباندهایشان را در «گروه‌ها» انتخاب کن): ', 'New groups (pick their inbounds under Groups): ')}
                      {report.groups.join('، ')}
                    </Text>
                  )}
                  {report.subPath && (
                    <Text size="sm">
                      {t('مسیر لینک Remnawave: ', 'Remnawave link path: ')}
                      <Code>{report.subPath}</Code>
                    </Text>
                  )}
                  {report.problems.map((p) => (
                    <Text key={p} size="xs" className="ltr">
                      • {p}
                    </Text>
                  ))}
                </Stack>
              </Alert>
            )}
          </Stack>
        </Card>

        <Card>
          <Stack gap="sm">
            <Group gap="xs">
              <IconArrowBackUp size={18} />
              <Text fw={800}>{t('برگشت به Remnawave', 'Back to Remnawave')}</Text>
            </Group>
            <Text size="sm">
              {t('همه‌ی کاربرها با همان توکن و رمزها به Remnawave برمی‌گردند؛ گروه‌ها اسکواد می‌شوند. اجرای دوباره بی‌خطر است.', 'All users go back to Remnawave with the same tokens and passwords; groups become squads. Safe to run twice.')}
            </Text>
            <Group>
              <Button variant="light" leftSection={<IconDownload size={16} />} loading={busy === 'out'} onClick={() => run('out', () => download('/migrate/remnawave/out', 'asanspart-to-remnawave.sql'))}>
                {t('دانلود فایل برای Remnawave', 'Download the file for Remnawave')}
              </Button>
            </Group>
            <Text size="sm">{t('روی سرور Remnawave:', 'On the Remnawave server:')}</Text>
            <Code block className="ltr">{`docker exec -i remnawave-db psql -U postgres -d postgres -v ON_ERROR_STOP=1 < asanspart-to-remnawave-*.sql
cd /opt/remnawave && docker compose restart`}</Code>
          </Stack>
        </Card>
      </Stack>
    </>
  );
}
