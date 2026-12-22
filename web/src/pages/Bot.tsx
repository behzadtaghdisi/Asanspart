import { Alert, Badge, Button, Card, Code, Group, Modal, SegmentedControl, SimpleGrid, Stack, Table, TagsInput, Text, TextInput, Tabs } from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconBrandTelegram, IconKey, IconPlus, IconTrash } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { CopyField, PageHeader } from '../components/ui';
import { BASE, del, get, post } from '../lib/api';
import { useMe } from '../lib/auth';
import { digits } from '../lib/copy';
import { errorText, fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { ApiToken, Permissions } from '../lib/types';

type Preset = 'sales' | 'read' | 'full';

/** What each preset lets a token do, before it is narrowed to the account's own rights. */
const PRESETS: Record<Exclude<Preset, 'full'>, string[]> = {
  sales: ['users.view', 'users.create', 'users.edit', 'users.revoke', 'users.reset', 'plans.view', 'groups.view'],
  read: ['users.view', 'plans.view', 'groups.view'],
};

function scopesFor(preset: Preset, mine: Permissions, owner: boolean): Permissions | undefined {
  if (preset === 'full') return undefined;
  const out: Permissions = {};
  for (const p of PRESETS[preset]) {
    const s = owner ? (p.startsWith('users.') ? 'all' : 'all') : mine[p];
    if (s && s !== 'none') out[p] = s;
  }
  return out;
}

export default function Bot() {
  const i = useI18n();
  const { t } = i;
  const me = useMe().data!;
  const q = useQuery({ queryKey: ['tokens'], queryFn: async () => (await get<ApiToken[] | null>('/account/tokens')) ?? [] });
  const [create, setCreate] = useState(false);
  const [name, setName] = useState('');
  const [preset, setPreset] = useState<Preset>('sales');
  const [ips, setIps] = useState<string[]>([]);
  const [days, setDays] = useState('');
  const [secret, setSecret] = useState<string | null>(null);
  const owner = me.account.isOwner;
  const add = useAction(
    () =>
      post<{ token: string }>('/account/tokens', {
        name,
        scopes: scopesFor(preset, me.permissions, owner),
        allowedIps: ips,
        expiresAt: Number(days) > 0 ? new Date(Date.now() + Number(days) * 86400000).toISOString() : null,
      }),
    {
      invalidate: ['tokens'],
      onDone: (r) => {
        setCreate(false);
        setSecret(r.token);
        setName('');
        setIps([]);
      },
    },
  );
  const remove = useAction((id: number) => del(`/account/tokens/${id}`), { invalidate: ['tokens'], success: t('توکن حذف شد', 'Token deleted') });
  const api = `${window.location.origin}${BASE}/api`;
  const eff = me.effective;

  return (
    <>
      <PageHeader
        icon={<IconBrandTelegram size={24} />}
        title={t('ربات و API', 'Bot & API')}
        subtitle={t(
          'برای ربات فروش تلگرام یا هر برنامه‌ای که باید کاربر بسازد و تمدید کند',
          'For a Telegram sales bot or any program that creates and renews users',
        )}
        actions={
          <Button variant="gradient" leftSection={<IconPlus size={17} />} onClick={() => setCreate(true)}>
            {t('توکن جدید', 'New token')}
          </Button>
        }
      />
      <Stack gap="md">
        <SimpleGrid cols={{ base: 1, md: 3 }} spacing="md">
          {[
            [
              '🔑',
              t('۱. توکن بساز', '1. Make a token'),
              t(
                '«ربات فروش» فقط کار با کاربرها و دیدن پلن‌ها را دارد، نه تنظیمات پنل.',
                '“Sales bot” can only work with users and see plans, not the panel’s settings.',
              ),
            ],
            [
              '🤖',
              t('۲. به ربات بده', '2. Give it to the bot'),
              t(
                'ربات توکن را در هدر Authorization: Bearer می‌فرستد. IP سرور ربات را محدود کن.',
                'The bot sends it as Authorization: Bearer. Restrict it to the bot server’s IP.',
              ),
            ],
            [
              '🛡️',
              t('۳. محدودیت‌ها سر جایشان', '3. Limits stay'),
              owner
                ? t(
                    'توکن نماینده‌ها همه‌ی محدودیت‌های خودشان را دارد: سهمیه، پلن‌های مجاز، حداکثر کاربر در روز و…',
                    'Resellers’ tokens carry all their limits: pool, allowed plans, users per day…',
                  )
                : t(
                    'هر کاربری که ربات بسازد از سهمیه‌ی تو کم می‌شود و همه‌ی محدودیت‌هایت روی آن هم هست.',
                    'Every user the bot makes is charged to your pool, and all your limits apply.',
                  ),
            ],
          ].map(([e, title, hint]) => (
            <Card key={title}>
              <Text fz={28}>{e}</Text>
              <Text fw={800} mt={6}>
                {title}
              </Text>
              <Text size="sm" c="dimmed" mt={4}>
                {hint}
              </Text>
            </Card>
          ))}
        </SimpleGrid>

        {!owner && (
          <Card>
            <Text fw={800} mb="xs">
              🧾 {t('محدودیت‌های حساب تو (روی ربات هم هست)', 'Your account’s limits (the bot has them too)')}
            </Text>
            <Group gap="xs">
              {eff.maxUsersPerDay != null && (
                <Badge variant="light">{t(`حداکثر ${i.num(eff.maxUsersPerDay)} کاربر در روز`, `${eff.maxUsersPerDay} users a day`)}</Badge>
              )}
              {eff.maxUsers != null && <Badge variant="light">{t(`حداکثر ${i.num(eff.maxUsers)} کاربر`, `${eff.maxUsers} users at most`)}</Badge>}
              {eff.plansOnly && <Badge variant="light">{t('فقط با پلن', 'Plans only')}</Badge>}
              {eff.maxTrafficBytes != null && (
                <Badge variant="light">{t(`حجم تا ${i.bytes(eff.maxTrafficBytes)}`, `Up to ${i.bytes(eff.maxTrafficBytes)}`)}</Badge>
              )}
              {eff.maxDays != null && <Badge variant="light">{t(`تا ${i.num(eff.maxDays)} روز`, `Up to ${eff.maxDays} days`)}</Badge>}
              {eff.usernamePrefix && <Badge variant="light">{t(`پیشوند نام: ${eff.usernamePrefix}`, `Name prefix: ${eff.usernamePrefix}`)}</Badge>}
            </Group>
          </Card>
        )}

        <Card className="table-card">
          <Group justify="space-between" p="md">
            <Text fw={800}>{t('توکن‌ها', 'Tokens')}</Text>
          </Group>
          {(q.data ?? []).length === 0 ? (
            <Text size="sm" c="dimmed" py="lg" ta="center">
              {t('هنوز توکنی نساخته‌ای', 'No tokens yet')}
            </Text>
          ) : (
            <Table>
              <Table.Tbody>
                {q.data!.map((tk) => (
                  <Table.Tr key={tk.id}>
                    <Table.Td>
                      <Group gap={8} wrap="nowrap">
                        <IconKey size={16} color="var(--mantine-color-dimmed)" />
                        <div>
                          <Text size="sm" fw={700}>
                            {tk.name}
                          </Text>
                          <Text size="xs" c="dimmed" className="mono">
                            {tk.prefix}…
                          </Text>
                        </div>
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      {tk.scopes ? (
                        <Group gap={4}>
                          {Object.keys(tk.scopes).map((p) => (
                            <Badge key={p} size="xs" variant="outline" className="ltr">
                              {p}
                            </Badge>
                          ))}
                        </Group>
                      ) : (
                        <Badge size="sm" color="orange" variant="light">
                          {t('همه‌ی دسترسی‌های حساب', 'All of the account’s rights')}
                        </Badge>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {tk.allowedIps.length ? tk.allowedIps.join(', ') : t('همه‌ی IPها', 'any IP')}
                        <br />
                        {t('استفاده: ', 'used ')}
                        {i.ago(tk.lastUsedAt)}
                        {tk.expiresAt && ` · ${t('انقضا', 'expires')} ${i.date(tk.expiresAt)}`}
                      </Text>
                    </Table.Td>
                    <Table.Td ta="end">
                      <Button
                        size="compact-sm"
                        variant="subtle"
                        color="red"
                        aria-label="delete"
                        onClick={() =>
                          modals.openConfirmModal({
                            title: t('حذف توکن', 'Delete token'),
                            children: <Text size="sm">{tk.name}</Text>,
                            confirmProps: { color: 'red' },
                            onConfirm: () => remove.mutate(tk.id),
                          })
                        }
                      >
                        <IconTrash size={16} />
                      </Button>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Card>

        <Card>
          <Text fw={800} mb={4}>
            📚 {t('کارهای ربات فروش', 'What a sales bot calls')}
          </Text>
          <Text size="xs" c="dimmed" mb="sm">
            {t(
              'پاسخ هر کاربر لینک اشتراک آماده را در subscriptionUrl دارد. مستندات کامل: docs/API.md',
              'Every user in a response has the ready link in subscriptionUrl. Full reference: docs/API.md',
            )}
          </Text>
          <Tabs defaultValue="plans" variant="pills" radius="md">
            <Tabs.List>
              <Tabs.Tab value="plans">{t('پلن‌ها', 'Plans')}</Tabs.Tab>
              <Tabs.Tab value="buy">{t('خرید', 'Buy')}</Tabs.Tab>
              <Tabs.Tab value="find">{t('پیدا کردن', 'Find')}</Tabs.Tab>
              <Tabs.Tab value="renew">{t('تمدید', 'Renew')}</Tabs.Tab>
            </Tabs.List>
            <Tabs.Panel value="plans" pt="sm">
              <Code block className="ltr">{`curl -H "Authorization: Bearer $TOKEN" ${api}/plans`}</Code>
            </Tabs.Panel>
            <Tabs.Panel value="buy" pt="sm">
              <Code block className="ltr">{`curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \\
  -d '{"username": "tg_123456789", "planId": 2, "telegramId": 123456789}' \\
  ${api}/users
# → {"id": 41, "status": "active", "subscriptionUrl": "https://…/sub/…", …}`}</Code>
            </Tabs.Panel>
            <Tabs.Panel value="find" pt="sm">
              <Code block className="ltr">{`curl -H "Authorization: Bearer $TOKEN" "${api}/users?search=123456789"
# search finds names, notes, emails and Telegram IDs`}</Code>
            </Tabs.Panel>
            <Tabs.Panel value="renew" pt="sm">
              <Code block className="ltr">{`curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \\
  -d '{"days": 30, "trafficBytes": 53687091200, "resetUsed": true}' \\
  ${api}/users/41/extend`}</Code>
            </Tabs.Panel>
          </Tabs>
        </Card>
      </Stack>

      <Modal opened={create} onClose={() => setCreate(false)} title={t('توکن جدید', 'New token')} size="lg">
        <Stack>
          <TextInput
            label={t('نام', 'Name')}
            placeholder={t('مثلاً ربات فروش', 'e.g. sales bot')}
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
            required
            data-autofocus
            error={fieldError(add.error, 'name', i)}
          />
          <div>
            <Text size="sm" fw={500} mb={4}>
              {t('دسترسی', 'Access')}
            </Text>
            <SegmentedControl
              fullWidth
              value={preset}
              onChange={(v) => setPreset(v as Preset)}
              data={[
                { value: 'sales', label: `🛒 ${t('ربات فروش', 'Sales bot')}` },
                { value: 'read', label: `👁 ${t('فقط خواندن', 'Read only')}` },
                { value: 'full', label: `🔓 ${t('همه', 'Everything')}` },
              ]}
            />
            <Text size="xs" c="dimmed" mt={6}>
              {preset === 'sales'
                ? t(
                    'ساخت، دیدن، تمدید و ریست کاربرها، لینک جدید، دیدن پلن‌ها. بدون حذف و بدون تنظیمات پنل.',
                    'Create, view, renew and reset users, new links, see plans. No deleting and no panel settings.',
                  )
                : preset === 'read'
                  ? t('فقط دیدن کاربرها و پلن‌ها؛ برای ربات پشتیبانی و اطلاع‌رسانی.', 'Only viewing users and plans; for support and notice bots.')
                  : t('همه‌ی دسترسی‌های حساب تو، جز بکاپ، به‌روزرسانی و ری‌استارت پنل. فقط اگر واقعاً لازم است.', 'Every right your account has, except backup, update and restart of the panel. Only if really needed.')}
            </Text>
          </div>
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            <TagsInput
              label={t('IP سرور ربات', 'Bot server IP')}
              description={t('خالی = همه (توصیه نمی‌شود)', 'empty = any (not recommended)')}
              value={ips}
              onChange={setIps}
              classNames={{ input: 'ltr' }}
              error={fieldError(add.error, 'allowedIps', i)}
            />
            <TextInput
              label={t('اعتبار (روز)', 'Valid for (days)')}
              description={t('خالی = بدون انقضا', 'empty = no expiry')}
              value={days}
              onChange={(e) => setDays(digits(e.currentTarget.value))}
            />
          </SimpleGrid>
          {add.error != null && !fieldError(add.error, 'name', i) && !fieldError(add.error, 'allowedIps', i) && (
            <Alert color="red" variant="light">
              {errorText(add.error, i)}
            </Alert>
          )}
          <Button variant="gradient" disabled={!name.trim()} loading={add.isPending} onClick={() => add.mutate(undefined)}>
            {t('ساخت توکن', 'Create token')}
          </Button>
        </Stack>
      </Modal>
      <Modal opened={!!secret} onClose={() => setSecret(null)} title={t('توکن ساخته شد', 'Token created')}>
        <Stack>
          <Alert color="orange" variant="light">
            {t('توکن را همین حالا کپی کن؛ دوباره نمایش داده نمی‌شود.', 'Copy the token now; it is not shown again.')}
          </Alert>
          <CopyField label={t('توکن', 'Token')} value={secret ?? ''} full />
        </Stack>
      </Modal>
    </>
  );
}
