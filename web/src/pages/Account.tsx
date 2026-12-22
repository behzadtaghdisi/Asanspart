import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  FileInput,
  Group,
  Modal,
  PasswordInput,
  PinInput,
  ScrollArea,
  SimpleGrid,
  Stack,
  Table,
  TagsInput,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import { IconDeviceDesktop, IconKey, IconPlus, IconSettings, IconShieldCheck, IconTrash } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { CopyField, PageHeader, QR } from '../components/ui';
import { del, get, post, put } from '../lib/api';
import { useCan, useMe } from '../lib/auth';
import { digits } from '../lib/copy';
import { errorText, fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { ApiToken, Session } from '../lib/types';

export default function Account() {
  const { t } = useI18n();
  const can = useCan();
  return (
    <>
      <PageHeader
        icon={<IconSettings size={24} />}
        title={t('حساب و امنیت', 'Account and security')}
        subtitle={t('رمز، ورود دومرحله‌ای، نشست‌ها و توکن‌های API', 'Password, two-step sign-in, sessions and API tokens')}
      />
      <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
        <PasswordCard />
        <TwoFactorCard />
      </SimpleGrid>
      <Stack mt="md" gap="md">
        <BrandingCard />
        <SessionsCard />
        {can('api.tokens') && <TokensCard />}
      </Stack>
    </>
  );
}

function PasswordCard() {
  const i = useI18n();
  const { t } = i;
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const save = useAction(() => post('/account/password', { currentPassword: cur, newPassword: next }), {
    success: t('رمز عوض شد', 'Password changed'),
    onDone: () => {
      setCur('');
      setNext('');
    },
  });
  return (
    <Card>
      <Text fw={700} mb="md">
        {t('تغییر رمز', 'Change password')}
      </Text>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(undefined);
        }}
      >
        <Stack>
          <PasswordInput
            label={t('رمز فعلی', 'Current password')}
            value={cur}
            onChange={(e) => setCur(e.currentTarget.value)}
            autoComplete="current-password"
            required
            error={fieldError(save.error, 'currentPassword', i)}
          />
          <PasswordInput
            label={t('رمز جدید', 'New password')}
            description={t('حداقل ۱۰ نویسه', 'At least 10 characters')}
            value={next}
            onChange={(e) => setNext(e.currentTarget.value)}
            autoComplete="new-password"
            required
            error={fieldError(save.error, 'newPassword', i) ?? fieldError(save.error, 'password', i)}
          />
          <Group justify="flex-end">
            <Button type="submit" variant="gradient" loading={save.isPending}>
              {t('ذخیره', 'Save')}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  );
}

function TwoFactorCard() {
  const i = useI18n();
  const { t } = i;
  const me = useMe().data!;
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [pw, setPw] = useState<{ mode: 'disable' | 'codes'; value: string } | null>(null);
  const begin = useAction(() => post<{ secret: string; uri: string }>('/account/2fa/setup'), { onDone: (r) => setSetup(r) });
  const enable = useAction(() => post<{ recoveryCodes: string[] }>('/account/2fa/enable', { code }), {
    success: t('ورود دومرحله‌ای روشن شد', 'Two-step sign-in is on'),
    onDone: (r) => {
      setSetup(null);
      setCode('');
      setCodes(r.recoveryCodes);
    },
  });
  const disable = useAction((password: string) => post('/account/2fa/disable', { password }), {
    success: t('خاموش شد', 'Turned off'),
    onDone: () => setPw(null),
  });
  const newCodes = useAction((password: string) => post<{ recoveryCodes: string[] }>('/account/2fa/recovery-codes', { password }), {
    onDone: (r) => {
      setPw(null);
      setCodes(r.recoveryCodes);
    },
  });

  return (
    <Card>
      <Group justify="space-between" mb="md">
        <Text fw={700}>{t('ورود دومرحله‌ای', 'Two-step sign-in')}</Text>
        <Badge color={me.account.totpEnabled ? 'teal' : 'gray'} leftSection={me.account.totpEnabled ? <IconShieldCheck size={12} /> : undefined}>
          {me.account.totpEnabled ? t('روشن', 'On') : t('خاموش', 'Off')}
        </Badge>
      </Group>
      <Text size="sm" c="dimmed" mb="md">
        {t(
          'با Google Authenticator، Authy یا هر برنامه‌ی TOTP، ورود به پنل یک کد ۶ رقمی هم می‌خواهد.',
          'With Google Authenticator, Authy or any TOTP app, signing in also needs a 6-digit code.',
        )}
      </Text>
      {me.account.totpEnabled ? (
        <Group>
          <Button variant="light" onClick={() => setPw({ mode: 'codes', value: '' })}>
            {t('کدهای بازیابی جدید', 'New recovery codes')}
          </Button>
          <Button variant="light" color="red" onClick={() => setPw({ mode: 'disable', value: '' })}>
            {t('خاموش کردن', 'Turn off')}
          </Button>
        </Group>
      ) : (
        <Button variant="gradient" leftSection={<IconShieldCheck size={17} />} loading={begin.isPending} onClick={() => begin.mutate(undefined)}>
          {t('روشن کردن', 'Turn on')}
        </Button>
      )}

      <Modal opened={!!setup} onClose={() => setSetup(null)} title={t('روشن کردن ورود دومرحله‌ای', 'Turn on two-step sign-in')}>
        {setup && (
          <Stack align="center">
            <Text size="sm" ta="center">
              {t('این کد را با برنامه‌ی احراز هویت اسکن کن:', 'Scan this with your authenticator app:')}
            </Text>
            <QR value={setup.uri} size={200} />
            <CopyField label={t('یا این کلید را وارد کن', 'Or enter this key')} value={setup.secret} />
            <Text size="sm">{t('کد ۶ رقمی برنامه:', 'The 6-digit code from the app:')}</Text>
            <Group dir="ltr">
              <PinInput length={6} type="number" oneTimeCode value={code} onChange={setCode} />
            </Group>
            <Button variant="gradient" fullWidth disabled={code.length !== 6} loading={enable.isPending} onClick={() => enable.mutate(undefined)}>
              {t('تأیید و روشن کردن', 'Verify and turn on')}
            </Button>
          </Stack>
        )}
      </Modal>

      <Modal opened={!!codes} onClose={() => setCodes(null)} title={t('کدهای بازیابی', 'Recovery codes')}>
        <Stack>
          <Alert color="orange" variant="light">
            {t(
              'این کدها را جای امنی نگه دار. اگر گوشی‌ات در دسترس نبود، با هر کدام یک بار می‌شود وارد شد. دوباره نمایش داده نمی‌شوند.',
              'Keep these somewhere safe. Each signs you in once if your phone is not available. They are not shown again.',
            )}
          </Alert>
          <Code block className="ltr" style={{ columns: 2, fontSize: 14, lineHeight: 1.9 }}>
            {codes?.join('\n')}
          </Code>
          <CopyField label={t('همه', 'All')} value={codes?.join('\n') ?? ''} full />
        </Stack>
      </Modal>

      <Modal
        opened={!!pw}
        onClose={() => setPw(null)}
        title={pw?.mode === 'disable' ? t('خاموش کردن ورود دومرحله‌ای', 'Turn off two-step sign-in') : t('کدهای بازیابی جدید', 'New recovery codes')}
      >
        {pw && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              (pw.mode === 'disable' ? disable : newCodes).mutate(pw.value);
            }}
          >
            <Stack>
              <PasswordInput
                label={t('رمز فعلی', 'Current password')}
                value={pw.value}
                onChange={(e) => setPw({ ...pw, value: e.currentTarget.value })}
                required
                data-autofocus
              />
              <Button
                type="submit"
                color={pw.mode === 'disable' ? 'red' : undefined}
                variant={pw.mode === 'disable' ? 'filled' : 'gradient'}
                loading={disable.isPending || newCodes.isPending}
              >
                {t('تأیید', 'Confirm')}
              </Button>
            </Stack>
          </form>
        )}
      </Modal>
    </Card>
  );
}

function deviceName(ua: string) {
  if (!ua) return '';
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /OPR\//.test(ua)
      ? 'Opera'
      : /Firefox\//.test(ua)
        ? 'Firefox'
        : /Chrome\//.test(ua)
          ? 'Chrome'
          : /Safari\//.test(ua)
            ? 'Safari'
            : ua.split(/[ /]/)[0];
  const os = /Android/.test(ua)
    ? 'Android'
    : /iPhone|iPad/.test(ua)
      ? 'iOS'
      : /Windows/.test(ua)
        ? 'Windows'
        : /Mac OS X/.test(ua)
          ? 'macOS'
          : /Linux/.test(ua)
            ? 'Linux'
            : '';
  return os ? `${browser} · ${os}` : browser;
}

function SessionsCard() {
  const i = useI18n();
  const { t } = i;
  const q = useQuery({ queryKey: ['sessions'], queryFn: async () => (await get<Session[] | null>('/account/sessions')) ?? [] });
  const revoke = useAction((id: number) => del(`/account/sessions/${id}`), { invalidate: ['sessions'] });
  const others = useAction(() => post('/account/sessions/revoke-others'), {
    invalidate: ['sessions'],
    success: t('بقیه‌ی نشست‌ها بسته شدند', 'Other sessions ended'),
  });
  return (
    <Card>
      <Group justify="space-between" mb="sm">
        <Text fw={700}>{t('نشست‌های فعال', 'Active sessions')}</Text>
        <Button size="xs" variant="light" color="red" onClick={() => others.mutate(undefined)} loading={others.isPending}>
          {t('بستن بقیه', 'End the others')}
        </Button>
      </Group>
      <ScrollArea.Autosize mah={380} type="auto">
        <Stack gap={0}>
          {(q.data ?? []).map((s) => (
            <Group key={s.id} justify="space-between" py="sm" wrap="nowrap" style={{ borderBottom: '1px solid var(--asp-border)' }}>
              <Group gap="sm" wrap="nowrap" style={{ minWidth: 0 }}>
                <IconDeviceDesktop size={20} color="var(--mantine-color-dimmed)" />
                <div style={{ minWidth: 0 }}>
                  <Tooltip label={s.userAgent} disabled={!s.userAgent} multiline maw={420}>
                    <Text size="sm" fw={600} truncate maw={520}>
                      {deviceName(s.userAgent) || t('ناشناس', 'Unknown')}
                    </Text>
                  </Tooltip>
                  <Text size="xs" c="dimmed">
                    <span className="mono">{s.ip}</span> · {t('آخرین فعالیت ', 'last active ')}
                    {i.ago(s.lastSeenAt)}
                  </Text>
                </div>
              </Group>
              {s.current ? (
                <Badge color="teal">{t('همین دستگاه', 'This device')}</Badge>
              ) : (
                <Button size="compact-sm" variant="subtle" color="red" onClick={() => revoke.mutate(s.id)}>
                  {t('بستن', 'End')}
                </Button>
              )}
            </Group>
          ))}
        </Stack>
      </ScrollArea.Autosize>
    </Card>
  );
}

function TokensCard() {
  const i = useI18n();
  const { t } = i;
  const q = useQuery({ queryKey: ['tokens'], queryFn: async () => (await get<ApiToken[] | null>('/account/tokens')) ?? [] });
  const [create, setCreate] = useState(false);
  const [name, setName] = useState('');
  const [ips, setIps] = useState<string[]>([]);
  const [days, setDays] = useState('');
  const [secret, setSecret] = useState<string | null>(null);
  const add = useAction(
    () =>
      post<{ token: string }>('/account/tokens', {
        name,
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
  return (
    <Card>
      <Group justify="space-between" mb="sm">
        <div>
          <Text fw={700}>{t('توکن‌های API', 'API tokens')}</Text>
          <Text size="xs" c="dimmed">
            {t('برای ربات فروش و اسکریپت‌ها؛ با هدر Authorization: Bearer', 'For sales bots and scripts; send as Authorization: Bearer')}
          </Text>
        </div>
        <Button size="xs" variant="light" leftSection={<IconPlus size={15} />} onClick={() => setCreate(true)}>
          {t('توکن جدید', 'New token')}
        </Button>
      </Group>
      {(q.data ?? []).length === 0 ? (
        <Text size="sm" c="dimmed" py="md" ta="center">
          {t('توکنی نساخته‌ای', 'No tokens')}
        </Text>
      ) : (
        <Table>
          <Table.Tbody>
            {q.data!.map((tk) => (
              <Table.Tr key={tk.id}>
                <Table.Td>
                  <Group gap={8}>
                    <IconKey size={16} color="var(--mantine-color-dimmed)" />
                    <Text size="sm" fw={600}>
                      {tk.name}
                    </Text>
                    <Text size="xs" c="dimmed" className="mono">
                      {tk.prefix}…
                    </Text>
                  </Group>
                </Table.Td>
                <Table.Td>
                  <Text size="xs" c="dimmed">
                    {tk.allowedIps.length ? tk.allowedIps.join(', ') : t('همه‌ی IPها', 'any IP')}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Text size="xs" c="dimmed">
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
      <Modal opened={create} onClose={() => setCreate(false)} title={t('توکن جدید', 'New token')}>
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
          <TagsInput
            label={t('IPهای مجاز', 'Allowed IPs')}
            description={t('خالی = همه', 'empty = any')}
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
          <Text size="xs" c="dimmed">
            {t(
              'توکن همان دسترسی‌های حساب تو را دارد، جز بکاپ، بازگردانی، به‌روزرسانی و ری‌استارت پنل که فقط از داخل پنل ممکن است.',
              'The token has the same permissions as your account, except backup, restore, update and restart, which only work from inside the panel.',
            )}
          </Text>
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
    </Card>
  );
}

/** Each account may show its own name and logo, to itself, its sub-accounts and its users. */
function BrandingCard() {
  const i = useI18n();
  const { t } = i;
  const me = useMe().data!;
  const b = me.branding;
  const [name, setName] = useState(b?.own ? (b.name ?? '') : '');
  const [logo, setLogo] = useState(b?.own ? (b.logo ?? '') : '');
  const [err, setErr] = useState('');
  const save = useAction(() => put('/account/branding', { name, logo }), { invalidate: ['me'], success: t('ذخیره شد', 'Saved') });
  const pick = (f: File | null) => {
    setErr('');
    if (!f) return;
    if (f.size > 300 * 1024) {
      setErr(t('حداکثر ۳۰۰ کیلوبایت', 'At most 300 KB'));
      return;
    }
    const r = new FileReader();
    r.onload = () => setLogo(String(r.result));
    r.readAsDataURL(f);
  };
  return (
    <Card>
      <Group justify="space-between" align="flex-start" wrap="wrap" gap="md">
        <div style={{ maxWidth: 420 }}>
          <Text fw={700}>🎨 {t('لوگو و نام برند', 'Logo and brand name')}</Text>
          <Text size="xs" c="dimmed" mt={4}>
            {me.account.isOwner
              ? t('لوگوی پنل؛ نماینده‌ها می‌توانند برای خودشان عوضش کنند. نام اختیاری است و خالی یعنی فقط لوگو.', 'The panel’s logo; resellers may change theirs. The name is optional: empty shows only the logo.')
              : t(
                  'لوگو در پنل خودت، زیرنماینده‌هایت و صفحه‌ی اشتراک کاربرانت نشان داده می‌شود؛ نام برند در پنل و به‌عنوان اسم اشتراک در برنامه‌های کاربرانت می‌آید، نه در صفحه‌ی اشتراک.',
                  'The logo shows in your panel, your sub-accounts and your users’ subscription page; the name shows in the panel and names the subscription in your users’ apps, not on the subscription page.',
                )}
          </Text>
        </div>
        <Group gap="sm" wrap="nowrap">
          {logo ? (
            <img src={logo} alt="" className="brand-logo" style={{ width: 56, height: 56 }} />
          ) : (
            <img src="logo.png" alt="" className="brand-logo" style={{ width: 56, height: 56 }} />
          )}
          {name && <Text fw={800}>{name}</Text>}
        </Group>
      </Group>
      <SimpleGrid cols={{ base: 1, sm: 2 }} mt="md">
        <TextInput label={t('نام برند', 'Brand name')} value={name} onChange={(e) => setName(e.currentTarget.value)} maxLength={40} />
        <FileInput
          label={t('لوگو (PNG، JPG، WebP، SVG — حداکثر ۳۰۰KB)', 'Logo (PNG, JPG, WebP, SVG — max 300 KB)')}
          accept="image/png,image/jpeg,image/webp,image/svg+xml,image/gif"
          onChange={pick}
          clearable
          error={err || undefined}
          placeholder={t('انتخاب فایل', 'Choose a file')}
        />
      </SimpleGrid>
      <Group justify="flex-end" mt="md">
        <Button
          variant="subtle"
          color="gray"
          onClick={() => {
            setName('');
            setLogo('');
          }}
        >
          {t('برگشت به پیش‌فرض', 'Back to default')}
        </Button>
        <Button variant="gradient" loading={save.isPending} onClick={() => save.mutate(undefined)}>
          {t('ذخیره', 'Save')}
        </Button>
      </Group>
    </Card>
  );
}
