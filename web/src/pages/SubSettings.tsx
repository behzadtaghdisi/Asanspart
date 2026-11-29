import { Alert, Button, Card, Code, Grid, Group, NumberInput, SegmentedControl, Skeleton, Stack, Switch, Text, TextInput } from '@mantine/core';
import { IconInfoCircle, IconLink } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { PageHeader } from '../components/ui';
import { VarInput, VarTextarea } from '../components/TemplateVars';
import { get, put } from '../lib/api';
import { useMe } from '../lib/auth';
import { fieldError } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import { useAction } from '../lib/queries';
import type { LimitSettings, SubSettings as S } from '../lib/types';

export default function SubSettings() {
  const i = useI18n();
  const { t } = i;
  const me = useMe().data!;
  const q = useQuery({ queryKey: ['sub-settings'], queryFn: () => get<S>('/settings/subscription') });
  const [v, setV] = useState<S | null>(null);
  useEffect(() => {
    if (q.data && !v) setV(q.data);
  }, [q.data, v]);
  const save = useAction((body: S) => put<S>('/settings/subscription', body), { invalidate: ['sub-settings'], success: t('ذخیره شد', 'Saved') });
  const fe = (f: string) => fieldError(save.error, f, i);
  const set = <K extends keyof S>(k: K, val: S[K]) => setV((p) => (p ? { ...p, [k]: val } : p));
  const base = me.subBase || window.location.origin;
  const prefix = me.subPath === '/' ? '' : me.subPath;

  return (
    <>
      <PageHeader icon={<IconLink size={24} />} title={t('تنظیمات اشتراک', 'Subscription settings')} subtitle={t('آنچه برنامه‌ها و صفحه‌ی اشتراک به کاربر نشان می‌دهند', 'What apps and the subscription page show your users')} />
      {!v ? (
        <Skeleton h={400} radius="lg" />
      ) : (
        <Grid gutter="md">
          <Grid.Col span={{ base: 12, lg: 7 }}>
            <Card>
              <Stack>
                <Text fw={800}>{t('در برنامه‌ها', 'In the apps')}</Text>
                <VarInput label={t('نام اشتراک', 'Subscription name')} description={t('برنامه‌هایی مثل Hiddify و Happ این نام را نشان می‌دهند؛ مثلاً {{USERNAME}} · {{DAYS_LEFT}} روز', 'Apps such as Hiddify and Happ show this name, e.g. {{USERNAME}} · {{DAYS_LEFT}} days')} value={v.title} onChange={(x) => set('title', x)} error={fe('title')} />
                <VarTextarea
                  label={t('اعلان', 'Announcement')}
                  description={t('در Happ بالای کانفیگ‌ها و در صفحه‌ی اشتراک نشان داده می‌شود', 'Shown above the configs in Happ and on the subscription page')}
                  autosize
                  minRows={2}
                  value={v.announce}
                  onChange={(x) => set('announce', x)}
                  error={fe('announce')}
                />
                <Switch
                  label={t('اعلان به‌عنوان اولین کانفیگ هم بیاید', 'Also show the announcement as the first config')}
                  description={t('برای برنامه‌هایی که اعلان را نشان نمی‌دهند (مثل v2rayNG)', 'For apps that do not show announcements, such as v2rayNG')}
                  checked={v.announceAsConfig}
                  onChange={(e) => set('announceAsConfig', e.currentTarget.checked)}
                />
                <Group grow align="flex-start">
                  <NumberInput label={t('به‌روزرسانی خودکار هر', 'Refresh every')} suffix={t(' ساعت', ' hours')} min={1} max={168} value={v.updateHours} onChange={(x) => set('updateHours', Number(x) || 1)} error={fe('updateHours')} />
                  <VarInput label={t('پیشوند نام کانفیگ‌ها', 'Config name prefix')} placeholder="⚡ " value={v.remarkPrefix} onChange={(x) => set('remarkPrefix', x)} error={fe('remarkPrefix')} />
                </Group>
                <VarInput
                  perLink
                  label={t('قالب نام کانفیگ‌ها', 'Config name template')}
                  description={t('برای اینباندهایی که هاست ندارند. مثلاً {{FLAG}} {{NODE}} · {{TRAFFIC_LEFT}}', 'For inbounds without hosts, e.g. {{FLAG}} {{NODE}} · {{TRAFFIC_LEFT}}')}
                  placeholder="{{NODE}} {{INBOUND}}"
                  value={v.remarkTemplate}
                  onChange={(x) => set('remarkTemplate', x)}
                  error={fe('remarkTemplate')}
                />
                <Group grow align="flex-start">
                  <TextInput label={t('لینک پشتیبانی', 'Support link')} placeholder="https://t.me/your_support" value={v.supportUrl} onChange={(e) => set('supportUrl', e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} error={fe('supportUrl')} />
                  <TextInput label={t('لینک وب‌سایت', 'Website link')} placeholder="https://example.com" value={v.webPageUrl} onChange={(e) => set('webPageUrl', e.currentTarget.value.trim())} classNames={{ input: 'ltr' }} error={fe('webPageUrl')} />
                </Group>

                <Text fw={800} mt="md">
                  {t('صفحه‌ی اشتراک در مرورگر', 'Subscription page in a browser')}
                </Text>
                <Switch
                  label={t('وقتی لینک در مرورگر باز شود، صفحه نشان داده شود', 'Show a page when the link is opened in a browser')}
                  description={t('مصرف، انقضا، QR، دکمه‌ی افزودن به برنامه‌ها و همه‌ی کانفیگ‌ها', 'Usage, expiry, QR, buttons to add to apps, and every config')}
                  checked={v.page}
                  onChange={(e) => set('page', e.currentTarget.checked)}
                />
                <Group align="flex-end">
                  <div>
                    <Text size="sm" fw={500} mb={4}>
                      {t('زبان صفحه', 'Page language')}
                    </Text>
                    <SegmentedControl value={v.pageLang} onChange={(x) => set('pageLang', x as 'fa' | 'en')} data={[{ value: 'fa', label: 'فارسی' }, { value: 'en', label: 'English' }]} />
                  </div>
                </Group>
                <VarTextarea
                  label={t('متن راهنما در صفحه', 'Guide text on the page')}
                  placeholder={t('مثلاً: {{USERNAME}} عزیز، {{DAYS_LEFT}} روز از اشتراکت مانده.', 'For example: dear {{USERNAME}}, {{DAYS_LEFT}} days left.')}
                  autosize
                  minRows={3}
                  value={v.pageNote}
                  onChange={(x) => set('pageNote', x)}
                  error={fe('pageNote')}
                />
                <Group justify="flex-end">
                  <Button variant="gradient" loading={save.isPending} onClick={() => save.mutate(v)}>
                    {t('ذخیره', 'Save')}
                  </Button>
                </Group>
              </Stack>
            </Card>
          </Grid.Col>
          <Grid.Col span={{ base: 12, lg: 5 }}>
            <Stack>
              <LimitsCard />
              <Card>
                <Text fw={800} mb="xs">
                  {t('شکل لینک کاربرها', 'What user links look like')}
                </Text>
                <Code block className="ltr">
                  {`${base}${prefix}/<token>`}
                </Code>
                <Text size="xs" c="dimmed" mt="xs">
                  {t('در جزئیات هر کاربر، دکمه‌ی «باز کن» صفحه را همان‌طور که کاربر می‌بیند نشان می‌دهد.', 'In each user’s details, “Open” shows the page as the user sees it.')}
                </Text>
              </Card>
              <Alert variant="light" color="brand" icon={<IconInfoCircle size={18} />} title={t('انتقال از Remnawave یا پنل دیگر', 'Moving from Remnawave or another panel')}>
                <Stack gap={6}>
                  <Text size="sm">
                    {t(
                      'برای اینکه کاربرها لینک جدید نگیرند، سه چیز لازم است: توکن‌ها همان بمانند (ابزار انتقال همین کار را می‌کند)، دامنه‌ی اشتراک به این سرور اشاره کند، و مسیر لینک همان باشد.',
                      'For users to keep their links: the tokens stay the same (the migration tool keeps them), the subscription domain points at this server, and the path is the same.',
                    )}
                  </Text>
                  <Text size="sm">
                    {t('مسیر در فایل /etc/asanspart/panel.json تنظیم می‌شود:', 'The path is set in /etc/asanspart/panel.json:')}
                  </Text>
                  <Code block className="ltr">{`"subPath": "/",
"subPathAliases": ["/api/sub", "/sub"]`}</Code>
                  <Text size="xs" c="dimmed">
                    {t(
                      '«/» یعنی https://دامنه/TOKEN مثل Remnawave. با subPathAliases چند مسیر هم‌زمان کار می‌کنند. بعد از تغییر: systemctl restart asanspart',
                      '“/” means https://domain/TOKEN as in Remnawave. subPathAliases serve several paths at once. Then run: systemctl restart asanspart',
                    )}
                  </Text>
                </Stack>
              </Alert>
            </Stack>
          </Grid.Col>
        </Grid>
      )}
    </>
  );
}

/** How nodes enforce users' limits. */
function LimitsCard() {
  const i = useI18n();
  const { t } = i;
  const q = useQuery({ queryKey: ['settings', 'limits'], queryFn: () => get<LimitSettings>('/settings/limits') });
  const save = useAction((body: LimitSettings) => put<LimitSettings>('/settings/limits', body), { invalidate: ['settings'], success: t('ذخیره شد', 'Saved') });
  return (
    <Card>
      <Text fw={800} mb={4}>
        {t('اعمال محدودیت روی نودها', 'Limits on nodes')}
      </Text>
      <Text size="xs" c="dimmed" mb="sm">
        {t(
          'نودها حجم، تاریخ، سرعت و تعداد IP هر کاربر را خودشان و لحظه‌ای اعمال می‌کنند؛ کاربری که حجمش تمام شود همان لحظه قطع می‌شود، حتی وسط دانلود.',
          'Nodes enforce each user’s traffic, end date, speed and IP count themselves, live; a user who runs out is cut off at that moment, even in the middle of a download.',
        )}
      </Text>
      <Switch
        checked={q.data?.exact ?? true}
        disabled={!q.data}
        onChange={(e) => save.mutate({ exact: e.currentTarget.checked })}
        label={t('شمارش دقیق ترافیک', 'Exact traffic counting')}
        description={t(
          'Xray در XTLS Vision (splice) ترافیک را فقط آخر اتصال می‌شمارد؛ با این گزینه برای کاربرانِ دارای حجم، splice خاموش می‌شود تا هیچ بایتی بیشتر از حجمشان رد نشود. کمی CPU بیشتر مصرف می‌شود.',
          'In XTLS Vision (splice) Xray counts traffic only when a connection ends; this turns splice off for users with a traffic limit so not one byte passes beyond their limit. Uses a little more CPU.',
        )}
      />
    </Card>
  );
}
