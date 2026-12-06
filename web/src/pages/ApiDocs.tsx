import { Accordion, Badge, Card, Code, Group, Stack, Table, Text } from '@mantine/core';
import { IconBook2 } from '@tabler/icons-react';
import type { ReactNode } from 'react';
import { PageHeader } from '../components/ui';
import { BASE } from '../lib/api';
import { useI18n } from '../lib/i18n';

type Method = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
const COLOR: Record<Method, string> = { GET: 'blue', POST: 'teal', PATCH: 'orange', PUT: 'orange', DELETE: 'red' };

interface Field {
  name: string;
  type: string;
  fa: string;
  en: string;
}

interface Endpoint {
  method: Method;
  path: string;
  fa: string;
  en: string;
  fields?: Field[];
  example?: (api: string) => string;
  response?: string;
  noteFa?: string;
  noteEn?: string;
}

interface Section {
  key: string;
  fa: string;
  en: string;
  endpoints: Endpoint[];
}

const H = '-H "Authorization: Bearer $TOKEN"';
const J = '-H "Content-Type: application/json"';

const USER_FIELDS: Field[] = [
  { name: 'username', type: 'string', fa: 'نام کاربری؛ باید پیشوند و الگوی حساب شما را رعایت کند', en: 'Username; must follow your prefix and pattern' },
  { name: 'planId', type: 'number', fa: 'شناسه‌ی پلن از GET /plans. با پلن، حجم، روز، محدودیت‌ها و گروه‌ها از پلن می‌آیند و بقیه‌ی فیلدها نادیده گرفته می‌شوند', en: 'Plan ID from GET /plans. A plan sets traffic, days, limits and groups; the other fields are ignored' },
  { name: 'trafficLimitBytes', type: 'number', fa: 'حجم به بایت (۱ گیگ = 1073741824). ۰ یعنی نامحدود، اگر حساب شما اجازه داشته باشد', en: 'Traffic in bytes (1 GiB = 1073741824). 0 = unlimited, if your account allows it' },
  { name: 'days', type: 'number', fa: 'تعداد روز. ۰ یعنی بدون تاریخ انقضا', en: 'Days. 0 = no end date' },
  { name: 'onHold', type: 'boolean', fa: 'روزها از اولین اتصال شروع شوند', en: 'Start the days at the first connection' },
  { name: 'groupIds', type: 'number[]', fa: 'گروه‌ها از GET /groups. خالی = گروه پیش‌فرض پنل. فقط گروه‌هایی که به حساب شما داده شده قبول می‌شوند', en: 'Groups from GET /groups. Empty = the default group. Only groups given to your account are accepted' },
  { name: 'deviceLimit', type: 'number', fa: 'حداکثر دستگاه (HWID). ۰ = نامحدود', en: 'Max devices (HWID). 0 = no limit' },
  { name: 'ipLimit', type: 'number', fa: 'حداکثر IP هم‌زمان. ۰ = نامحدود', en: 'Max simultaneous IPs. 0 = no limit' },
  { name: 'speedDownMbps / speedUpMbps', type: 'number', fa: 'سقف سرعت به مگابیت. ۰ = نامحدود', en: 'Speed caps in Mbps. 0 = none' },
  { name: 'nextPlanId', type: 'number | null', fa: 'پلنی که بعد از تمام شدن حجم یا زمان خودکار فعال می‌شود', en: 'Plan that starts automatically when traffic or time runs out' },
  { name: 'nextPlan', type: '{trafficLimitBytes, durationDays} | null', fa: 'پلن بعدی دلخواه (به‌جای nextPlanId)؛ هر دو با هم خطا می‌دهد', en: 'A custom next plan (instead of nextPlanId); both together is an error' },
  { name: 'telegramId', type: 'number', fa: 'آیدی عددی تلگرام خریدار؛ با search پیدا می‌شود', en: "The buyer's Telegram ID; searchable" },
  { name: 'note / tags / email', type: 'string / string[] / string', fa: 'یادداشت، برچسب‌ها و ایمیل', en: 'Note, tags and email' },
];

const SECTIONS: Section[] = [
  {
    key: 'lookup',
    fa: '۱. گروه‌ها و پلن‌ها (قبل از ساخت کاربر)',
    en: '1. Groups and plans (before creating users)',
    endpoints: [
      {
        method: 'GET',
        path: '/groups',
        fa: 'گروه‌هایی که می‌توانید به کاربر بدهید. هر گروه تعیین می‌کند کاربر به کدام اینباندها (و در نتیجه کدام سرورها) دسترسی دارد. شناسه‌ی id را در groupIds بفرستید.',
        en: 'Groups you may give users. A group decides which inbounds (and so which servers) a user gets. Send its id in groupIds.',
        example: (api) => `curl ${H} ${api}/groups`,
        response: `[{"id": 1, "name": "Default", "allInbounds": true, "inboundIds": [], "enabled": true},
 {"id": 3, "name": "Germany", "allInbounds": false, "inboundIds": [4, 5], "enabled": true}]`,
        noteFa: 'برای نماینده فقط گروه‌های مجاز خودش برمی‌گردد. اگر گروهی را بفرستید که مجاز نیست، خطای 400 با field = "groupIds" می‌گیرید.',
        noteEn: 'Resellers only get their allowed groups. Sending another gives 400 with field = "groupIds".',
      },
      {
        method: 'GET',
        path: '/plans',
        fa: 'پلن‌های آماده‌ی فروش. ربات فروش معمولاً همین‌ها را به خریدار نشان می‌دهد.',
        en: 'Plans ready for sale. A sales bot usually shows these to buyers.',
        example: (api) => `curl ${H} ${api}/plans`,
        response: `[{"id": 2, "name": "30GB · 1 month", "trafficLimitBytes": 32212254720, "durationDays": 30,
  "startOnFirstUse": false, "deviceLimit": 2, "groupIds": [3], "available": true}]`,
      },
    ],
  },
  {
    key: 'create',
    fa: '۲. ساخت کاربر (خرید)',
    en: '2. Create a user (purchase)',
    endpoints: [
      {
        method: 'POST',
        path: '/users',
        fa: 'یک کاربر می‌سازد و لینک اشتراکش را برمی‌گرداند.',
        en: 'Creates a user and returns its subscription link.',
        fields: USER_FIELDS,
        example: (api) => `# with a plan
curl -X POST ${H} ${J} ${api}/users \\
  -d '{"username": "tg_123456789_1", "planId": 2, "telegramId": 123456789}'

# by hand, in group 3
curl -X POST ${H} ${J} ${api}/users \\
  -d '{"username": "tg_123456789_2", "trafficLimitBytes": 53687091200, "days": 30, "groupIds": [3], "deviceLimit": 2}'`,
        response: `{"id": 81, "username": "tg_123456789_1", "status": "active", "trafficLimitBytes": 32212254720,
 "expireAt": "2027-01-06T10:00:00Z", "groupIds": [3], "subToken": "Xa81…",
 "subscriptionUrl": "https://sub.example.com/sub/Xa81…"}`,
        noteFa: 'subscriptionUrl را مستقیم برای خریدار بفرستید. اگر سهمیه‌ی حجم کافی نباشد، 409 با code = "pool_insufficient" برمی‌گردد.',
        noteEn: 'Send subscriptionUrl to the buyer as is. Without enough pool you get 409 with code = "pool_insufficient".',
      },
      {
        method: 'POST',
        path: '/users/batch',
        fa: 'چند کاربر با یک تنظیم: همان فیلدها به‌علاوه‌ی prefix، first و count. همه با هم ساخته می‌شوند یا هیچ‌کدام.',
        en: 'Several users with one setting: the same fields plus prefix, first and count. All or none.',
        example: (api) => `curl -X POST ${H} ${J} ${api}/users/batch -d '{"prefix": "shop", "first": 1, "count": 10, "planId": 2}'`,
      },
    ],
  },
  {
    key: 'find',
    fa: '۳. پیدا کردن کاربر',
    en: '3. Find a user',
    endpoints: [
      {
        method: 'GET',
        path: '/users?search=…',
        fa: 'جست‌وجو در نام کاربری، آیدی تلگرام، یادداشت و حتی لینک اشتراک یا کانفیگ. فیلترهای دیگر: status، groupId، planId، sort، limit، offset.',
        en: 'Searches usernames, Telegram IDs, notes and even subscription or config links. Other filters: status, groupId, planId, sort, limit, offset.',
        example: (api) => `curl ${H} "${api}/users?search=123456789"`,
        response: `{"items": [{"id": 81, "username": "tg_123456789_1", …}], "total": 1}`,
      },
      {
        method: 'GET',
        path: '/users/{id}',
        fa: 'جزئیات کامل: مصرف (trafficUsedBytes)، انقضا، وضعیت، لینک اشتراک و پلن بعدی.',
        en: 'Full details: usage (trafficUsedBytes), expiry, status, subscription link and next plan.',
        example: (api) => `curl ${H} ${api}/users/81`,
      },
      {
        method: 'GET',
        path: '/users/{id}/usage?days=14',
        fa: 'مصرف روزانه و به تفکیک سرور، برای نمودار در ربات.',
        en: 'Daily usage and usage per server, for a chart in the bot.',
      },
    ],
  },
  {
    key: 'renew',
    fa: '۴. تمدید (وقتی کاربر دکمه‌ی تمدید را می‌زند)',
    en: '4. Renewal (when the buyer taps "renew")',
    endpoints: [
      {
        method: 'POST',
        path: '/users/{id}/extend',
        fa: 'تمدید فوری: روز به تاریخ انقضای فعلی اضافه می‌شود (اگر گذشته باشد، از امروز) و حجم به حجم فعلی. با resetUsed حجم مصرف‌شده صفر می‌شود؛ تمدید کامل یک پلن ماهانه معمولاً این است:',
        en: 'Renew now: days are added to the current end date (or to today if it has passed) and traffic to the current allowance. resetUsed zeroes the used traffic; a full monthly renewal is usually:',
        fields: [
          { name: 'days', type: 'number', fa: 'روزهای اضافه', en: 'Days to add' },
          { name: 'trafficBytes', type: 'number', fa: 'حجم اضافه به بایت', en: 'Traffic to add, in bytes' },
          { name: 'resetUsed', type: 'boolean', fa: 'صفر کردن مصرف (اجازه‌ی ریست لازم است)', en: 'Zero the used traffic (needs reset permission)' },
        ],
        example: (api) => `curl -X POST ${H} ${J} ${api}/users/81/extend -d '{"days": 30, "resetUsed": true}'`,
      },
      {
        method: 'PATCH',
        path: '/users/{id}',
        fa: 'تمدید رزروی (پیشنهادی وقتی کاربر هنوز حجم یا روز دارد): پلن بعدی را تنظیم کنید؛ همان لحظه‌ای که پلن فعلی تمام شود، پلن جدید خودکار شروع می‌شود و چیزی از پلن فعلی هدر نمی‌رود. در حالت «کسر هنگام ساخت»، حجم پلن بعدی همان موقع از سهمیه کم می‌شود؛ اگر سهمیه کافی نباشد پلن منتظر می‌ماند.',
        en: 'Queued renewal (best while the user still has traffic or days): set the next plan; it starts by itself the moment the current one runs out, so nothing is lost. In allocation mode its traffic is taken from the pool at that moment; without enough pool it waits.',
        example: (api) => `# a ready plan
curl -X PATCH ${H} ${J} ${api}/users/81 -d '{"nextPlanId": 2}'

# custom: 50 GB for 30 days
curl -X PATCH ${H} ${J} ${api}/users/81 -d '{"nextPlan": {"trafficLimitBytes": 53687091200, "durationDays": 30}}'

# cancel the queued renewal
curl -X PATCH ${H} ${J} ${api}/users/81 -d '{"nextPlanId": null, "nextPlan": null}'`,
        noteFa: 'پلن بعدی وقتی فعال می‌شود: حجم و روز جدید از نو شروع می‌شوند، مصرف صفر می‌شود و nextPlanId/nextPlan خالی می‌شود. پلن آماده محدودیت دستگاه، سرعت و گروه‌ها را هم عوض می‌کند؛ پلن دلخواه فقط حجم و روز را.',
        noteEn: 'When the next plan starts, traffic and days start over, usage is zeroed and nextPlanId/nextPlan are cleared. A ready plan also changes devices, speed and groups; a custom one only traffic and days.',
      },
    ],
  },
  {
    key: 'manage',
    fa: '۵. مدیریت کاربر',
    en: '5. Manage a user',
    endpoints: [
      {
        method: 'PATCH',
        path: '/users/{id}',
        fa: 'تغییر هر فیلد؛ فقط فیلدهای فرستاده‌شده عوض می‌شوند. برای غیرفعال کردن: {"enabled": false}. برای عوض کردن گروه‌ها: {"groupIds": [3, 4]}.',
        en: 'Change any field; only those sent change. To switch off: {"enabled": false}. To change groups: {"groupIds": [3, 4]}.',
        example: (api) => `curl -X PATCH ${H} ${J} ${api}/users/81 -d '{"enabled": false}'`,
      },
      { method: 'POST', path: '/users/{id}/reset', fa: 'صفر کردن حجم مصرفی.', en: 'Zero the used traffic.' },
      { method: 'POST', path: '/users/{id}/revoke', fa: 'لینک اشتراک و رمزهای جدید (لینک قبلی دیگر کار نمی‌کند).', en: 'New subscription link and secrets (the old link stops working).' },
      { method: 'DELETE', path: '/users/{id}/devices/all', fa: 'آزاد کردن همه‌ی دستگاه‌های ثبت‌شده.', en: 'Free every registered device.' },
      { method: 'DELETE', path: '/users/{id}', fa: 'حذف؛ اگر حساب شما «برگشت حجم» داشته باشد، حجم مصرف‌نشده به سهمیه برمی‌گردد.', en: 'Delete; with refunds on, unused traffic goes back to your pool.' },
    ],
  },
  {
    key: 'account',
    fa: '۶. حساب و سهمیه‌ی خودم',
    en: '6. My account and pool',
    endpoints: [
      {
        method: 'GET',
        path: '/auth/me',
        fa: 'حساب توکن: سهمیه (account.pool با totalBytes و usedBytes)، وضعیت، محدودیت‌های مؤثر و تعداد کاربرها. قبل از فروش، مانده‌ی سهمیه را از اینجا بخوانید.',
        en: "The token's account: pool (account.pool with totalBytes and usedBytes), state, effective limits and user counts. Check the pool here before selling.",
        example: (api) => `curl ${H} ${api}/auth/me`,
      },
    ],
  },
];

const ERRORS: [string, string, string][] = [
  ['400', 'ورودی نامعتبر؛ field فیلد مشکل‌دار و fields همه‌ی خطاهاست', 'Invalid input; field names the problem, fields lists all'],
  ['401', 'توکن نامعتبر یا منقضی', 'Invalid or expired token'],
  ['403', 'توکن یا حساب اجازه‌ی این کار را ندارد', 'The token or account may not do this'],
  ['404', 'پیدا نشد یا مال حساب دیگری است', 'Not found, or belongs to another account'],
  ['409', 'تکراری (exists) یا رد شدن توسط محدودیت: pool_insufficient، max_users، account_exhausted، …', 'Duplicate (exists) or refused by a limit: pool_insufficient, max_users, account_exhausted, …'],
];

function Block({ children }: { children: ReactNode }) {
  return (
    <Code block className="ltr" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
      {children}
    </Code>
  );
}

export default function ApiDocs() {
  const i = useI18n();
  const { t } = i;
  const fa = i.lang === 'fa';
  const api = `${window.location.origin}${BASE}/api`;

  return (
    <>
      <PageHeader icon={<IconBook2 size={24} />} title={t('مستندات API', 'API reference')} subtitle={t('برای ربات فروش و اسکریپت‌ها', 'For sales bots and scripts')} />
      <Stack>
        <Card className="glass">
          <Stack gap="xs">
            <Text fw={800}>{t('اتصال', 'Connecting')}</Text>
            <Text size="sm">
              {t(
                'توکن را از صفحه‌ی «ربات و API» بسازید و در هر درخواست در هدر Authorization بفرستید. هر کاری که با توکن انجام شود، همان محدودیت‌ها و سهمیه‌ی حساب سازنده‌ی توکن را دارد.',
                'Create a token on the "Bot and API" page and send it in the Authorization header. Everything done with it has the limits and pool of the account that made it.',
              )}
            </Text>
            <Block>{`TOKEN=asp_...
API=${api}
curl -H "Authorization: Bearer $TOKEN" $API/auth/me`}</Block>
            <Text size="sm">
              {t(
                'حجم‌ها به بایت است (۱ گیگ = 1073741824) و زمان‌ها RFC 3339 (مثل 2027-01-06T10:00:00Z). فیلد ناشناخته خطا می‌دهد.',
                'Traffic is in bytes (1 GiB = 1073741824) and times are RFC 3339 (e.g. 2027-01-06T10:00:00Z). Unknown fields are an error.',
              )}
            </Text>
          </Stack>
        </Card>

        <Accordion variant="separated" radius="lg" multiple defaultValue={['lookup', 'create', 'renew']}>
          {SECTIONS.map((s) => (
            <Accordion.Item key={s.key} value={s.key}>
              <Accordion.Control>
                <Text fw={800}>{fa ? s.fa : s.en}</Text>
              </Accordion.Control>
              <Accordion.Panel>
                <Stack gap="lg">
                  {s.endpoints.map((e) => (
                    <Stack key={e.method + e.path + e.fa.slice(0, 10)} gap={6}>
                      <Group gap="xs" className="ltr" justify={fa ? 'flex-end' : 'flex-start'}>
                        <Badge color={COLOR[e.method]} variant="filled" radius="sm">
                          {e.method}
                        </Badge>
                        <Text fw={700} ff="monospace" size="sm">
                          /api{e.path}
                        </Text>
                      </Group>
                      <Text size="sm">{fa ? e.fa : e.en}</Text>
                      {e.fields && (
                        <Table.ScrollContainer minWidth={520}>
                          <Table withTableBorder fz="xs" verticalSpacing={6}>
                            <Table.Tbody>
                              {e.fields.map((f) => (
                                <Table.Tr key={f.name}>
                                  <Table.Td className="ltr" ff="monospace" fw={700} style={{ whiteSpace: 'nowrap' }}>
                                    {f.name}
                                  </Table.Td>
                                  <Table.Td className="ltr" c="dimmed" ff="monospace">
                                    {f.type}
                                  </Table.Td>
                                  <Table.Td>{fa ? f.fa : f.en}</Table.Td>
                                </Table.Tr>
                              ))}
                            </Table.Tbody>
                          </Table>
                        </Table.ScrollContainer>
                      )}
                      {e.example && <Block>{e.example(api)}</Block>}
                      {e.response && (
                        <>
                          <Text size="xs" c="dimmed">
                            {t('پاسخ:', 'Response:')}
                          </Text>
                          <Block>{e.response}</Block>
                        </>
                      )}
                      {(e.noteFa || e.noteEn) && (
                        <Text size="xs" c="dimmed">
                          {fa ? e.noteFa : e.noteEn}
                        </Text>
                      )}
                    </Stack>
                  ))}
                </Stack>
              </Accordion.Panel>
            </Accordion.Item>
          ))}
          <Accordion.Item value="errors">
            <Accordion.Control>
              <Text fw={800}>{t('۷. خطاها', '7. Errors')}</Text>
            </Accordion.Control>
            <Accordion.Panel>
              <Stack gap="xs">
                <Block>{`{"code": "pool_insufficient", "error": "the traffic pool has 2 GiB left, 4 GiB is needed",
 "params": {"needBytes": 4294967296, "leftBytes": 2147483648}}`}</Block>
                <Table fz="sm">
                  <Table.Tbody>
                    {ERRORS.map(([code, f, e]) => (
                      <Table.Tr key={code}>
                        <Table.Td fw={700} className="ltr">
                          {code}
                        </Table.Td>
                        <Table.Td>{fa ? f : e}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Stack>
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
      </Stack>
    </>
  );
}
