import {
  ActionIcon,
  Badge,
  Box,
  Group,
  Modal,
  ScrollArea,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
  Textarea,
  Tooltip,
  UnstyledButton,
  type TextInputProps,
  type TextareaProps,
} from '@mantine/core';
import { IconBraces, IconSearch } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useRef, useState } from 'react';
import { get } from '../lib/api';
import { notifyOk } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import type { TemplateVariable } from '../lib/types';

const GROUPS: { key: string; emoji: string; fa: string; en: string }[] = [
  { key: 'user', emoji: '👤', fa: 'کاربر', en: 'User' },
  { key: 'time', emoji: '📅', fa: 'زمان', en: 'Time' },
  { key: 'traffic', emoji: '📊', fa: 'حجم', en: 'Traffic' },
  { key: 'config', emoji: '🖥️', fa: 'هر کانفیگ', en: 'Per config' },
];

/** Ready lines: whole phrases with emoji and words, not just bare values. */
const READY: { fa: string; en: string; perLink?: boolean }[] = [
  { fa: '⏳ {{DAYS_LEFT}} روز', en: '⏳ {{DAYS_LEFT}} days' },
  { fa: '📊 {{TRAFFIC_LEFT}} مانده', en: '📊 {{TRAFFIC_LEFT}} left' },
  { fa: '📅 تا {{EXPIRE_DATE}}', en: '📅 until {{EXPIRE_DATE_EN}}' },
  { fa: '👤 {{USERNAME}} · ⏳ {{DAYS_LEFT}} روز · 📊 {{TRAFFIC_LEFT}}', en: '👤 {{USERNAME}} · ⏳ {{DAYS_LEFT}} days · 📊 {{TRAFFIC_LEFT}}' },
  { fa: '{{FLAG}} {{NODE}} · 🔒 {{SECURITY}}', en: '{{FLAG}} {{NODE}} · 🔒 {{SECURITY}}', perLink: true },
  { fa: '{{FLAG}} {{NODE}} · ⏳ {{DAYS_LEFT}} روز', en: '{{FLAG}} {{NODE}} · ⏳ {{DAYS_LEFT}} days', perLink: true },
];

function useVars() {
  return useQuery({ queryKey: ['template-variables'], queryFn: () => get<TemplateVariable[]>('/template-variables'), staleTime: Infinity });
}

/** preview fills the variables with their examples, as a user would see them. */
export function preview(text: string, vars: TemplateVariable[]) {
  return text.replace(/\{\{([A-Z_]+)\}\}/g, (m, name) => vars.find((v) => v.name === name)?.example ?? m);
}

/** VariablesModal lists the {{NAME}} placeholders; picking one inserts it. */
export function VariablesModal({ opened, onClose, onPick, perLink }: { opened: boolean; onClose: () => void; onPick: (v: string) => void; perLink?: boolean }) {
  const i = useI18n();
  const { t } = i;
  const [q, setQ] = useState('');
  const [withEmoji, setWithEmoji] = useState(true);
  const vars = useVars();
  const all = vars.data ?? [];
  const list = all.filter((v) => (perLink || !v.perLink) && `${v.name} ${v.fa} ${v.en}`.toLowerCase().includes(q.toLowerCase()));
  const pick = (s: string) => {
    onPick(s);
    onClose();
  };
  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={
        <Group gap="xs">
          <IconBraces size={18} />
          {t('متغیرهای قالب', 'Template variables')}
        </Group>
      }
      size="lg"
    >
      <Stack gap="sm">
        <Text size="xs" c="dimmed">
          {t(
            'هر متغیر موقع ساختن اشتراک با مقدار همان کاربر عوض می‌شود. روی هر کدام بزنی، در متن قرار می‌گیرد.',
            'Each variable becomes the user’s own value when the subscription is built. Tap one to insert it.',
          )}
        </Text>
        {!q && (
          <Box>
            <Text size="xs" fw={800} c="dimmed" mb={6}>
              ✨ {t('جمله‌های آماده', 'Ready lines')}
            </Text>
            <Stack gap={6}>
              {READY.filter((r) => perLink || !r.perLink).map((r) => {
                const text = i.lang === 'fa' ? r.fa : r.en;
                return (
                  <UnstyledButton key={text} className="var-row" onClick={() => pick(text)}>
                    <Group justify="space-between" wrap="nowrap" gap="xs">
                      <Text size="sm" fw={700}>
                        {preview(text, all)}
                      </Text>
                      <Text size="xs" c="dimmed" className="mono" truncate>
                        {text}
                      </Text>
                    </Group>
                  </UnstyledButton>
                );
              })}
            </Stack>
          </Box>
        )}
        <Group justify="space-between" wrap="nowrap">
          <TextInput
            style={{ flex: 1 }}
            leftSection={<IconSearch size={15} />}
            placeholder={t('جست‌وجو', 'Search')}
            value={q}
            onChange={(e) => setQ(e.currentTarget.value)}
          />
          <Switch size="sm" label={t('با ایموجی', 'With emoji')} checked={withEmoji} onChange={(e) => setWithEmoji(e.currentTarget.checked)} />
        </Group>
        <ScrollArea.Autosize mah={380}>
          <Stack gap="md">
            {GROUPS.map((g) => {
              const items = list.filter((v) => (v.group || 'user') === g.key);
              if (!items.length) return null;
              return (
                <Box key={g.key}>
                  <Text size="xs" fw={800} c="dimmed" mb={6}>
                    {g.emoji} {i.lang === 'fa' ? g.fa : g.en}
                  </Text>
                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing={6}>
                    {items.map((v) => (
                      <UnstyledButton
                        key={v.name}
                        className="var-row"
                        onClick={() => pick(withEmoji && v.emoji ? `${v.emoji} {{${v.name}}}` : `{{${v.name}}}`)}
                      >
                        <Group gap="sm" wrap="nowrap">
                          <span className="var-emoji">{v.emoji}</span>
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <Group gap={6} wrap="nowrap">
                              <Text size="sm" fw={700} truncate>
                                {i.lang === 'fa' ? v.fa : v.en}
                              </Text>
                              {v.perLink && (
                                <Badge size="xs" variant="light">
                                  {t('هر کانفیگ', 'per config')}
                                </Badge>
                              )}
                            </Group>
                            <Text size="xs" c="dimmed" className="mono" truncate>
                              {`{{${v.name}}}`} → <span className="ltr-auto">{v.example}</span>
                            </Text>
                          </div>
                        </Group>
                      </UnstyledButton>
                    ))}
                  </SimpleGrid>
                </Box>
              );
            })}
          </Stack>
        </ScrollArea.Autosize>
      </Stack>
    </Modal>
  );
}

function useVarPicker(value: string, onChange: (v: string) => void) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  const insert = (token: string) => {
    const el = ref.current;
    const start = el?.selectionStart ?? value.length;
    const end = el?.selectionEnd ?? value.length;
    onChange(value.slice(0, start) + token + value.slice(end));
    notifyOk(token);
  };
  return { open, setOpen, ref, insert };
}

function VarButton({ onClick }: { onClick: () => void }) {
  const { t } = useI18n();
  return (
    <Tooltip label={t('متغیرهای قالب', 'Template variables')}>
      <ActionIcon variant="light" color="brand" size="md" onClick={onClick} aria-label="variables">
        <IconBraces size={15} />
      </ActionIcon>
    </Tooltip>
  );
}

/** Preview shows the text as a user would see it, when it has variables. */
function Preview({ value }: { value: string }) {
  const { t } = useI18n();
  const vars = useVars();
  if (!value || !/\{\{[A-Z_]+\}\}/.test(value)) return null;
  return (
    <Text size="xs" mt={4} className="var-preview">
      <Text span c="dimmed" fw={700}>
        👁 {t('نمونه: ', 'Preview: ')}
      </Text>
      <span className="ltr-auto">{preview(value, vars.data ?? [])}</span>
    </Text>
  );
}

/** VarInput is a text input with the template variable picker. */
export function VarInput({
  value,
  onChange,
  perLink,
  ...rest
}: { value: string; onChange: (v: string) => void; perLink?: boolean } & Omit<TextInputProps, 'value' | 'onChange'>) {
  const p = useVarPicker(value, onChange);
  return (
    <div>
      <TextInput
        {...rest}
        ref={p.ref}
        value={value}
        onChange={(e) => onChange(e.currentTarget.value)}
        leftSection={<VarButton onClick={() => p.setOpen(true)} />}
        leftSectionWidth={40}
      />
      <Preview value={value} />
      <VariablesModal opened={p.open} onClose={() => p.setOpen(false)} onPick={p.insert} perLink={perLink} />
    </div>
  );
}

/** VarTextarea is a textarea with the template variable picker. */
export function VarTextarea({ value, onChange, ...rest }: { value: string; onChange: (v: string) => void } & Omit<TextareaProps, 'value' | 'onChange'>) {
  const p = useVarPicker(value, onChange);
  return (
    <div>
      <Textarea
        {...rest}
        ref={p.ref}
        value={value}
        onChange={(e) => onChange(e.currentTarget.value)}
        leftSection={<VarButton onClick={() => p.setOpen(true)} />}
        leftSectionWidth={40}
        leftSectionProps={{ style: { alignItems: 'flex-start', paddingTop: 6 } }}
      />
      <Preview value={value} />
      <VariablesModal opened={p.open} onClose={() => p.setOpen(false)} onPick={p.insert} />
    </div>
  );
}
