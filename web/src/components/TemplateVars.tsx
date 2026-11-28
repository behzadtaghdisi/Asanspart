import { ActionIcon, Badge, Group, Modal, ScrollArea, Stack, Text, TextInput, Textarea, Tooltip, UnstyledButton, type TextInputProps, type TextareaProps } from '@mantine/core';
import { IconBraces, IconSearch } from '@tabler/icons-react';
import { useQuery } from '@tanstack/react-query';
import { useRef, useState } from 'react';
import { get } from '../lib/api';
import { notifyOk } from '../lib/errors';
import { useI18n } from '../lib/i18n';
import type { TemplateVariable } from '../lib/types';

/** VariablesModal lists the {{NAME}} placeholders; picking one inserts it. */
export function VariablesModal({ opened, onClose, onPick, perLink }: { opened: boolean; onClose: () => void; onPick: (v: string) => void; perLink?: boolean }) {
  const i = useI18n();
  const { t } = i;
  const [q, setQ] = useState('');
  const vars = useQuery({ queryKey: ['template-variables'], queryFn: () => get<TemplateVariable[]>('/template-variables'), staleTime: Infinity });
  const list = (vars.data ?? []).filter((v) => (perLink || !v.perLink) && (`${v.name} ${v.fa} ${v.en}`).toLowerCase().includes(q.toLowerCase()));
  return (
    <Modal opened={opened} onClose={onClose} title={<Group gap="xs"><IconBraces size={18} />{t('متغیرهای قالب', 'Template variables')}</Group>} size="md">
      <Stack gap="xs">
        <Text size="xs" c="dimmed">
          {t('هر متغیر موقع ساختن اشتراک با مقدار همان کاربر عوض می‌شود. روی هر کدام بزنی، در متن قرار می‌گیرد.', 'Each variable becomes the user’s own value when the subscription is built. Tap one to insert it.')}
        </Text>
        <TextInput leftSection={<IconSearch size={15} />} placeholder={t('جست‌وجو', 'Search')} value={q} onChange={(e) => setQ(e.currentTarget.value)} />
        <ScrollArea.Autosize mah={420}>
          <Stack gap={6}>
            {list.map((v) => (
              <UnstyledButton
                key={v.name}
                className="var-row"
                onClick={() => {
                  onPick(`{{${v.name}}}`);
                  onClose();
                }}
              >
                <Group justify="space-between" wrap="nowrap" gap="xs">
                  <div style={{ minWidth: 0 }}>
                    <Text className="mono" fw={700} size="sm">{`{{${v.name}}}`}</Text>
                    <Text size="xs" c="dimmed" truncate>
                      {i.lang === 'fa' ? v.fa : v.en}
                    </Text>
                  </div>
                  <Group gap={6} wrap="nowrap">
                    {v.perLink && <Badge size="xs" variant="light">{t('هر کانفیگ', 'per config')}</Badge>}
                    <Text size="xs" c="dimmed" className="ltr" style={{ whiteSpace: 'nowrap' }}>
                      {v.example}
                    </Text>
                  </Group>
                </Group>
              </UnstyledButton>
            ))}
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

/** VarInput is a text input with the template variable picker. */
export function VarInput({ value, onChange, perLink, ...rest }: { value: string; onChange: (v: string) => void; perLink?: boolean } & Omit<TextInputProps, 'value' | 'onChange'>) {
  const p = useVarPicker(value, onChange);
  return (
    <>
      <TextInput {...rest} ref={p.ref} value={value} onChange={(e) => onChange(e.currentTarget.value)} leftSection={<VarButton onClick={() => p.setOpen(true)} />} leftSectionWidth={40} />
      <VariablesModal opened={p.open} onClose={() => p.setOpen(false)} onPick={p.insert} perLink={perLink} />
    </>
  );
}

/** VarTextarea is a textarea with the template variable picker. */
export function VarTextarea({ value, onChange, ...rest }: { value: string; onChange: (v: string) => void } & Omit<TextareaProps, 'value' | 'onChange'>) {
  const p = useVarPicker(value, onChange);
  return (
    <>
      <Textarea {...rest} ref={p.ref} value={value} onChange={(e) => onChange(e.currentTarget.value)} leftSection={<VarButton onClick={() => p.setOpen(true)} />} leftSectionWidth={40} leftSectionProps={{ style: { alignItems: 'flex-start', paddingTop: 6 } }} />
      <VariablesModal opened={p.open} onClose={() => p.setOpen(false)} onPick={p.insert} />
    </>
  );
}
