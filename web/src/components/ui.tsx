import {
  ActionIcon, Badge, Box, Button, Card, Group, NumberInput, Stack, Text, ThemeIcon, Title, Tooltip, type NumberInputProps,
} from '@mantine/core';
import { IconCheck, IconCopy, IconInbox } from '@tabler/icons-react';
import QRCode from 'qrcode';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { copyText } from '../lib/copy';
import { GB, useI18n } from '../lib/i18n';
import type { UserStatus } from '../lib/types';

export function PageHeader({ title, subtitle, icon, actions }: { title: string; subtitle?: ReactNode; icon?: ReactNode; actions?: ReactNode }) {
  return (
    <Group justify="space-between" align="flex-end" mb="lg" gap="md" wrap="wrap">
      <Group gap="md" wrap="nowrap">
        {icon && (
          <ThemeIcon size={46} radius="md" variant="gradient" style={{ boxShadow: '0 10px 26px -12px color-mix(in srgb, var(--mantine-color-brand-4) 60%, transparent)' }}>
            {icon}
          </ThemeIcon>
        )}
        <div>
          <Title order={2} fz={{ base: 22, sm: 26 }} lh={1.2}>
            {title}
          </Title>
          {subtitle && (
            <Text c="dimmed" size="sm" mt={4}>
              {subtitle}
            </Text>
          )}
        </div>
      </Group>
      {actions && <Group gap="xs">{actions}</Group>}
    </Group>
  );
}

export function StatCard({ label, value, hint, icon, color = 'brand' }: { label: string; value: ReactNode; hint?: ReactNode; icon: ReactNode; color?: string }) {
  return (
    <Card>
      <Group justify="space-between" align="flex-start" wrap="nowrap">
        <div style={{ minWidth: 0 }}>
          <Text size="xs" c="dimmed" fw={600}>
            {label}
          </Text>
          <Text fz={26} fw={800} mt={6} lh={1.1} style={{ letterSpacing: '-0.01em' }}>
            {value}
          </Text>
          {hint && (
            <Text size="xs" c="dimmed" mt={6}>
              {hint}
            </Text>
          )}
        </div>
        <div className="stat-icon" style={{ background: `var(--mantine-color-${color}-light)`, color: `var(--mantine-color-${color}-light-color)` }}>
          {icon}
        </div>
      </Group>
    </Card>
  );
}

export const STATUS_COLOR: Record<UserStatus, string> = {
  active: 'teal',
  on_hold: 'blue',
  limited: 'orange',
  expired: 'red',
  disabled: 'gray',
};

export function useStatusLabel() {
  const { t } = useI18n();
  return (s: UserStatus) =>
    ({
      active: t('فعال', 'Active'),
      on_hold: t('در انتظار اتصال', 'On hold'),
      limited: t('حجم تمام', 'Limited'),
      expired: t('منقضی', 'Expired'),
      disabled: t('غیرفعال', 'Disabled'),
    })[s] ?? s;
}

export function StatusBadge({ status, online }: { status: UserStatus; online?: boolean }) {
  const label = useStatusLabel();
  const c = STATUS_COLOR[status] ?? 'gray';
  return (
    <Badge color={c} leftSection={<span className="status-dot" data-pulse={online ? 'true' : 'false'} style={{ background: 'currentColor', color: `var(--mantine-color-${c}-5)` }} />}>
      {label(status)}
    </Badge>
  );
}

export function usageColor(ratio: number) {
  if (ratio >= 0.95) return 'red';
  if (ratio >= 0.8) return 'orange';
  return 'brand';
}

export function UsageBar({ used, limit, compact }: { used: number; limit: number; compact?: boolean }) {
  const i = useI18n();
  const ratio = limit > 0 ? Math.min(1, used / limit) : 0;
  const color = usageColor(ratio);
  return (
    <Box miw={compact ? 120 : 160}>
      <Group justify="space-between" gap={6} mb={5} wrap="nowrap">
        <Text size="xs" fw={600} style={{ whiteSpace: 'nowrap' }}>
          {i.bytes(used)}
        </Text>
        <Text size="xs" c="dimmed" style={{ whiteSpace: 'nowrap' }}>
          {limit > 0 ? i.bytes(limit) : '∞'}
        </Text>
      </Group>
      <div className="usage-track">
        <div
          className="usage-fill"
          style={{
            width: limit > 0 ? `${Math.max(ratio * 100, used > 0 ? 2 : 0)}%` : '100%',
            background:
              limit > 0
                ? color === 'brand'
                  ? 'linear-gradient(90deg, var(--mantine-color-brand-4), var(--asp-second))'
                  : `var(--mantine-color-${color}-5)`
                : 'linear-gradient(90deg, var(--mantine-color-brand-4), var(--asp-second))',
            opacity: limit > 0 ? 1 : 0.35,
          }}
        />
      </div>
    </Box>
  );
}

/** Copies on click and remembers for a moment how it went. */
function useCopy(value: string) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timer = useRef<number>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const copy = async () => {
    const ok = await copyText(value);
    setState(ok ? 'copied' : 'failed');
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState('idle'), ok ? 1500 : 5000);
  };
  return { state, copy };
}

export function Copy({ value, size = 'sm' }: { value: string; size?: 'xs' | 'sm' | 'md' }) {
  const { t } = useI18n();
  const { state, copy } = useCopy(value);
  const label = { idle: t('کپی', 'Copy'), copied: t('کپی شد', 'Copied'), failed: t('کپی نشد؛ دستی انتخاب کن', 'Not copied; select it by hand') }[state];
  return (
    <Tooltip label={label}>
      <ActionIcon size={size} color={{ idle: 'gray', copied: 'teal', failed: 'red' }[state]} onClick={copy} aria-label="copy">
        {state === 'copied' ? <IconCheck size={16} /> : <IconCopy size={16} />}
      </ActionIcon>
    </Tooltip>
  );
}

/** A value to copy. full shows all of it, selectable, with a large button: for secrets shown once. */
export function CopyField({ label, value, full }: { label: string; value: string; full?: boolean }) {
  const { t } = useI18n();
  const { state, copy } = useCopy(value);
  return (
    <div>
      {label && (
        <Text size="xs" c="dimmed" fw={600} mb={4}>
          {label}
        </Text>
      )}
      <Group
        gap={6}
        wrap="nowrap"
        px="sm"
        py={full ? 'sm' : 6}
        style={{ border: '1px solid var(--asp-border)', borderRadius: 10, background: 'var(--asp-muted-bg)' }}
      >
        <Text
          className="mono"
          size={full ? 'sm' : 'xs'}
          style={
            full
              ? { flex: 1, minWidth: 0, overflowWrap: 'anywhere', whiteSpace: 'pre-wrap', userSelect: 'all' }
              : { flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }
          }
        >
          {value}
        </Text>
        {!full && <Copy value={value} />}
      </Group>
      {full && (
        <Button
          fullWidth
          mt="sm"
          variant={state === 'idle' ? 'gradient' : 'light'}
          color={state === 'failed' ? 'red' : 'teal'}
          leftSection={state === 'copied' ? <IconCheck size={17} /> : <IconCopy size={17} />}
          onClick={copy}
        >
          {state === 'copied'
            ? t('کپی شد', 'Copied')
            : state === 'failed'
              ? t('مرورگر اجازه نداد؛ متن بالا را انتخاب و کپی کن', 'The browser refused; select the text above and copy it')
              : t('کپی', 'Copy')}
        </Button>
      )}
    </div>
  );
}

export function QR({ value, size = 200 }: { value: string; size?: number }) {
  const [src, setSrc] = useState('');
  useEffect(() => {
    let live = true;
    QRCode.toDataURL(value, { margin: 1, width: size * 2, errorCorrectionLevel: 'M', color: { dark: '#0b0d1a', light: '#ffffff' } })
      .then((u) => live && setSrc(u))
      .catch(() => live && setSrc(''));
    return () => {
      live = false;
    };
  }, [value, size]);
  return (
    <Box p={10} bg="white" style={{ borderRadius: 16, width: size + 20, height: size + 20, boxShadow: 'var(--mantine-shadow-md)' }}>
      {src && <img src={src} width={size} height={size} alt="QR" style={{ display: 'block' }} />}
    </Box>
  );
}

export function Empty({ title, hint, action, icon }: { title: string; hint?: string; action?: ReactNode; icon?: ReactNode }) {
  return (
    <Stack align="center" gap="xs" py={56} px="md">
      <ThemeIcon size={56} radius="xl" variant="light">
        {icon ?? <IconInbox size={28} />}
      </ThemeIcon>
      <Text fw={700} mt="xs">
        {title}
      </Text>
      {hint && (
        <Text size="sm" c="dimmed" ta="center" maw={420}>
          {hint}
        </Text>
      )}
      {action && <Box mt="sm">{action}</Box>}
    </Stack>
  );
}

/** GBInput edits a byte count in gigabytes. 0 means unlimited. */
export function GBInput({ value, onChange, ...rest }: { value: number; onChange: (bytes: number) => void } & Omit<NumberInputProps, 'value' | 'onChange'>) {
  const { t } = useI18n();
  return (
    <NumberInput
      min={0}
      decimalScale={2}
      step={5}
      suffix={t(' گیگ', ' GB')}
      value={value ? Math.round((value / GB) * 100) / 100 : 0}
      onChange={(v) => onChange(Math.round((Number(v) || 0) * GB))}
      {...rest}
    />
  );
}

export function KV({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Group justify="space-between" gap="md" wrap="nowrap" py={7} style={{ borderBottom: '1px dashed var(--asp-border)' }}>
      <Text size="sm" c="dimmed" style={{ whiteSpace: 'nowrap' }}>
        {label}
      </Text>
      <Box ta="end" style={{ minWidth: 0 }} fz="sm" fw={600}>
        {children}
      </Box>
    </Group>
  );
}
