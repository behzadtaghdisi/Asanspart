// Fields bound to a path inside a JSON object, such as
// "streamSettings.tlsSettings.minVersion". The editor keeps the whole object,
// so settings no field shows are never lost.
import {
  ActionIcon, Group, MultiSelect, NumberInput, SegmentedControl, Select, Switch, TagsInput, Text, Textarea, TextInput, Tooltip,
} from '@mantine/core';
import { IconInfoCircle } from '@tabler/icons-react';
import type { ReactNode } from 'react';

export type Json = Record<string, any>;

export function getPath(obj: Json, path: string): any {
  let cur: any = obj;
  for (const k of path.split('.')) {
    if (cur == null) return undefined;
    cur = cur[k];
  }
  return cur;
}

/** setPath returns a copy of obj with path set; undefined, '' and [] remove the key. */
export function setPath(obj: Json, path: string, value: any): Json {
  const keys = path.split('.');
  const out: Json = { ...obj };
  let cur: Json = out;
  for (let i = 0; i < keys.length - 1; i++) {
    const k = keys[i];
    cur[k] = typeof cur[k] === 'object' && cur[k] !== null && !Array.isArray(cur[k]) ? { ...cur[k] } : {};
    cur = cur[k];
  }
  const last = keys[keys.length - 1];
  const empty = value === undefined || value === '' || (Array.isArray(value) && value.length === 0);
  if (empty) delete cur[last];
  else cur[last] = value;
  return prune(out, keys.slice(0, -1));
}

// prune removes objects left empty along a path.
function prune(obj: Json, parents: string[]): Json {
  for (let depth = parents.length; depth > 0; depth--) {
    const v = getPath(obj, parents.slice(0, depth).join('.'));
    if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) {
      obj = removePath(obj, parents.slice(0, depth).join('.'));
    } else break;
  }
  return obj;
}

export function removePath(obj: Json, path: string): Json {
  const keys = path.split('.');
  if (keys.length === 1) {
    const { [keys[0]]: _, ...rest } = obj;
    return rest;
  }
  const head = keys[0];
  if (typeof obj[head] !== 'object' || obj[head] === null) return obj;
  return { ...obj, [head]: removePath(obj[head], keys.slice(1).join('.')) };
}

export interface Bound {
  value: Json;
  onChange: (v: Json) => void;
}

function Label({ label, help }: { label: ReactNode; help?: string }) {
  if (!help) return <>{label}</>;
  return (
    <Group gap={4} wrap="nowrap" component="span">
      <span>{label}</span>
      <Tooltip label={help} multiline maw={320} withinPortal>
        <ActionIcon size="xs" variant="transparent" color="gray" component="span" aria-label="help">
          <IconInfoCircle size={14} />
        </ActionIcon>
      </Tooltip>
    </Group>
  );
}

interface FieldProps extends Bound {
  path: string;
  label: ReactNode;
  help?: string;
  description?: ReactNode;
  placeholder?: string;
  mono?: boolean;
  disabled?: boolean;
  rightSection?: ReactNode;
  rightSectionWidth?: number;
}

export function TextF({ value, onChange, path, label, help, description, placeholder, mono, disabled, rightSection, rightSectionWidth }: FieldProps) {
  return (
    <TextInput
      label={<Label label={label} help={help} />}
      description={description}
      placeholder={placeholder}
      disabled={disabled}
      value={getPath(value, path) ?? ''}
      onChange={(e) => onChange(setPath(value, path, e.currentTarget.value))}
      classNames={{ input: mono ? 'mono' : 'ltr' }}
      rightSection={rightSection}
      rightSectionWidth={rightSectionWidth}
    />
  );
}

export function AreaF({ value, onChange, path, label, help, description, placeholder, lines }: FieldProps & { lines?: boolean }) {
  const v = getPath(value, path);
  const text = Array.isArray(v) ? v.join('\n') : v ?? '';
  return (
    <Textarea
      className="code-area"
      label={<Label label={label} help={help} />}
      description={description}
      placeholder={placeholder}
      autosize
      minRows={3}
      maxRows={10}
      value={text}
      onChange={(e) => {
        const t = e.currentTarget.value;
        onChange(setPath(value, path, lines ? (t.trim() ? t.split(/\r?\n/) : undefined) : t));
      }}
    />
  );
}

export function NumF({ value, onChange, path, label, help, description, placeholder, min, max, suffix, disabled }: FieldProps & { min?: number; max?: number; suffix?: string }) {
  const v = getPath(value, path);
  return (
    <NumberInput
      label={<Label label={label} help={help} />}
      description={description}
      placeholder={placeholder}
      min={min}
      max={max}
      suffix={suffix}
      disabled={disabled}
      value={v ?? ''}
      onChange={(x) => onChange(setPath(value, path, x === '' ? undefined : Number(x)))}
    />
  );
}

export function SwitchF({ value, onChange, path, label, help, description, invert }: FieldProps & { invert?: boolean }) {
  const v = !!getPath(value, path);
  return (
    <Switch
      label={<Label label={label} help={help} />}
      description={description}
      checked={invert ? !v : v}
      onChange={(e) => {
        const on = invert ? !e.currentTarget.checked : e.currentTarget.checked;
        onChange(setPath(value, path, on ? true : undefined));
      }}
    />
  );
}

export function SelectF({ value, onChange, path, label, help, description, placeholder, data, clearable }: FieldProps & { data: (string | { value: string; label: string })[]; clearable?: boolean }) {
  return (
    <Select
      label={<Label label={label} help={help} />}
      description={description}
      placeholder={placeholder}
      data={data}
      clearable={clearable}
      allowDeselect={!!clearable}
      value={getPath(value, path) ?? null}
      onChange={(x) => onChange(setPath(value, path, x ?? undefined))}
    />
  );
}

export function TagsF({ value, onChange, path, label, help, description, placeholder, data, mono }: FieldProps & { data?: string[] }) {
  const v = getPath(value, path);
  return (
    <TagsInput
      label={<Label label={label} help={help} />}
      description={description}
      placeholder={placeholder}
      data={data}
      value={Array.isArray(v) ? v : v ? String(v).split(',') : []}
      onChange={(x) => onChange(setPath(value, path, x))}
      classNames={{ input: mono ? 'mono' : 'ltr' }}
      clearable
    />
  );
}

export function MultiF({ value, onChange, path, label, help, description, placeholder, data }: FieldProps & { data: (string | { value: string; label: string })[] }) {
  const v = getPath(value, path);
  return (
    <MultiSelect
      label={<Label label={label} help={help} />}
      description={description}
      placeholder={placeholder}
      data={data}
      value={Array.isArray(v) ? v : []}
      onChange={(x) => onChange(setPath(value, path, x))}
      clearable
    />
  );
}

export function SegF({ value, onChange, path, label, data, fallback }: Bound & { path: string; label?: ReactNode; data: { value: string; label: string }[]; fallback: string }) {
  return (
    <div>
      {label && (
        <Text size="sm" fw={500} mb={6}>
          {label}
        </Text>
      )}
      <SegmentedControl fullWidth value={getPath(value, path) ?? fallback} onChange={(x) => onChange(setPath(value, path, x))} data={data} />
    </div>
  );
}
