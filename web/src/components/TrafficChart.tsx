import { Box, Text } from '@mantine/core';
import { useElementSize } from '@mantine/hooks';
import { useState } from 'react';
import { useI18n } from '../lib/i18n';

export interface DayPoint {
  day: string; // 2006-01-02
  upBytes: number;
  downBytes: number;
}

// niceMax rounds the axis top up to 1, 2 or 5 times a power of 1024-based unit.
function niceMax(v: number) {
  if (v <= 0) return 1024 ** 3;
  const unit = 1024 ** Math.max(0, Math.floor(Math.log(v) / Math.log(1024)));
  const x = v / unit;
  const steps = [1, 2, 4, 5, 8, 10, 20, 40, 50, 100, 200, 400, 500, 1000];
  return (steps.find((s) => s >= x) ?? x) * unit;
}

/** TrafficChart draws daily totals as thin bars with a hover tooltip. */
export function TrafficChart({ data, height = 240 }: { data: DayPoint[]; height?: number }) {
  const i = useI18n();
  const { ref, width } = useElementSize();
  const [hover, setHover] = useState<number | null>(null);
  const totals = data.map((d) => d.upBytes + d.downBytes);
  const max = niceMax(Math.max(...totals, 0));
  const padL = 64;
  const padR = 8;
  const padT = 10;
  const padB = 26;
  const w = Math.max(width, 200);
  const plotW = w - padL - padR;
  const plotH = height - padT - padB;
  const slot = plotW / Math.max(data.length, 1);
  const barW = Math.max(4, Math.min(26, slot * 0.56));
  const y = (v: number) => padT + plotH - (v / max) * plotH;
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max);
  const dayFmt = new Intl.DateTimeFormat(i.lang === 'fa' ? 'fa-IR-u-ca-persian' : 'en-GB', { day: 'numeric', month: 'short' });
  const label = (d: string) => dayFmt.format(new Date(`${d}T12:00:00`));
  const every = slot < 36 ? 2 : 1;

  return (
    <Box ref={ref} pos="relative" dir="ltr" h={height}>
      {width > 0 && (
        <svg width={w} height={height} role="img" aria-label={i.t('ترافیک روزانه', 'Daily traffic')} onMouseLeave={() => setHover(null)}>
          {ticks.map((v, k) => (
            <g key={k}>
              <line x1={padL} x2={w - padR} y1={y(v)} y2={y(v)} stroke="var(--asp-grid)" strokeWidth={1} />
              <text x={padL - 10} y={y(v)} dy="0.32em" textAnchor="end" fontSize={11} fill="var(--mantine-color-dimmed)">
                {i.bytes(v, 1, true)}
              </text>
            </g>
          ))}
          {data.map((d, k) => {
            const v = totals[k];
            const cx = padL + slot * k + slot / 2;
            const top = y(v);
            const h = padT + plotH - top;
            const r = Math.min(4, barW / 2, h);
            const x0 = cx - barW / 2;
            const base = padT + plotH;
            const path =
              h <= 0
                ? ''
                : `M${x0},${base} L${x0},${top + r} Q${x0},${top} ${x0 + r},${top} L${x0 + barW - r},${top} Q${x0 + barW},${top} ${x0 + barW},${top + r} L${x0 + barW},${base} Z`;
            return (
              <g key={d.day}>
                {/* hit target wider than the bar */}
                <rect x={padL + slot * k} y={padT} width={slot} height={plotH} fill="transparent" onMouseEnter={() => setHover(k)} />
                {path && (
                  <path
                    d={path}
                    className="chart-bar"
                    fill="url(#asp-bar)"
                    opacity={hover === null || hover === k ? 1 : 0.45}
                    pointerEvents="none"
                  />
                )}
                {k % every === (data.length - 1) % every && (
                  <text x={cx} y={height - 8} textAnchor="middle" fontSize={11} fill="var(--mantine-color-dimmed)">
                    {label(d.day)}
                  </text>
                )}
              </g>
            );
          })}
          <defs>
            <linearGradient id="asp-bar" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="var(--mantine-color-teal-4)" />
              <stop offset="1" stopColor="var(--mantine-color-brand-4)" />
            </linearGradient>
          </defs>
        </svg>
      )}
      {hover !== null && data[hover] && (
        <div className="chart-tip" style={{ left: padL + slot * hover + slot / 2, top: y(totals[hover]) }} dir={i.dir}>
          <Text size="xs" fw={700} mb={2}>
            {i.date(`${data[hover].day}T12:00:00`)}
          </Text>
          <Text size="xs">
            {i.t('مجموع', 'Total')}: <b>{i.bytes(totals[hover])}</b>
          </Text>
          <Text size="xs" c="dimmed">
            ↓ {i.bytes(data[hover].downBytes)} · ↑ {i.bytes(data[hover].upBytes)}
          </Text>
        </div>
      )}
    </Box>
  );
}
