import { createTheme, type CSSVariablesResolver, type MantineColorsTuple } from '@mantine/core';

export type Accent = 'lime' | 'sand' | 'ocean' | 'violet';

interface AccentDef {
  brand: MantineColorsTuple;
  ink: MantineColorsTuple;
  second: string;
  shade: {
    light: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9;
    dark: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9;
  };
  light: Record<string, string>;
  dark: Record<string, string>;
}

const ink: MantineColorsTuple = ['#e9ebe7', '#bcc0b8', '#8f948b', '#656a62', '#3e433d', '#272b27', '#171a18', '#0f1211', '#0b0d0c', '#060707'];
const warmInk: MantineColorsTuple = ['#ece9e3', '#c2bdb2', '#958f84', '#6a645a', '#433e36', '#2b2721', '#1b1814', '#12100d', '#0d0b09', '#070605'];
const coolInk: MantineColorsTuple = ['#e7eaee', '#b9bfc8', '#8b939f', '#606874', '#3b424c', '#252a31', '#161a1f', '#0e1115', '#0a0c0f', '#050608'];

export const ACCENTS: Record<Accent, AccentDef> = {
  lime: {
    brand: ['#f8fee6', '#effcc7', '#e0f994', '#cff45c', '#c1ef33', '#b7ec1c', '#b1ea0b', '#99cf00', '#86b800', '#709e00'],
    ink,
    second: 'teal.4',
    shade: { light: 8, dark: 4 },
    light: {
      '--mantine-color-body': '#f4f5ef',
      '--asp-glow-a': 'rgba(160, 205, 20, 0.20)',
      '--asp-glow-b': 'rgba(45, 212, 191, 0.14)',
      '--asp-nav-active': 'rgba(150, 200, 0, 0.14)',
      '--asp-accent-text': '#5c7d00',
      '--asp-on-accent': '#0b0e05',
      '--asp-surface': 'rgba(255, 255, 255, 0.84)',
      '--asp-surface-strong': '#ffffff',
      '--asp-border': 'rgba(24, 30, 10, 0.09)',
      '--asp-muted-bg': 'rgba(24, 30, 10, 0.035)',
      '--asp-track': 'rgba(24, 30, 10, 0.08)',
      '--asp-grid': 'rgba(24, 30, 10, 0.13)',
    },
    dark: {
      '--mantine-color-body': '#070908',
      '--asp-glow-a': 'rgba(120, 150, 10, 0.30)',
      '--asp-glow-b': 'rgba(20, 184, 166, 0.12)',
      '--asp-nav-active': 'rgba(193, 239, 51, 0.10)',
      '--asp-accent-text': '#c1ef33',
      '--asp-on-accent': '#0b0e05',
      '--asp-surface': 'rgba(17, 20, 18, 0.72)',
      '--asp-surface-strong': '#111412',
      '--asp-border': 'rgba(255, 255, 255, 0.08)',
      '--asp-muted-bg': 'rgba(255, 255, 255, 0.03)',
      '--asp-track': 'rgba(255, 255, 255, 0.08)',
      '--asp-grid': 'rgba(255, 255, 255, 0.07)',
    },
  },
  sand: {
    brand: ['#fff8e1', '#ffefc0', '#ffe08a', '#ffd04f', '#fcc02a', '#f8b514', '#f5ac00', '#da9600', '#c18400', '#a67000'],
    ink: warmInk,
    second: 'orange.5',
    shade: { light: 6, dark: 4 },
    light: {
      '--mantine-color-body': '#f3eee3',
      '--asp-glow-a': 'rgba(245, 172, 0, 0.16)',
      '--asp-glow-b': 'rgba(64, 192, 170, 0.16)',
      '--asp-nav-active': 'rgba(245, 172, 0, 0.16)',
      '--asp-accent-text': '#9a6400',
      '--asp-on-accent': '#1d1404',
      '--asp-surface': 'rgba(253, 250, 243, 0.82)',
      '--asp-surface-strong': '#fdfaf3',
      '--asp-border': 'rgba(60, 45, 15, 0.10)',
      '--asp-muted-bg': 'rgba(60, 45, 15, 0.04)',
      '--asp-track': 'rgba(60, 45, 15, 0.09)',
      '--asp-grid': 'rgba(60, 45, 15, 0.14)',
    },
    dark: {
      '--mantine-color-body': '#0c0a07',
      '--asp-glow-a': 'rgba(245, 172, 0, 0.18)',
      '--asp-glow-b': 'rgba(64, 192, 170, 0.10)',
      '--asp-nav-active': 'rgba(252, 192, 42, 0.11)',
      '--asp-accent-text': '#fcc02a',
      '--asp-on-accent': '#1d1404',
      '--asp-surface': 'rgba(24, 21, 16, 0.74)',
      '--asp-surface-strong': '#18150f',
      '--asp-border': 'rgba(255, 240, 210, 0.08)',
      '--asp-muted-bg': 'rgba(255, 240, 210, 0.03)',
      '--asp-track': 'rgba(255, 240, 210, 0.08)',
      '--asp-grid': 'rgba(255, 240, 210, 0.07)',
    },
  },
  ocean: {
    brand: ['#e3fafc', '#c5f6fa', '#99e9f2', '#66d9e8', '#3bc9db', '#22b8cf', '#15aabf', '#1098ad', '#0c8599', '#0b7285'],
    ink: coolInk,
    second: 'indigo.4',
    shade: { light: 7, dark: 4 },
    light: {
      '--mantine-color-body': '#eef3f5',
      '--asp-glow-a': 'rgba(34, 184, 207, 0.16)',
      '--asp-glow-b': 'rgba(92, 124, 250, 0.12)',
      '--asp-nav-active': 'rgba(34, 184, 207, 0.14)',
      '--asp-accent-text': '#0b7285',
      '--asp-on-accent': '#04161a',
      '--asp-surface': 'rgba(255, 255, 255, 0.84)',
      '--asp-surface-strong': '#ffffff',
      '--asp-border': 'rgba(10, 30, 40, 0.09)',
      '--asp-muted-bg': 'rgba(10, 30, 40, 0.035)',
      '--asp-track': 'rgba(10, 30, 40, 0.08)',
      '--asp-grid': 'rgba(10, 30, 40, 0.13)',
    },
    dark: {
      '--mantine-color-body': '#06090c',
      '--asp-glow-a': 'rgba(21, 170, 191, 0.22)',
      '--asp-glow-b': 'rgba(92, 124, 250, 0.12)',
      '--asp-nav-active': 'rgba(59, 201, 219, 0.10)',
      '--asp-accent-text': '#66d9e8',
      '--asp-on-accent': '#04161a',
      '--asp-surface': 'rgba(15, 19, 24, 0.74)',
      '--asp-surface-strong': '#0f1318',
      '--asp-border': 'rgba(220, 240, 255, 0.08)',
      '--asp-muted-bg': 'rgba(220, 240, 255, 0.03)',
      '--asp-track': 'rgba(220, 240, 255, 0.08)',
      '--asp-grid': 'rgba(220, 240, 255, 0.07)',
    },
  },
  violet: {
    brand: ['#f3f0ff', '#e5dbff', '#d0bfff', '#b197fc', '#9775fa', '#845ef7', '#7950f2', '#7048e8', '#6741d9', '#5f3dc4'],
    ink: coolInk,
    second: 'pink.4',
    shade: { light: 6, dark: 4 },
    light: {
      '--mantine-color-body': '#f2f0f7',
      '--asp-glow-a': 'rgba(132, 94, 247, 0.16)',
      '--asp-glow-b': 'rgba(240, 101, 149, 0.12)',
      '--asp-nav-active': 'rgba(132, 94, 247, 0.13)',
      '--asp-accent-text': '#6741d9',
      '--asp-on-accent': '#ffffff',
      '--asp-surface': 'rgba(255, 255, 255, 0.84)',
      '--asp-surface-strong': '#ffffff',
      '--asp-border': 'rgba(30, 20, 60, 0.09)',
      '--asp-muted-bg': 'rgba(30, 20, 60, 0.035)',
      '--asp-track': 'rgba(30, 20, 60, 0.08)',
      '--asp-grid': 'rgba(30, 20, 60, 0.13)',
    },
    dark: {
      '--mantine-color-body': '#08070c',
      '--asp-glow-a': 'rgba(121, 80, 242, 0.24)',
      '--asp-glow-b': 'rgba(240, 101, 149, 0.10)',
      '--asp-nav-active': 'rgba(151, 117, 250, 0.12)',
      '--asp-accent-text': '#b197fc',
      '--asp-on-accent': '#ffffff',
      '--asp-surface': 'rgba(18, 16, 26, 0.74)',
      '--asp-surface-strong': '#12101a',
      '--asp-border': 'rgba(235, 225, 255, 0.08)',
      '--asp-muted-bg': 'rgba(235, 225, 255, 0.03)',
      '--asp-track': 'rgba(235, 225, 255, 0.08)',
      '--asp-grid': 'rgba(235, 225, 255, 0.07)',
    },
  },
};

export function makeTheme(accent: Accent) {
  const a = ACCENTS[accent] ?? ACCENTS.lime;
  return createTheme({
    primaryColor: 'brand',
    primaryShade: a.shade,
    autoContrast: true,
    luminanceThreshold: 0.45,
    colors: { brand: a.brand, dark: a.ink },
    fontFamily: "'Vazirmatn Variable', Vazirmatn, system-ui, -apple-system, 'Segoe UI', sans-serif",
    fontFamilyMonospace: "ui-monospace, 'JetBrains Mono', 'Cascadia Code', Menlo, Consolas, monospace",
    headings: {
      fontFamily: "'Vazirmatn Variable', Vazirmatn, system-ui, sans-serif",
      fontWeight: '800',
    },
    defaultRadius: 'md',
    radius: { xs: '6px', sm: '8px', md: '10px', lg: '16px', xl: '22px' },
    defaultGradient: { from: 'brand.4', to: a.second, deg: 135 },
    cursorType: 'pointer',
    focusRing: 'auto',
    shadows: {
      xs: '0 1px 2px rgba(16, 18, 40, 0.06)',
      sm: '0 1px 3px rgba(16, 18, 40, 0.08), 0 1px 2px rgba(16, 18, 40, 0.04)',
      md: '0 8px 24px -8px rgba(16, 18, 40, 0.16)',
      lg: '0 18px 48px -12px rgba(16, 18, 40, 0.22)',
      xl: '0 28px 80px -20px rgba(16, 18, 40, 0.3)',
    },
    components: {
      Card: {
        defaultProps: {
          radius: 'lg',
          padding: 'lg',
          withBorder: true,
          className: 'glass',
        },
      },
      Paper: { defaultProps: { radius: 'lg' } },
      Button: {
        defaultProps: { radius: 'md' },
        styles: { root: { fontWeight: 600 } },
      },
      ActionIcon: {
        defaultProps: { radius: 'md', variant: 'subtle', color: 'gray' },
      },
      Badge: {
        defaultProps: { radius: 'sm', variant: 'light' },
        styles: { root: { textTransform: 'none', fontWeight: 600 } },
      },
      Modal: {
        defaultProps: {
          radius: 'lg',
          centered: true,
          overlayProps: { blur: 6, backgroundOpacity: 0.45 },
        },
        styles: {
          title: { fontWeight: 800, fontSize: 'var(--mantine-font-size-lg)' },
        },
      },
      Drawer: {
        defaultProps: {
          overlayProps: { blur: 6, backgroundOpacity: 0.45 },
          size: 'lg',
        },
        styles: {
          title: { fontWeight: 800, fontSize: 'var(--mantine-font-size-lg)' },
        },
      },
      Tooltip: {
        defaultProps: { radius: 'md', withArrow: true, openDelay: 250 },
      },
      Menu: {
        // Long menus (inbound templates, routing presets) never leave the
        // screen: they flip to the roomier side, shrink to the space left and
        // scroll inside.
        defaultProps: {
          radius: 'md',
          shadow: 'lg',
          withinPortal: true,
          middlewares: { flip: true, shift: true, size: { padding: 12 } },
        },
        styles: {
          dropdown: { overflowY: 'auto', overscrollBehavior: 'contain', WebkitOverflowScrolling: 'touch' },
        },
      },
      Table: {
        defaultProps: {
          verticalSpacing: 'sm',
          horizontalSpacing: 'md',
          highlightOnHover: true,
        },
      },
      SegmentedControl: { defaultProps: { radius: 'md' } },
      TextInput: { defaultProps: { radius: 'md' } },
      PasswordInput: { defaultProps: { radius: 'md' } },
      NumberInput: { defaultProps: { radius: 'md' } },
      Select: { defaultProps: { radius: 'md', checkIconPosition: 'right' } },
      MultiSelect: { defaultProps: { radius: 'md' } },
      Textarea: { defaultProps: { radius: 'md' } },
      Notification: { defaultProps: { radius: 'lg' } },
    },
  });
}

export function makeResolver(accent: Accent): CSSVariablesResolver {
  const a = ACCENTS[accent] ?? ACCENTS.lime;
  return () => ({ variables: {}, light: a.light, dark: a.dark });
}
