import { createTheme, type CSSVariablesResolver, type MantineColorsTuple } from '@mantine/core';

const iris: MantineColorsTuple = ['#f1efff', '#e1dcff', '#c0b5ff', '#9d8bff', '#8068ff', '#6d51ff', '#6345fe', '#5236e3', '#4830cc', '#3b27b3'];
const ink: MantineColorsTuple = ['#e6e8f2', '#b9bdd2', '#8b91ad', '#5f6584', '#3b4163', '#262b48', '#181c33', '#0f1224', '#0b0d1a', '#070811'];

export const theme = createTheme({
  primaryColor: 'iris',
  primaryShade: { light: 6, dark: 5 },
  colors: { iris, dark: ink },
  fontFamily: "'Vazirmatn Variable', Vazirmatn, system-ui, -apple-system, 'Segoe UI', sans-serif",
  fontFamilyMonospace: "ui-monospace, 'JetBrains Mono', 'Cascadia Code', Menlo, Consolas, monospace",
  headings: { fontFamily: "'Vazirmatn Variable', Vazirmatn, system-ui, sans-serif", fontWeight: '800' },
  defaultRadius: 'md',
  radius: { xs: '6px', sm: '8px', md: '10px', lg: '16px', xl: '22px' },
  defaultGradient: { from: 'iris.5', to: 'cyan.5', deg: 135 },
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
    Card: { defaultProps: { radius: 'lg', padding: 'lg', withBorder: true, className: 'glass' } },
    Paper: { defaultProps: { radius: 'lg' } },
    Button: { defaultProps: { radius: 'md' }, styles: { root: { fontWeight: 600 } } },
    ActionIcon: { defaultProps: { radius: 'md', variant: 'subtle', color: 'gray' } },
    Badge: { defaultProps: { radius: 'sm', variant: 'light' }, styles: { root: { textTransform: 'none', fontWeight: 600 } } },
    Modal: {
      defaultProps: { radius: 'lg', centered: true, overlayProps: { blur: 6, backgroundOpacity: 0.45 } },
      styles: { title: { fontWeight: 800, fontSize: 'var(--mantine-font-size-lg)' } },
    },
    Drawer: {
      defaultProps: { overlayProps: { blur: 6, backgroundOpacity: 0.45 }, size: 'lg' },
      styles: { title: { fontWeight: 800, fontSize: 'var(--mantine-font-size-lg)' } },
    },
    Tooltip: { defaultProps: { radius: 'md', withArrow: true, openDelay: 250 } },
    Menu: { defaultProps: { radius: 'md', shadow: 'lg', withinPortal: true } },
    Table: { defaultProps: { verticalSpacing: 'sm', horizontalSpacing: 'md', highlightOnHover: true } },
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

export const resolver: CSSVariablesResolver = () => ({
  variables: {},
  light: {
    '--mantine-color-body': '#f4f5fa',
    '--asp-surface': 'rgba(255, 255, 255, 0.82)',
    '--asp-surface-strong': '#ffffff',
    '--asp-border': 'rgba(20, 24, 60, 0.08)',
    '--asp-glow-a': 'rgba(109, 81, 255, 0.16)',
    '--asp-glow-b': 'rgba(34, 211, 238, 0.14)',
    '--asp-nav-active': 'rgba(109, 81, 255, 0.10)',
    '--asp-muted-bg': 'rgba(20, 24, 60, 0.035)',
    '--asp-track': 'rgba(20, 24, 60, 0.08)',
    '--asp-grid': 'rgba(20, 24, 60, 0.07)',
  },
  dark: {
    '--mantine-color-body': '#0a0c18',
    '--asp-surface': 'rgba(20, 23, 44, 0.66)',
    '--asp-surface-strong': '#13162b',
    '--asp-border': 'rgba(255, 255, 255, 0.07)',
    '--asp-glow-a': 'rgba(109, 81, 255, 0.22)',
    '--asp-glow-b': 'rgba(34, 211, 238, 0.12)',
    '--asp-nav-active': 'rgba(128, 104, 255, 0.16)',
    '--asp-muted-bg': 'rgba(255, 255, 255, 0.03)',
    '--asp-track': 'rgba(255, 255, 255, 0.08)',
    '--asp-grid': 'rgba(255, 255, 255, 0.06)',
  },
});
