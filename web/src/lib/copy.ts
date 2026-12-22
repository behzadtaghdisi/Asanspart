/**
 * Copies text on any page. The clipboard API only exists on HTTPS (and
 * localhost), and many panels are opened as http://IP:port, so the older
 * command is the fallback. Resolves to false when the browser refused both.
 */
export async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      /* no permission: try the command */
    }
  }
  const before = document.activeElement as HTMLElement | null;
  const area = document.createElement('textarea');
  area.value = text;
  area.readOnly = true;
  area.style.cssText = 'position:fixed;top:0;left:0;opacity:0;font-size:16px';
  // Inside the open dialog, whose focus trap would take the focus back.
  (before?.closest('[role="dialog"]') ?? document.body).appendChild(area);
  area.focus({ preventScroll: true });
  area.select();
  area.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    /* not supported */
  }
  area.remove();
  before?.focus({ preventScroll: true });
  return ok;
}

/** Keeps the digits of what was typed, also from Persian and Arabic keyboards. */
export function digits(s: string): string {
  return s
    .replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 0x06f0))
    .replace(/[٠-٩]/g, (c) => String(c.charCodeAt(0) - 0x0660))
    .replace(/\D/g, '');
}
