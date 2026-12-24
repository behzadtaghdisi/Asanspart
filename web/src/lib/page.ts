import { lazy, type ComponentType } from 'react';

const KEY = 'asp-reloaded-at';

/** reloadOnce loads the panel again, at most once a minute. */
export function reloadOnce(): boolean {
  try {
    if (Date.now() - Number(sessionStorage.getItem(KEY) ?? 0) < 60_000) return false;
    sessionStorage.setItem(KEY, String(Date.now()));
  } catch {
    return false; // without storage it could go round and round
  }
  location.reload();
  return true;
}

/**
 * page loads a page's script when it is opened. After an update of the panel
 * the scripts have new names, so a tab from before it cannot open pages it
 * has not loaded yet; the panel then loads again by itself.
 */
export function page(load: () => Promise<{ default: ComponentType }>) {
  return lazy(async () => {
    let timer = 0;
    try {
      return await Promise.race([
        load(),
        new Promise<never>((_, reject) => {
          timer = window.setTimeout(() => reject(new Error('the page did not load in time')), 30_000);
        }),
      ]);
    } catch (e) {
      if (reloadOnce()) return await new Promise<never>(() => {}); // the browser is leaving
      throw e;
    } finally {
      clearTimeout(timer);
    }
  });
}
