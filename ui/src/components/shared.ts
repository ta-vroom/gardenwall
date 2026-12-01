import { escapeHtml } from '../utils.js';

export function zoneBadge(zone: string): string {
  const z = zone.toLowerCase();
  const cls =
    z === 'wan' ? 'badge-wan' : z === 'lan' ? 'badge-lan' : z === 'mgmt' ? 'badge-mgmt' : 'badge-neutral';
  return `<span class="badge ${cls}">${escapeHtml(zone)}</span>`;
}

export function verdictBadge(verdict: string): string {
  const v = verdict.toLowerCase();
  if (v.includes('drop')) {
    return `<span class="badge badge-drop">${escapeHtml(verdict)}</span>`;
  }
  if (v.includes('accept') || v.includes('pass')) {
    return `<span class="badge badge-accept">${escapeHtml(verdict)}</span>`;
  }
  if (v.includes('redirect') || v.includes('fastpath')) {
    return `<span class="badge badge-fastpath">${escapeHtml(verdict)}</span>`;
  }
  return `<span class="badge badge-neutral">${escapeHtml(verdict)}</span>`;
}

export function modeBadge(mode: string | undefined | null): string {
  const m = (mode ?? 'mock').toLowerCase();
  if (m === 'real' || m === 'live') {
    return '<span class="badge badge-accept">LIVE</span>';
  }
  return '<span class="badge badge-wan">MOCK</span>';
}

export function renderCopyButton(targetId: string, label: string = 'Copy'): string {
  return `<button type="button" class="btn btn-sm" data-copy-target="${escapeHtml(targetId)}">${escapeHtml(label)}</button>`;
}

export async function copyElementText(targetId: string): Promise<boolean> {
  if (typeof document === 'undefined') return false;
  const el = document.getElementById(targetId);
  if (!el) return false;
  const text = el.textContent ?? '';
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  return ok;
}
