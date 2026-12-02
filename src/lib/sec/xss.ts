/**
 * Find what would execute if an HTML fragment were rendered: script elements, event-handler attributes
 * and javascript: URLs. In the app this uses the browser's real HTML parser (DOMParser), so the answer
 * matches what a browser would do; a regex fallback keeps it testable outside a browser.
 */

export interface XssFinding {
  kind: 'script element' | 'event handler' | 'javascript: URL';
  code: string;
}

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

export function findXss(html: string): XssFinding[] {
  if (typeof DOMParser !== 'undefined') {
    const doc = new DOMParser().parseFromString(`<!doctype html><body>${html}</body>`, 'text/html');
    const out: XssFinding[] = [];
    for (const el of Array.from(doc.body.querySelectorAll('*'))) {
      if (el.tagName === 'SCRIPT') out.push({ kind: 'script element', code: el.textContent?.trim() || '(script)' });
      for (const attr of Array.from(el.attributes)) {
        if (/^on/i.test(attr.name)) out.push({ kind: 'event handler', code: `${attr.name}="${attr.value}"` });
        if (/^(href|src|action|formaction)$/i.test(attr.name) && /^\s*javascript:/i.test(attr.value)) out.push({ kind: 'javascript: URL', code: attr.value });
      }
    }
    return out;
  }
  const out: XssFinding[] = [];
  for (const m of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) out.push({ kind: 'script element', code: m[1].trim() || '(script)' });
  for (const m of html.matchAll(/<[a-z][^>]*?\s(on[a-z]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi)) out.push({ kind: 'event handler', code: `${m[1]}=${m[2]}` });
  for (const m of html.matchAll(/\s(?:href|src|action)\s*=\s*["']?\s*(javascript:[^"'>\s]*)/gi)) out.push({ kind: 'javascript: URL', code: m[1] });
  return out;
}
