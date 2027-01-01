export interface ExtractedLink {
  href: string;
}

export interface ExtractedFormField {
  name: string;
  type: string;
}

export interface ExtractedForm {
  action: string;
  method: 'GET' | 'POST';
  enctype: string;
  fields: ExtractedFormField[];
}

export interface ParsedHtml {
  links: ExtractedLink[];
  forms: ExtractedForm[];
}

const ATTR_RE = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
const IGNORED_INPUT_TYPES = new Set(['submit', 'button', 'reset', 'image', 'file']);

function parseAttributes(attrSource: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  ATTR_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ATTR_RE.exec(attrSource)) !== null) {
    const key = match[1]!.toLowerCase();
    const val = match[2] ?? match[3] ?? match[4] ?? '';
    attrs[key] = decodeBasicEntities(val);
  }
  return attrs;
}

function decodeBasicEntities(value: string): string {
  return value
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'");
}

function stripCommentsAndScripts(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
}

export function parseHtmlDocument(html: string): ParsedHtml {
  const cleaned = stripCommentsAndScripts(html);
  const links: ExtractedLink[] = [];
  const forms: ExtractedForm[] = [];

  const anchorRe = /<a\b([^>]*)>/gi;
  let anchorMatch: RegExpExecArray | null;
  while ((anchorMatch = anchorRe.exec(cleaned)) !== null) {
    const attrs = parseAttributes(anchorMatch[1] ?? '');
    if (attrs.href) {
      links.push({ href: attrs.href.trim() });
    }
  }

  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formMatch: RegExpExecArray | null;
  while ((formMatch = formRe.exec(cleaned)) !== null) {
    const formAttrs = parseAttributes(formMatch[1] ?? '');
    const inner = formMatch[2] ?? '';
    const methodRaw = (formAttrs.method ?? 'GET').toUpperCase();
    const method: 'GET' | 'POST' = methodRaw === 'POST' ? 'POST' : 'GET';
    const action = (formAttrs.action ?? '').trim();
    const enctype = (formAttrs.enctype ?? 'application/x-www-form-urlencoded').toLowerCase();

    const seenNames = new Set<string>();
    const fields: ExtractedFormField[] = [];

    const inputRe = /<(input|textarea|select)\b([^>]*)>/gi;
    let fieldMatch: RegExpExecArray | null;
    while ((fieldMatch = inputRe.exec(inner)) !== null) {
      const tag = fieldMatch[1]!.toLowerCase();
      const fieldAttrs = parseAttributes(fieldMatch[2] ?? '');
      const name = fieldAttrs.name?.trim();
      if (!name || seenNames.has(name)) continue;
      const type = tag === 'input' ? (fieldAttrs.type ?? 'text').toLowerCase() : tag;
      if (tag === 'input' && IGNORED_INPUT_TYPES.has(type)) continue;
      seenNames.add(name);
      fields.push({ name, type });
    }

    forms.push({ action, method, enctype, fields });
  }

  return { links, forms };
}
