import type { TestCategory } from '../corpus/schema.js';
import type { ReconReport } from './engine.js';

export interface SmartCorpusPlan {
  /** True when recon completed and discovered zero HTTP/HTTPS services on the target. */
  skipWebCorpus: boolean;
  /** Human-readable explanation of why web corpus was skipped or how categories were ordered. */
  reason: string;
  /** Stack/service signals matched during planning. */
  matchedSignals: string[];
  /** Ordered categories to execute (empty when `skipWebCorpus` is true). */
  prioritizedCategories: TestCategory[];
}

interface StackRule {
  label: string;
  pattern: RegExp;
  categories: readonly TestCategory[];
}

const STACK_RULES: readonly StackRule[] = [
  {
    label: 'sql-database',
    pattern: /\b(mysql|mariadb|postgres|postgresql|mssql|oracle|sqlite|sql\s*server|php|laravel|wordpress|drupal|asp\.net|django|rails)\b/i,
    categories: ['sqli', 'sensitive-file-probes'],
  },
  {
    label: 'nosql-store',
    pattern: /\b(mongo|mongodb|redis|couchdb|elasticsearch|opensearch|memcached|node|express|mean|mern)\b/i,
    categories: ['nosql-injection', 'ssrf'],
  },
  {
    label: 'template-engine',
    pattern: /\b(python|flask|jinja|django|twig|smarty|freemarker|velocity|thymeleaf|handlebars|ejs|pug|spring|java|tomcat|jetty)\b/i,
    categories: ['ssti', 'command-injection'],
  },
  {
    label: 'xml-java',
    pattern: /\b(java|tomcat|jetty|jboss|wildfly|weblogic|glassfish|soap|xml|axis|cxf|spring)\b/i,
    categories: ['xxe', 'ssrf'],
  },
  {
    label: 'ldap-ad',
    pattern: /\b(ldap|ldaps|active\s*directory|kerberos|openldap|389|636|3268)\b/i,
    categories: ['ldap-injection'],
  },
  {
    label: 'unix-cgi-php',
    pattern: /\b(php|cgi|apache|httpd|nginx|linux|unix|ubuntu|debian|centos|alpine|openssl|openssh)\b/i,
    categories: ['path-traversal', 'command-injection', 'sensitive-file-probes'],
  },
  {
    label: 'reverse-proxy',
    pattern: /\b(nginx|caddy|haproxy|varnish|traefik|envoy|cloudflare|squid|proxy)\b/i,
    categories: ['header-injection', 'crlf-injection', 'open-redirect'],
  },
  {
    label: 'web-frontend',
    pattern: /\b(node|express|next\.?js|nuxt|react|vue|angular|vite|webpack|spa|html|http|https|iis|kestrel)\b/i,
    categories: ['xss', 'open-redirect', 'ssrf'],
  },
];

function collectFingerprintsText(recon: ReconReport): string {
  const parts: string[] = [];
  for (const s of recon.services) {
    parts.push(
      s.service,
      s.product ?? '',
      s.version ?? '',
      s.banner,
      s.http?.server ?? '',
      s.http?.poweredBy ?? '',
      s.http?.title ?? '',
      String(s.port),
    );
  }
  return parts.join(' ');
}

/**
 * Pure smart-planning helper that inspects recon findings to:
 * 1. Skip web corpus planning completely when recon finds no HTTP/HTTPS service.
 * 2. Prioritize test categories based on fingerprinted stack/services when HTTP is present.
 */
export function planCorpusFromRecon(
  recon: ReconReport | undefined,
  availableCategories: readonly TestCategory[],
): SmartCorpusPlan {
  const uniqueCategories = Array.from(new Set(availableCategories));

  if (!recon) {
    return {
      skipWebCorpus: false,
      reason: 'No recon report provided; keeping default corpus category order.',
      matchedSignals: [],
      prioritizedCategories: uniqueCategories,
    };
  }

  const httpUrls = recon.httpUrls ?? [];
  if (httpUrls.length === 0) {
    const openList = recon.openPorts.map((p) => p.port).slice(0, 10).join(', ');
    const openSuffix =
      recon.openPorts.length > 0
        ? ` (open port(s): ${openList}${recon.openPorts.length > 10 ? ', ...' : ''})`
        : ' (no open TCP ports found)';
    return {
      skipWebCorpus: true,
      reason: `No HTTP/HTTPS service discovered on ${recon.host}${openSuffix}. Skipping web corpus planning.`,
      matchedSignals: [],
      prioritizedCategories: [],
    };
  }

  const fingerprintBlob = collectFingerprintsText(recon);
  const scores = new Map<TestCategory, number>();
  for (const cat of uniqueCategories) {
    // Baseline small priority for sensitive-file-probes on any HTTP service; clean stays last.
    if (cat === 'sensitive-file-probes') scores.set(cat, 1);
    else if (cat === 'clean') scores.set(cat, -10);
    else scores.set(cat, 0);
  }

  const matchedSignals: string[] = [];
  for (const rule of STACK_RULES) {
    if (!rule.pattern.test(fingerprintBlob)) continue;
    matchedSignals.push(rule.label);
    rule.categories.forEach((cat, idx) => {
      if (scores.has(cat)) {
        const boost = Math.max(1, 4 - idx);
        scores.set(cat, (scores.get(cat) ?? 0) + boost);
      }
    });
  }

  const prioritizedCategories = [...uniqueCategories].sort((a, b) => {
    const diff = (scores.get(b) ?? 0) - (scores.get(a) ?? 0);
    if (diff !== 0) return diff;
    return uniqueCategories.indexOf(a) - uniqueCategories.indexOf(b);
  });

  const topPreview = prioritizedCategories
    .filter((c) => c !== 'clean')
    .slice(0, 4)
    .join(', ');
  const signalText = matchedSignals.length > 0 ? matchedSignals.join(', ') : 'generic-http';
  return {
    skipWebCorpus: false,
    reason: `HTTP(S) detected (${httpUrls.length} service(s)); prioritized categories for [${signalText}] -> ${topPreview || 'default'}.`,
    matchedSignals,
    prioritizedCategories,
  };
}

/**
 * Reorders expanded test cases according to a prioritized category list while preserving
 * relative order within each category.
 */
export function orderCasesByCategoryPriority<T extends { baseCase: { category: TestCategory } }>(
  cases: readonly T[],
  prioritizedCategories: readonly TestCategory[],
): T[] {
  if (prioritizedCategories.length === 0 || cases.length <= 1) return [...cases];
  const rank = new Map<TestCategory, number>();
  prioritizedCategories.forEach((cat, idx) => rank.set(cat, idx));
  const fallback = prioritizedCategories.length + 1;

  return cases
    .map((item, idx) => ({ item, idx, r: rank.get(item.baseCase.category) ?? fallback }))
    .sort((a, b) => (a.r !== b.r ? a.r - b.r : a.idx - b.idx))
    .map((entry) => entry.item);
}
