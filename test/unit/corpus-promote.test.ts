import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildPromotedCase,
  loadCorpusWithExtensions,
  loadPromotedCorpusFile,
  promoteCases,
} from '../../src/corpus/promote.js';

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pathfinder-promote-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('self-growing corpus promotion', () => {
  it('validates promoted cases, strips sensitive headers, and tags origin', () => {
    const tc = buildPromotedCase({
      id: 'finding-123',
      name: 'Confirmed SQLi bypass',
      category: 'sqli',
      expectedVerdict: 'blocked',
      method: 'GET',
      rawPath: '/api/items?id=1%20UNION%20SELECT%201',
      headers: [
        { name: 'Authorization', value: 'Bearer secret-token' },
        { name: 'Cookie', value: 'sid=abc' },
        { name: 'X-Test-Header', value: 'keep-me' },
      ],
      source: 'brain',
      sourceRef: 'round-1',
    });

    expect(tc.id).toBe('promoted-finding-123');
    expect(tc.tags).toContain('promoted');
    expect(tc.tags).toContain('source:brain');
    expect(tc.request.rawHeaders?.map((h) => h.name)).toEqual(['X-Test-Header']);
    expect(tc.request.rawQuery).toBe('id=1%20UNION%20SELECT%201');
  });

  it('deduplicates against existing promoted cases and shipped corpus', () => {
    const dir = makeTempDir();
    const extPath = path.join(dir, 'promoted.yaml');

    const candidate = {
      name: 'Confirmed XSS reflection',
      category: 'xss' as const,
      expectedVerdict: 'blocked' as const,
      method: 'GET',
      rawPath: '/search?q=%3Csvg%20onload%3Dalert(1)%3E',
      source: 'followup' as const,
    };

    const first = promoteCases([candidate], { extensionPath: extPath });
    expect(first.promoted).toHaveLength(1);
    expect(first.skippedDuplicates).toBe(0);
    expect(fs.existsSync(extPath)).toBe(true);

    const second = promoteCases([candidate], { extensionPath: extPath });
    expect(second.promoted).toHaveLength(0);
    expect(second.skippedDuplicates).toBe(1);

    const file = loadPromotedCorpusFile(extPath);
    expect(file.cases).toHaveLength(1);
  });

  it('merges promoted extension cases into loadCorpusWithExtensions cleanly', () => {
    const dir = makeTempDir();
    const extPath = path.join(dir, 'promoted.yaml');
    promoteCases(
      [
        {
          id: 'custom-ssrf-check',
          name: 'Custom SSRF regression check',
          category: 'ssrf',
          expectedVerdict: 'blocked',
          method: 'GET',
          rawPath: '/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest',
          source: 'finding',
        },
      ],
      { extensionPath: extPath },
    );

    const merged = loadCorpusWithExtensions('corpus', { extensionPath: extPath });
    expect(merged.promotedCount).toBe(1);
    expect(merged.cases.some((c) => c.id === 'promoted-custom-ssrf-check')).toBe(true);

    const excluded = loadCorpusWithExtensions('corpus', {
      extensionPath: extPath,
      includePromoted: false,
    });
    expect(excluded.promotedCount).toBe(0);
    expect(excluded.cases.some((c) => c.id === 'promoted-custom-ssrf-check')).toBe(false);
  });
});
