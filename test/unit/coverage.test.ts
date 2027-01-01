import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { TestCaseSchema } from '../../src/corpus/schema.js';
import {
  crawlTargetSurfaces,
  generateCasesFromSurfaceMap,
  parseHtmlDocument,
} from '../../src/coverage/index.js';

const servers: http.Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (s) =>
        new Promise<void>((resolve) => {
          s.closeAllConnections?.();
          s.close(() => resolve());
        }),
    ),
  );
});

describe('coverage mapper and HTML parser', () => {
  it('extracts links and form inputs while ignoring scripts, comments, and submit buttons', () => {
    const html = `
      <!-- <a href="/secret-comment">Ignored</a> -->
      <script>const x = '<a href="/js-fake">Nope</a>';</script>
      <a href="/search?q=hello&amp;lang=en">Search</a>
      <form action="/api/comments" method="post" enctype="application/json">
        <input type="text" name="author" />
        <textarea name='body'></textarea>
        <select name="topic"><option>qa</option></select>
        <input type="submit" value="Send" />
      </form>
    `;
    const parsed = parseHtmlDocument(html);
    expect(parsed.links).toEqual([{ href: '/search?q=hello&lang=en' }]);
    expect(parsed.forms).toHaveLength(1);
    expect(parsed.forms[0]).toEqual({
      action: '/api/comments',
      method: 'POST',
      enctype: 'application/json',
      fields: [
        { name: 'author', type: 'text' },
        { name: 'body', type: 'textarea' },
        { name: 'topic', type: 'select' },
      ],
    });
  });

  it('crawls same-origin pages, skips logout/external links, and generates valid test cases', async () => {
    const server = http.createServer((req, res) => {
      if ((req.url ?? '/') === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`
          <a href="/items?filter=new">Items</a>
          <a href="/logout">Logout</a>
          <a href="https://other-origin.invalid/foo">External</a>
          <form action="/submit" method="POST">
            <input name="title" type="text" />
          </form>
        `);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const map = await crawlTargetSurfaces({
      targetUrl: url,
      seeds: ['/api/lookup?id=1'],
      maxPages: 5,
      maxDepth: 1,
      rateLimitRps: 0,
    });

    expect(map.pagesCrawled).toBeGreaterThanOrEqual(2);
    expect(map.formsFound).toBe(1);
    expect(map.skipped.some((s) => s.path === '/logout')).toBe(true);
    expect(map.skipped.some((s) => s.path.includes('other-origin.invalid'))).toBe(true);

    const { cases, summary } = generateCasesFromSurfaceMap(map);
    expect(summary.inputSurfacesDiscovered).toBe(3); // GET /items?filter, POST /submit form:title, GET /api/lookup?id
    expect(summary.inputSurfacesCovered).toBe(3);
    expect(summary.coveragePercent).toBe(100);
    expect(cases.length).toBe(15); // 3 surfaces * 5 parameter categories

    for (const tc of cases) {
      expect(() => TestCaseSchema.parse(tc)).not.toThrow();
    }
  });
});
