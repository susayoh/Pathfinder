import { describe, expect, it } from 'vitest';
import {
  normalizeRouteFromPath,
  parseEventLine,
  serializeEventLine,
  type PathfinderEvent,
} from '../../src/runner/events.js';

describe('Pathfinder JSONL event stream helpers', () => {
  it('round-trips structured events through serializeEventLine and parseEventLine', () => {
    const ev: PathfinderEvent = {
      type: 'finding',
      ts: '2027-01-01T00:00:00.000Z',
      id: 'finding:sqli-001',
      caseId: 'sqli-001',
      baseCaseId: 'sqli-001',
      name: 'UNION SELECT test',
      category: 'sqli',
      failureKind: 'miss',
      statusCode: 200,
      reason: 'Expected blocked, got allowed',
      route: '/search',
      request: {
        method: 'GET',
        rawPath: '/search?q=1',
      },
    };
    const line = serializeEventLine(ev);
    expect(line.endsWith('\n')).toBe(true);
    expect(parseEventLine(line)).toEqual(ev);
  });

  it('ignores blank or non-JSON lines safely', () => {
    expect(parseEventLine('')).toBeNull();
    expect(parseEventLine('   ')).toBeNull();
    expect(parseEventLine('[1/10] processed...')).toBeNull();
    expect(parseEventLine('{"broken":')).toBeNull();
    expect(parseEventLine('{"type":"finding"}')).toBeNull();
  });

  it('normalizes routes by stripping query strings', () => {
    expect(normalizeRouteFromPath('/api/items?search=1')).toBe('/api/items');
    expect(normalizeRouteFromPath('/search')).toBe('/search');
    expect(normalizeRouteFromPath('')).toBe('/');
  });
});
