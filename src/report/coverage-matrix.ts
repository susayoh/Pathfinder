import type { CoverageSummary } from '../coverage/mapper.js';
import type { ExecutedCaseResult } from '../runner/runner.js';

export type RouteCoverageStatus = 'tested' | 'partial' | 'untested';

export interface RouteCoverageRow {
  method: 'GET' | 'POST';
  path: string;
  paramsDiscovered: string[];
  paramsTested: string[];
  paramsUntested: string[];
  status: RouteCoverageStatus;
  casesExecuted: number;
  categoriesTested: string[];
}

export interface UntestedSurfaceEntry {
  method: 'GET' | 'POST';
  path: string;
  kind: string;
  param: string;
  source: string;
}

export interface CoverageMatrix {
  routesDiscovered: number;
  routesTested: number;
  routesPartial: number;
  routesUntested: number;
  surfacesDiscovered: number;
  surfacesTested: number;
  surfacesUntested: number;
  coveragePercent: number;
  routes: RouteCoverageRow[];
  untestedSurfaces: UntestedSurfaceEntry[];
}

function normalizePath(rawPath: string): string {
  const qIdx = rawPath.indexOf('?');
  const pathOnly = qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);
  if (pathOnly.length > 1 && pathOnly.endsWith('/')) {
    return pathOnly.slice(0, -1);
  }
  return pathOnly || '/';
}

function extractTestedParams(result: ExecutedCaseResult): Set<string> {
  const params = new Set<string>();
  const raw = result.request.rawPath;
  const qIdx = raw.indexOf('?');
  if (qIdx !== -1) {
    const sp = new URLSearchParams(raw.slice(qIdx + 1));
    for (const k of sp.keys()) params.add(k);
  }
  const body = result.request.body;
  if (body) {
    const trimmed = body.trim();
    const ct = result.request.headers.find((h) => h.name.toLowerCase() === 'content-type')?.value.toLowerCase() ?? '';
    if (ct.includes('json') || trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const k of Object.keys(parsed as Record<string, unknown>)) {
            params.add(k);
          }
        }
      } catch {
        // Ignore unparseable body
      }
    } else if (ct.includes('x-www-form-urlencoded') || trimmed.includes('=')) {
      const sp = new URLSearchParams(trimmed);
      for (const k of sp.keys()) params.add(k);
    }
  }
  return params;
}

/**
 * Pure coverage matrix combining discovered crawler surfaces with executed test results.
 */
export function buildCoverageMatrix(
  coverage: CoverageSummary,
  results: readonly ExecutedCaseResult[],
): CoverageMatrix {
  // Index executed cases by "METHOD /path"
  const executedByRoute = new Map<
    string,
    { params: Set<string>; count: number; categories: Set<string> }
  >();

  for (const r of results) {
    if (r.actualOutcome === 'skipped') continue;
    const method = r.request.method.toUpperCase();
    const normPath = normalizePath(r.request.rawPath);
    const key = `${method} ${normPath}`;
    const entry = executedByRoute.get(key) ?? {
      params: new Set<string>(),
      count: 0,
      categories: new Set<string>(),
    };
    entry.count += 1;
    entry.categories.add(r.category);
    for (const p of extractTestedParams(r)) {
      entry.params.add(p);
    }
    executedByRoute.set(key, entry);
  }

  // Group discovered surfaces by "METHOD /path"
  const routeGroups = new Map<
    string,
    {
      method: 'GET' | 'POST';
      path: string;
      surfaces: CoverageSummary['surfaces'];
    }
  >();
  for (const s of coverage.surfaces) {
    const normPath = normalizePath(s.path);
    const key = `${s.method} ${normPath}`;
    const group = routeGroups.get(key) ?? {
      method: s.method,
      path: normPath,
      surfaces: [],
    };
    group.surfaces.push(s);
    routeGroups.set(key, group);
  }

  const routes: RouteCoverageRow[] = [];
  const untestedSurfaces: UntestedSurfaceEntry[] = [];
  let surfacesTested = 0;

  for (const [key, group] of Array.from(routeGroups.entries()).sort(([a], [b]) => a.localeCompare(b))) {
    const executed = executedByRoute.get(key);
    const paramsDiscovered = Array.from(new Set(group.surfaces.map((s) => s.param))).sort();
    const paramsTested: string[] = [];
    const paramsUntested: string[] = [];

    for (const s of group.surfaces) {
      const tested = executed !== undefined && executed.params.has(s.param);
      if (tested) {
        surfacesTested += 1;
        if (!paramsTested.includes(s.param)) paramsTested.push(s.param);
      } else {
        if (!paramsUntested.includes(s.param)) paramsUntested.push(s.param);
        untestedSurfaces.push({
          method: s.method,
          path: normalizePath(s.path),
          kind: s.kind,
          param: s.param,
          source: s.source,
        });
      }
    }

    const status: RouteCoverageStatus =
      paramsUntested.length === 0
        ? 'tested'
        : paramsTested.length > 0
          ? 'partial'
          : 'untested';

    routes.push({
      method: group.method,
      path: group.path,
      paramsDiscovered,
      paramsTested: paramsTested.sort(),
      paramsUntested: paramsUntested.sort(),
      status,
      casesExecuted: executed?.count ?? 0,
      categoriesTested: executed ? Array.from(executed.categories).sort() : [],
    });
  }

  const surfacesDiscovered = coverage.surfaces.length;
  const surfacesUntested = untestedSurfaces.length;
  const coveragePercent =
    surfacesDiscovered === 0
      ? 100
      : Math.round((surfacesTested / surfacesDiscovered) * 10000) / 100;

  return {
    routesDiscovered: routes.length,
    routesTested: routes.filter((r) => r.status === 'tested').length,
    routesPartial: routes.filter((r) => r.status === 'partial').length,
    routesUntested: routes.filter((r) => r.status === 'untested').length,
    surfacesDiscovered,
    surfacesTested,
    surfacesUntested,
    coveragePercent,
    routes,
    untestedSurfaces,
  };
}
