/*
 * Wazuh app - AI Triage routes (lab feature)
 *
 * Read-only access to what the AI triage service (repo wazuh-ai-triage) writes:
 *   ai-triage-incidents  incidents (grouped alerts) with their AI verdict
 *   ai-triage-state      the service heartbeat, model usage and last errors
 * Queries run as the logged-in user (asCurrentUser), so the indexer's own permissions apply.
 */
import { IRouter } from 'opensearch_dashboards/server';
import { schema } from '@osd/config-schema';

export const AI_TRIAGE_INCIDENTS_INDEX = 'ai-triage-incidents';
export const AI_TRIAGE_STATE_INDEX = 'ai-triage-state';

const STATUSES = ['open', 'ready'] as const;
const VERDICTS = [
  'true_positive',
  'false_positive',
  'needs_review',
  'pending',
] as const;
const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;

const literals = (values: readonly string[]) =>
  schema.oneOf(values.map(v => schema.literal(v)) as any);

export const incidentsQuerySchema = schema.object({
  status: schema.maybe(literals(STATUSES)),
  verdict: schema.maybe(literals(VERDICTS)),
  severity: schema.maybe(literals(SEVERITIES)),
  search: schema.maybe(schema.string({ maxLength: 200 })),
  from: schema.number({ min: 0, max: 10000, defaultValue: 0 }),
  size: schema.number({ min: 1, max: 100, defaultValue: 20 }),
});

export interface IncidentsQuery {
  status?: string;
  verdict?: string;
  severity?: string;
  search?: string;
  from: number;
  size: number;
}

// Only what the page shows; recent_ids and other internals of the state document stay on the server
const STATE_FIELDS = [
  'version',
  'last_ok',
  'last_run',
  'last_error',
  'checkpoint',
  'open_incidents',
  'alerts_read_total',
  'alerts_triaged_total',
  'llm_enabled',
  'llm_usage',
  'llm_models',
  'llm_last_error',
  'ai_analysed_total',
  'ai_deferred_total',
  'ai_errors_total',
];

/** The search body for the incidents list. Pure, so it can be tested without a server. */
export function buildIncidentsSearch(q: IncidentsQuery) {
  const filter: any[] = [];
  const mustNot: any[] = [];
  if (q.status) {
    filter.push({ term: { status: q.status } });
  }
  if (q.severity) {
    filter.push({ term: { severity: q.severity } });
  }
  if (q.verdict === 'pending') {
    // no verdict yet: open, waiting, deferred, error ...
    mustNot.push({ term: { 'ai.state': 'done' } });
  } else if (q.verdict) {
    filter.push({ term: { 'ai.state': 'done' } });
    filter.push({ term: { 'ai.verdict': q.verdict } });
  }
  const must: any[] = [];
  if (q.search && q.search.trim()) {
    must.push({
      simple_query_string: {
        query: q.search.trim(),
        fields: [
          'summary',
          'incident_id',
          'agent.name',
          'src_ip',
          'category',
          'users',
          'rules.id',
          'mitre.ids',
        ],
        default_operator: 'and',
        lenient: true,
      },
    });
  }
  return {
    from: q.from,
    size: q.size,
    track_total_hits: true,
    sort: [{ last_seen: { order: 'desc' } }],
    _source: { excludes: ['ai.pending_analyst'] },
    query: { bool: { filter, must, must_not: mustNot } },
    aggs: {
      status: { terms: { field: 'status', size: 5 } },
      verdict: {
        filter: { term: { 'ai.state': 'done' } },
        aggs: { v: { terms: { field: 'ai.verdict', size: 5 } } },
      },
      ai_state: { terms: { field: 'ai.state', size: 10, missing: 'pending' } },
    },
  };
}

const buckets = (agg: any): Record<string, number> =>
  Object.fromEntries(
    ((agg && agg.buckets) || []).map((b: any) => [String(b.key), b.doc_count]),
  );

/** Response body sent to the page. Pure. */
export function shapeResponse(searchBody: any, stateSource: any, now: number) {
  const hits = (searchBody && searchBody.hits) || {};
  const total =
    typeof hits.total === 'number' ? hits.total : (hits.total || {}).value || 0;
  const aggs = (searchBody && searchBody.aggregations) || {};
  let service: any = null;
  if (stateSource) {
    service = Object.fromEntries(
      STATE_FIELDS.map(f => [f, stateSource[f] === undefined ? null : stateSource[f]]),
    ) as any;
    const lastOk = stateSource.last_ok ? Date.parse(stateSource.last_ok) : NaN;
    service.age_seconds = isNaN(lastOk)
      ? null
      : Math.max(0, Math.round((now - lastOk) / 1000));
  }
  return {
    total,
    incidents: (hits.hits || []).map((h: any) => ({ id: h._id, ...h._source })),
    counts: {
      status: buckets(aggs.status),
      verdict: buckets(aggs.verdict && aggs.verdict.v),
      ai_state: buckets(aggs.ai_state),
    },
    service,
  };
}

const isMissingIndex = (error: any) =>
  error?.meta?.statusCode === 404 ||
  error?.body?.error?.type === 'index_not_found_exception';

export function AiTriageRoutes(router: IRouter) {
  router.get(
    {
      path: '/ai-triage/incidents',
      validate: { query: incidentsQuerySchema },
    },
    async (context, request, response) => {
      const client = context.core.opensearch.client.asCurrentUser;
      try {
        const [search, state] = await Promise.all([
          client
            .search({
              index: AI_TRIAGE_INCIDENTS_INDEX,
              ignore_unavailable: true,
              body: buildIncidentsSearch(request.query as IncidentsQuery),
            })
            .then(r => r.body),
          client
            .get({
              index: AI_TRIAGE_STATE_INDEX,
              id: 'service',
              _source_includes: STATE_FIELDS.join(','),
            } as any)
            .then(r => (r.body as any)._source)
            .catch(error => {
              if (isMissingIndex(error) || error?.body?.found === false) {
                return null; // the service has not run yet
              }
              throw error;
            }),
        ]);
        return response.ok({ body: shapeResponse(search, state, Date.now()) });
      } catch (error: any) {
        const status = error?.meta?.statusCode;
        const reason =
          error?.body?.error?.reason || error?.message || String(error);
        context.wazuh?.logger?.error?.(`AI triage: ${reason}`);
        if (status === 401 || status === 403) {
          return response.customError({
            statusCode: 403,
            body: {
              message: `Your user may not read the AI triage indices (${AI_TRIAGE_INCIDENTS_INDEX}, ${AI_TRIAGE_STATE_INDEX}): ${reason}`,
            },
          });
        }
        return response.customError({
          statusCode: 500,
          body: { message: `Could not read AI triage data: ${reason}` },
        });
      }
    },
  );
}
