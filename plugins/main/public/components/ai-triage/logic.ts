/*
 * Wazuh app - AI Triage page: types and pure helpers (no React, no browser APIs), unit tested.
 */

export type AgentCounts = {
  active: number;
  disconnected: number;
  never_connected: number;
  pending: number;
  total: number;
};

export type Filters = {
  status: string;
  verdict: string;
  severity: string;
  search: string;
};

export type AiResult = {
  state?: string | null;
  verdict?: string | null;
  confidence?: number | null;
  summary?: string | null;
  reasoning?: string | null;
  key_evidence?: string[] | null;
  recommended_actions?: string[] | null;
  disagreement?: boolean | null;
  guardrails?: string[] | null;
  analyst?: { model: string; verdict: string; confidence: number } | null;
  judge?: {
    model: string;
    agrees: boolean;
    verdict: string;
    confidence: number;
    notes: string;
  } | null;
  attempts?: number | null;
  next_try?: string | null;
  error?: string | null;
  triaged_at?: string | null;
  tokens?: number | null;
  pseudonymized?: boolean | null;
};

export type Incident = {
  id: string;
  incident_id: string;
  status: string;
  agent: { id: string; name: string | null; ip: string | null };
  category: string;
  src_ip: string | null;
  first_seen: string;
  last_seen: string;
  alert_count: number;
  max_level: number;
  severity: string;
  summary: string;
  rules: Array<{ id: string; description: string; level: number; count: number }>;
  mitre: { ids: string[]; tactics: string[] };
  users: string[];
  alert_ids: string[];
  ai: AiResult | null;
};

export type ServiceState = {
  version: string | null;
  last_ok: string | null;
  last_run: string | null;
  last_error: string | null;
  age_seconds: number | null;
  open_incidents: number | null;
  alerts_read_total: number | null;
  llm_enabled: boolean | null;
  llm_usage: Record<string, { day: string; requests: number; tokens: number }> | null;
  llm_models: Record<
    string,
    { model: string; rpd: number; tpd: number; budget_fraction: number }
  > | null;
  llm_last_error: string | null;
};

export type IncidentsResponse = {
  total: number;
  incidents: Incident[];
  counts: {
    status: Record<string, number>;
    verdict: Record<string, number>;
    ai_state: Record<string, number>;
  };
  service: ServiceState | null;
};

export const SEVERITY_COLOR: Record<string, string> = {
  critical: '#BD271E',
  high: 'danger',
  medium: 'warning',
  low: 'subdued',
};

/** The service writes a heartbeat every poll (60 s); allow three missed cycles. */
export const STALE_SECONDS = 180;

export function incidentsQueryString(f: Filters, pageIndex: number, pageSize: number) {
  const p = new URLSearchParams();
  if (f.status) p.set('status', f.status);
  if (f.verdict) p.set('verdict', f.verdict);
  if (f.severity) p.set('severity', f.severity);
  if (f.search && f.search.trim()) p.set('search', f.search.trim().slice(0, 200));
  p.set('from', String(Math.min(pageIndex * pageSize, 10000 - pageSize)));
  p.set('size', String(pageSize));
  return p.toString();
}

export function formatTime(t?: string | null) {
  if (!t) return '-';
  const d = new Date(t);
  return isNaN(d.getTime()) ? String(t) : d.toLocaleString();
}

const VERDICT_LABEL: Record<string, [string, string]> = {
  true_positive: ['True positive', 'danger'],
  false_positive: ['False positive', 'default'],
  needs_review: ['Needs review', 'warning'],
};

/** Badge for the AI column: the verdict, or what the analysis is waiting for. */
export function verdictBadge(i: Pick<Incident, 'status' | 'ai'>): {
  label: string;
  color: string;
  tooltip?: string;
} {
  const ai = i.ai || {};
  if (ai.state === 'done' && ai.verdict && VERDICT_LABEL[ai.verdict]) {
    const [label, color] = VERDICT_LABEL[ai.verdict];
    return {
      label,
      color,
      tooltip: ai.disagreement
        ? 'The analyst and judge models disagreed; see the details.'
        : undefined,
    };
  }
  if (i.status === 'open') {
    return {
      label: 'Collecting',
      color: 'hollow',
      tooltip: 'Alerts are still arriving. The incident is analysed after 5 quiet minutes.',
    };
  }
  switch (ai.state) {
    case 'deferred':
      return {
        label: 'Waiting',
        color: 'hollow',
        tooltip: `Waiting for the model's rate limit (${ai.error || 'limit reached'}). Next try ${formatTime(
          ai.next_try,
        )}.`,
      };
    case 'error':
      return {
        label: 'Retrying',
        color: 'warning',
        tooltip: `Attempt ${ai.attempts || 1} failed: ${ai.error || 'unknown error'}. Next try ${formatTime(
          ai.next_try,
        )}.`,
      };
    case 'failed':
      return {
        label: 'Failed',
        color: 'danger',
        tooltip: `Analysis failed ${ai.attempts || ''} times: ${ai.error || 'unknown error'}.`,
      };
    case 'skipped':
      return { label: 'Skipped', color: 'default', tooltip: ai.error || 'Not analysed.' };
    default:
      return {
        label: 'Queued',
        color: 'hollow',
        tooltip: 'Ready and waiting for analysis (or AI verdicts are turned off).',
      };
  }
}

export function confidenceText(i: Pick<Incident, 'ai'>) {
  const c = i.ai && i.ai.state === 'done' ? i.ai.confidence : null;
  return typeof c === 'number' ? `${Math.round(c * 100)}%` : '-';
}

type Callout = {
  title: string;
  text?: string;
  color: 'primary' | 'success' | 'warning' | 'danger';
  icon: string;
};

/** What the page says about the service, and the models' usage today. */
export function serviceHealth(s: ServiceState | null) {
  const callouts: Callout[] = [];
  const usage: Array<{
    role: string;
    model: string;
    requests: number;
    rpd: number;
    tokens: number;
    tpd: number;
  }> = [];
  if (!s) {
    callouts.push({
      title: 'The AI triage service has not reported yet',
      text: 'Deploy it with the Jenkins job deploy-ai-triage. Incidents appear here once it runs.',
      color: 'warning',
      icon: 'help',
    });
    return { callouts, usage };
  }
  if (s.age_seconds === null || s.age_seconds > STALE_SECONDS) {
    callouts.push({
      title: 'The AI triage service is not running',
      text: `Last successful cycle: ${formatTime(s.last_ok)}.${
        s.last_error ? ` Last error: ${s.last_error}` : ''
      } Check it on the server: systemctl status wazuh-ai-triage`,
      color: 'danger',
      icon: 'alert',
    });
  } else if (s.last_error) {
    callouts.push({ title: 'The AI triage service reported an error', text: s.last_error, color: 'warning', icon: 'alert' });
  }
  if (!s.llm_enabled) {
    callouts.push({
      title: 'AI verdicts are turned off',
      text: 'Alerts are grouped into incidents, but no model is asked. Enable it in the deploy-ai-triage job.',
      color: 'primary',
      icon: 'iInCircle',
    });
  } else if (s.llm_last_error) {
    callouts.push({ title: 'The last AI analysis failed', text: s.llm_last_error, color: 'warning', icon: 'alert' });
  }
  const today = new Date().toISOString().slice(0, 10);
  for (const [role, m] of Object.entries(s.llm_models || {})) {
    const u = (s.llm_usage || {})[m.model];
    const fresh = u && u.day === today;
    usage.push({
      role,
      model: m.model,
      requests: fresh ? u.requests : 0,
      rpd: Math.floor(m.rpd * m.budget_fraction),
      tokens: fresh ? u.tokens : 0,
      tpd: Math.floor(m.tpd * m.budget_fraction),
    });
  }
  return { callouts, usage };
}

export function mitreText(m?: { ids?: string[]; tactics?: string[] } | null) {
  const ids = (m && m.ids) || [];
  const tactics = (m && m.tactics) || [];
  if (!ids.length && !tactics.length) return '-';
  return ids.join(', ') + (tactics.length ? ` (${tactics.join(', ')})` : '');
}
