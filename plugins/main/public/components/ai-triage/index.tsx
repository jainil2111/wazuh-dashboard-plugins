/*
 * Wazuh app - AI Triage page (lab feature)
 *
 * Incidents (groups of related alerts) made by the AI triage service (repo wazuh-ai-triage), each with an
 * advisory AI verdict: true positive, false positive or needs review, a confidence and the reasoning.
 * Data comes from the plugin route GET /ai-triage/incidents (server/routes/ai-triage.ts).
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiBasicTable,
  EuiBasicTableColumn,
  EuiButtonEmpty,
  EuiCallOut,
  EuiCode,
  EuiCopy,
  EuiDescriptionList,
  EuiFieldSearch,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutHeader,
  EuiHealth,
  EuiHorizontalRule,
  EuiPage,
  EuiPageBody,
  EuiPanel,
  EuiSelect,
  EuiSpacer,
  EuiStat,
  EuiText,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import { compose } from 'redux';
import { aiTriage } from '../../utils/applications';
import {
  withErrorBoundary,
  withGlobalBreadcrumb,
  withRouteResolvers,
} from '../common/hocs';
import {
  enableMenu,
  ip,
  nestedResolve,
  savedSearch,
} from '../../services/resolves';
import { WzRequest } from '../../react-services';
import {
  confidenceText,
  formatTime,
  incidentsQueryString,
  mitreText,
  serviceHealth,
  SEVERITY_COLOR,
  verdictBadge,
  AgentCounts,
  Filters,
  Incident,
  IncidentsResponse,
} from './logic';

const REFRESH_MS = 30000;
const PAGE_SIZE = 20;

const useAgentCounts = () => {
  const [counts, setCounts] = useState<AgentCounts | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    WzRequest.apiReq('GET', '/agents/summary/status', {})
      .then(response => {
        if (cancelled) {
          return;
        }
        // Same field the Wazuh overview page reads; not declared on IApiResponse, hence the cast
        const connection = (
          response?.data?.data as { connection?: AgentCounts } | undefined
        )?.connection;
        if (connection) {
          setCounts(connection);
        } else {
          setError('Unexpected response from the Wazuh API (no agent counts).');
        }
      })
      .catch(err => {
        if (!cancelled) {
          setError(err?.message || String(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return { counts, error };
};

const useIncidents = (filters: Filters, pageIndex: number) => {
  const [data, setData] = useState<IncidentsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const latest = useRef(0);

  const load = useCallback(() => {
    const call = ++latest.current;
    setLoading(true);
    WzRequest.genericReq(
      'GET',
      `/ai-triage/incidents?${incidentsQueryString(filters, pageIndex, PAGE_SIZE)}`,
      null,
      // an error here must not send the user to the health check page
      { shouldRetry: false, checkCurrentApiIsUp: false },
    )
      .then((response: any) => {
        if (call === latest.current) {
          setData(response?.data as IncidentsResponse);
          setError(null);
        }
      })
      .catch((err: any) => {
        if (call === latest.current) {
          setError(err?.message || String(err));
        }
      })
      .finally(() => {
        if (call === latest.current) {
          setLoading(false);
        }
      });
  }, [filters, pageIndex]);

  useEffect(() => {
    load();
    const timer = setInterval(load, REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  return { data, error, loading, reload: load };
};

const VerdictBadge = ({ incident }: { incident: Incident }) => {
  const b = verdictBadge(incident);
  const badge = <EuiBadge color={b.color}>{b.label}</EuiBadge>;
  return b.tooltip ? <EuiToolTip content={b.tooltip}>{badge}</EuiToolTip> : badge;
};

const ServiceStatus = ({ data }: { data: IncidentsResponse | null }) => {
  if (!data) {
    return null;
  }
  const h = serviceHealth(data.service);
  return (
    <>
      {h.callouts.map(c => (
        <React.Fragment key={c.title}>
          <EuiCallOut title={c.title} color={c.color} iconType={c.icon} size='s'>
            {c.text && <p>{c.text}</p>}
          </EuiCallOut>
          <EuiSpacer size='s' />
        </React.Fragment>
      ))}
      {h.usage.length > 0 && (
        <EuiText size='xs' color='subdued'>
          <p>
            {h.usage.map(u => (
              <span key={u.role} style={{ marginRight: 24 }}>
                <strong>{u.role}</strong> {u.model}: {u.requests}/{u.rpd} requests,{' '}
                {u.tokens}/{u.tpd} tokens today (UTC)
              </span>
            ))}
          </p>
        </EuiText>
      )}
      <EuiSpacer size='m' />
    </>
  );
};

const list = (items?: string[] | null) =>
  items && items.length ? (
    <ul>
      {items.map((x, i) => (
        <li key={i}>{x}</li>
      ))}
    </ul>
  ) : (
    '-'
  );

const IncidentFlyout = ({
  incident,
  onClose,
}: {
  incident: Incident;
  onClose: () => void;
}) => {
  const ai = incident.ai || ({} as any);
  const discoverQuery = `_id:(${(incident.alert_ids || []).join(' OR ')})`;
  return (
    <EuiFlyout onClose={onClose} size='m' ownFocus aria-labelledby='aiTriageFlyout'>
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size='s'>
          <h2 id='aiTriageFlyout'>{incident.summary}</h2>
        </EuiTitle>
        <EuiSpacer size='s' />
        <EuiFlexGroup gutterSize='s' alignItems='center' responsive={false}>
          <EuiFlexItem grow={false}>
            <EuiHealth color={SEVERITY_COLOR[incident.severity] || 'subdued'}>
              {incident.severity}
            </EuiHealth>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <VerdictBadge incident={incident} />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiText size='s'>{confidenceText(incident)}</EuiText>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <EuiTitle size='xs'>
          <h3>AI analysis</h3>
        </EuiTitle>
        <EuiSpacer size='s' />
        {ai.state === 'done' ? (
          <>
            <EuiText size='s'>
              <p>
                <strong>{ai.summary}</strong>
              </p>
              <p>{ai.reasoning}</p>
              <strong>Key evidence</strong>
              {list(ai.key_evidence)}
              <strong>Recommended actions</strong>
              {list(ai.recommended_actions)}
            </EuiText>
            {ai.guardrails && ai.guardrails.length > 0 && (
              <>
                <EuiSpacer size='s' />
                <EuiCallOut title='Guardrails changed the verdict' size='s' iconType='shield'>
                  {list(ai.guardrails)}
                </EuiCallOut>
              </>
            )}
            <EuiSpacer size='m' />
            <EuiDescriptionList
              compressed
              type='column'
              listItems={[
                {
                  title: 'Analyst',
                  description: `${ai.analyst?.model}: ${ai.analyst?.verdict} (${Math.round(
                    (ai.analyst?.confidence || 0) * 100,
                  )}%)`,
                },
                {
                  title: 'Judge',
                  description: `${ai.judge?.model}: ${ai.judge?.verdict} (${Math.round(
                    (ai.judge?.confidence || 0) * 100,
                  )}%), ${ai.judge?.agrees ? 'agrees' : 'disagrees'}`,
                },
                { title: 'Judge notes', description: ai.judge?.notes || '-' },
                { title: 'Analysed', description: formatTime(ai.triaged_at) },
                {
                  title: 'Privacy',
                  description: ai.pseudonymized
                    ? 'Names and addresses were replaced with placeholders before sending'
                    : 'Sent without pseudonymization',
                },
                { title: 'Tokens', description: String(ai.tokens ?? '-') },
              ]}
            />
          </>
        ) : (
          <EuiText size='s' color='subdued'>
            <p>{verdictBadge(incident).tooltip || 'No AI verdict yet.'}</p>
          </EuiText>
        )}
        <EuiSpacer size='s' />
        <EuiText size='xs' color='subdued'>
          <p>
            The AI verdict is advice. Nothing is changed, closed or deleted
            automatically.
          </p>
        </EuiText>

        <EuiHorizontalRule />
        <EuiTitle size='xs'>
          <h3>Incident</h3>
        </EuiTitle>
        <EuiSpacer size='s' />
        <EuiDescriptionList
          compressed
          type='column'
          listItems={[
            { title: 'Incident', description: incident.incident_id },
            { title: 'Status', description: incident.status },
            {
              title: 'Agent',
              description: `${incident.agent?.name || '-'} (${incident.agent?.id})${
                incident.agent?.ip ? ` ${incident.agent.ip}` : ''
              }`,
            },
            { title: 'Kind', description: incident.category },
            { title: 'Source IP', description: incident.src_ip || '-' },
            { title: 'Alerts', description: String(incident.alert_count) },
            { title: 'Highest level', description: String(incident.max_level) },
            { title: 'First seen', description: formatTime(incident.first_seen) },
            { title: 'Last seen', description: formatTime(incident.last_seen) },
            { title: 'MITRE', description: mitreText(incident.mitre) },
            { title: 'Users', description: (incident.users || []).join(', ') || '-' },
          ]}
        />
        <EuiSpacer size='m' />
        <EuiBasicTable
          items={incident.rules || []}
          columns={[
            { field: 'id', name: 'Rule', width: '80px' },
            { field: 'description', name: 'Description' },
            { field: 'level', name: 'Level', width: '70px' },
            { field: 'count', name: 'Alerts', width: '70px' },
          ]}
        />
        <EuiSpacer size='m' />
        <EuiText size='s'>
          <p>
            To see the raw alerts, search this in Discover (index pattern
            wazuh-alerts-*):
          </p>
        </EuiText>
        <EuiFlexGroup gutterSize='s' alignItems='center' responsive={false}>
          <EuiFlexItem>
            <EuiCode style={{ wordBreak: 'break-all' }}>
              {discoverQuery.length > 300
                ? discoverQuery.slice(0, 300) + ' ...'
                : discoverQuery}
            </EuiCode>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiCopy textToCopy={discoverQuery}>
              {copy => (
                <EuiButtonEmpty size='xs' iconType='copy' onClick={copy}>
                  Copy
                </EuiButtonEmpty>
              )}
            </EuiCopy>
          </EuiFlexItem>
        </EuiFlexGroup>
        {incident.alert_count > (incident.alert_ids || []).length && (
          <EuiText size='xs' color='subdued'>
            <p>
              The first {(incident.alert_ids || []).length} of{' '}
              {incident.alert_count} alerts are listed.
            </p>
          </EuiText>
        )}
      </EuiFlyoutBody>
    </EuiFlyout>
  );
};

const columns: Array<EuiBasicTableColumn<Incident>> = [
  {
    field: 'severity',
    name: 'Severity',
    width: '100px',
    render: (s: string) => (
      <EuiHealth color={SEVERITY_COLOR[s] || 'subdued'}>{s}</EuiHealth>
    ),
  },
  { field: 'summary', name: 'Summary', truncateText: true },
  {
    field: 'agent',
    name: 'Agent',
    width: '140px',
    render: (a: Incident['agent']) => a?.name || a?.id || '-',
  },
  { field: 'alert_count', name: 'Alerts', width: '70px' },
  {
    field: 'last_seen',
    name: 'Last seen',
    width: '170px',
    render: (t: string) => formatTime(t),
  },
  { field: 'status', name: 'Status', width: '80px' },
  {
    name: 'AI verdict',
    width: '140px',
    render: (i: Incident) => <VerdictBadge incident={i} />,
  },
  {
    name: 'Confidence',
    width: '95px',
    render: (i: Incident) => confidenceText(i),
  },
];

const select = (
  label: string,
  value: string,
  options: Array<[string, string]>,
  onChange: (v: string) => void,
) => (
  <EuiSelect
    compressed
    prepend={label}
    value={value}
    options={options.map(([v, text]) => ({ value: v, text }))}
    onChange={e => onChange(e.target.value)}
    aria-label={label}
  />
);

export const AiTriage = compose(
  withErrorBoundary,
  withRouteResolvers({ enableMenu, ip, nestedResolve, savedSearch }),
  withGlobalBreadcrumb([{ text: aiTriage.breadcrumbLabel }]),
)(() => {
  const { counts, error: agentsError } = useAgentCounts();
  const [filters, setFilters] = useState<Filters>({
    status: '',
    verdict: '',
    severity: '',
    search: '',
  });
  const [pageIndex, setPageIndex] = useState(0);
  const [selected, setSelected] = useState<Incident | null>(null);
  const { data, error, loading, reload } = useIncidents(filters, pageIndex);

  const setFilter = (k: keyof Filters) => (v: string) => {
    setPageIndex(0);
    setFilters(f => ({ ...f, [k]: v }));
  };

  const stat = (
    value: number | undefined | null,
    label: string,
    color?: string,
    isLoading?: boolean,
  ) => (
    <EuiFlexItem>
      <EuiPanel paddingSize='m'>
        <EuiStat
          title={value === undefined || value === null ? '-' : String(value)}
          description={label}
          titleColor={color}
          isLoading={isLoading}
        />
      </EuiPanel>
    </EuiFlexItem>
  );

  const c = data?.counts;
  return (
    <EuiPage paddingSize='m'>
      <EuiPageBody>
        <EuiFlexGroup alignItems='center' responsive={false}>
          <EuiFlexItem>
            <EuiTitle size='l'>
              <h1>AI Triage</h1>
            </EuiTitle>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonEmpty iconType='refresh' onClick={reload} isLoading={loading}>
              Refresh
            </EuiButtonEmpty>
          </EuiFlexItem>
        </EuiFlexGroup>
        <EuiText color='subdued' size='s'>
          <p>
            Related alerts are grouped into incidents. Each incident gets an AI
            verdict (true positive, false positive or needs review), a
            confidence and the reasoning. Verdicts are advice only.
          </p>
        </EuiText>
        <EuiSpacer size='m' />

        {error && (
          <>
            <EuiCallOut
              title='Could not load incidents'
              color='danger'
              iconType='alert'
              size='s'
            >
              <p>{error}</p>
            </EuiCallOut>
            <EuiSpacer size='s' />
          </>
        )}
        <ServiceStatus data={data} />

        {agentsError && (
          <>
            <EuiCallOut
              title='Could not read agent status from the Wazuh API'
              color='warning'
              iconType='alert'
              size='s'
            >
              <p>{agentsError}</p>
            </EuiCallOut>
            <EuiSpacer size='s' />
          </>
        )}

        <EuiFlexGroup>
          {stat(counts?.active, 'Active agents', 'success', !counts && !agentsError)}
          {stat(c?.status?.open ?? (data ? 0 : null), 'Open incidents', 'accent')}
          {stat(c?.verdict?.true_positive ?? (data ? 0 : null), 'True positives', 'danger')}
          {stat(c?.verdict?.needs_review ?? (data ? 0 : null), 'Need review', 'primary')}
          {stat(c?.verdict?.false_positive ?? (data ? 0 : null), 'False positives', 'subdued')}
        </EuiFlexGroup>
        <EuiSpacer size='l' />

        <EuiPanel paddingSize='m'>
          <EuiFlexGroup gutterSize='s' wrap>
            <EuiFlexItem grow={3} style={{ minWidth: 220 }}>
              <EuiFieldSearch
                compressed
                fullWidth
                placeholder='Search summary, agent, IP, user, rule id, MITRE id'
                defaultValue={filters.search}
                onSearch={setFilter('search')}
                incremental={false}
                aria-label='Search incidents'
              />
            </EuiFlexItem>
            <EuiFlexItem grow={1} style={{ minWidth: 170 }}>
              {select('Status', filters.status, [
                ['', 'All'],
                ['open', 'Open'],
                ['ready', 'Ready'],
              ], setFilter('status'))}
            </EuiFlexItem>
            <EuiFlexItem grow={1} style={{ minWidth: 220 }}>
              {select('Verdict', filters.verdict, [
                ['', 'All'],
                ['true_positive', 'True positive'],
                ['needs_review', 'Needs review'],
                ['false_positive', 'False positive'],
                ['pending', 'No verdict yet'],
              ], setFilter('verdict'))}
            </EuiFlexItem>
            <EuiFlexItem grow={1} style={{ minWidth: 180 }}>
              {select('Severity', filters.severity, [
                ['', 'All'],
                ['critical', 'Critical'],
                ['high', 'High'],
                ['medium', 'Medium'],
                ['low', 'Low'],
              ], setFilter('severity'))}
            </EuiFlexItem>
          </EuiFlexGroup>
          <EuiSpacer size='m' />
          <EuiBasicTable
            items={data?.incidents || []}
            columns={columns}
            loading={loading && !data}
            rowProps={(item: Incident) => ({
              onClick: () => setSelected(item),
              style: { cursor: 'pointer' },
            })}
            pagination={{
              pageIndex,
              pageSize: PAGE_SIZE,
              totalItemCount: Math.min(data?.total || 0, 10000),
              hidePerPageOptions: true,
            }}
            onChange={({ page }: any) => page && setPageIndex(page.index)}
            noItemsMessage={
              data?.service
                ? 'No incidents match. Incidents appear here once related alerts arrive.'
                : 'No incidents yet. The AI triage service has not reported yet.'
            }
          />
        </EuiPanel>
        {selected && (
          <IncidentFlyout incident={selected} onClose={() => setSelected(null)} />
        )}
      </EuiPageBody>
    </EuiPage>
  );
});
