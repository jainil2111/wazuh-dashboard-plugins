/*
 * Wazuh app - AI Triage page (lab feature)
 *
 * Shows incidents (groups of related alerts) with the verdict and confidence produced by the
 * AI triage service. This first version is the page shell: live agent counts from the Wazuh API
 * prove the page is wired in, and the incidents table is ready for the triage service to fill.
 */
import React, { useEffect, useState } from 'react';
import {
  EuiBasicTable,
  EuiBasicTableColumn,
  EuiCallOut,
  EuiFlexGroup,
  EuiFlexItem,
  EuiPage,
  EuiPageBody,
  EuiPanel,
  EuiSpacer,
  EuiStat,
  EuiText,
  EuiTitle,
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

type AgentCounts = {
  active: number;
  disconnected: number;
  never_connected: number;
  pending: number;
  total: number;
};

type Incident = {
  id: string;
  title: string;
  agent: string;
  alerts: number;
  severity: string;
  verdict: string;
  confidence: number;
  status: string;
};

const incidentColumns: Array<EuiBasicTableColumn<Incident>> = [
  { field: 'id', name: 'Incident', width: '110px' },
  { field: 'title', name: 'Summary', truncateText: true },
  { field: 'agent', name: 'Agent', width: '140px' },
  { field: 'alerts', name: 'Alerts', width: '80px' },
  { field: 'severity', name: 'Severity', width: '100px' },
  { field: 'verdict', name: 'AI verdict', width: '140px' },
  {
    field: 'confidence',
    name: 'Confidence',
    width: '110px',
    render: (value: number) => `${Math.round(value * 100)}%`,
  },
  { field: 'status', name: 'Status', width: '110px' },
];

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

export const AiTriage = compose(
  withErrorBoundary,
  withRouteResolvers({ enableMenu, ip, nestedResolve, savedSearch }),
  withGlobalBreadcrumb([{ text: aiTriage.breadcrumbLabel }]),
)(() => {
  const { counts, error } = useAgentCounts();
  const incidents: Incident[] = []; // filled by the AI triage service (next step)

  const stat = (value: number | undefined, label: string, color?: string) => (
    <EuiFlexItem>
      <EuiPanel paddingSize='m'>
        <EuiStat
          title={counts ? String(value ?? 0) : '-'}
          description={label}
          titleColor={color}
          isLoading={!counts && !error}
        />
      </EuiPanel>
    </EuiFlexItem>
  );

  return (
    <EuiPage paddingSize='m'>
      <EuiPageBody>
        <EuiTitle size='l'>
          <h1>AI Triage</h1>
        </EuiTitle>
        <EuiText color='subdued' size='s'>
          <p>
            Related alerts are grouped into incidents, and each incident gets an
            AI verdict (true or false positive), a confidence score and the
            reasoning behind it.
          </p>
        </EuiText>
        <EuiSpacer size='l' />

        <EuiCallOut
          title='The AI triage service is not connected yet'
          iconType='iInCircle'
          size='s'
        >
          <p>
            This page is ready for it: once the service is running, incidents
            and verdicts appear in the table below.
          </p>
        </EuiCallOut>
        <EuiSpacer size='l' />

        {error && (
          <>
            <EuiCallOut
              title='Could not read agent status from the Wazuh API'
              color='danger'
              iconType='alert'
              size='s'
            >
              <p>{error}</p>
            </EuiCallOut>
            <EuiSpacer size='m' />
          </>
        )}

        <EuiFlexGroup>
          {stat(counts?.active, 'Active agents', 'success')}
          {stat(counts?.disconnected, 'Disconnected agents', 'danger')}
          {stat(counts?.never_connected, 'Never connected')}
          {stat(0, 'Open incidents', 'accent')}
        </EuiFlexGroup>
        <EuiSpacer size='l' />

        <EuiPanel paddingSize='m'>
          <EuiTitle size='s'>
            <h2>Incidents</h2>
          </EuiTitle>
          <EuiSpacer size='m' />
          <EuiBasicTable
            items={incidents}
            columns={incidentColumns}
            noItemsMessage='No incidents yet. The AI triage service will fill this table.'
          />
        </EuiPanel>
      </EuiPageBody>
    </EuiPage>
  );
});
