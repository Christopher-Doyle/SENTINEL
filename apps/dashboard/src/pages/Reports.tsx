import { Download, Eye, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { useToast } from '../components/Toast';
import { EmptyState, ErrorState, LoadingBlock, PageHeader, Panel, SeverityBadge, StatusBadge } from '../components/ui';
import { useApi } from '../hooks/useApi';

export default function ReportsPage() {
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const incidents = useApi((signal) => api.incidents({ sort: 'recent', limit: 100 }, signal), []);
  const selected = params.get('incident') ?? '';
  const [format, setFormat] = useState<'md' | 'json'>('md');
  const [mask, setMask] = useState(true);
  const [preview, setPreview] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const incident = incidents.data?.items.find((i) => i.id === selected);

  const fetchReport = async () => {
    if (!selected) return null;
    setBusy(true);
    try {
      return await api.report(selected, format, mask);
    } catch (err) {
      toast.apiError(err, 'Could not generate the report.');
      return null;
    } finally {
      setBusy(false);
    }
  };

  const showPreview = async () => {
    const text = await fetchReport();
    if (text !== null) setPreview(text);
  };

  const download = async () => {
    const text = await fetchReport();
    if (text === null) return;
    const blob = new Blob([text], { type: format === 'json' ? 'application/json' : 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-incident-${selected.slice(0, 8)}${mask ? '-masked' : ''}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast.success('Report downloaded. The export was recorded in the audit log.');
  };

  return (
    <div className="page">
      <PageHeader
        title="Reports"
        sub="Export an incident as Markdown for a write-up or JSON for other tools. Identifiers are masked by default."
      />
      <ErrorState error={incidents.error} onRetry={incidents.reload} />
      {incidents.loading && !incidents.data && <LoadingBlock rows={4} />}
      {incidents.data && incidents.data.items.length === 0 && (
        <Panel>
          <EmptyState title="No incidents to report on">
            Reports are generated from incidents. Run the demo replay from <Link to="/data">Data sources</Link> first.
          </EmptyState>
        </Panel>
      )}
      {incidents.data && incidents.data.items.length > 0 && (
        <div className="grid grid-list-detail">
          <Panel title="Export options">
            <div className="stack">
              <div className="field">
                <label className="label" htmlFor="rep-incident">
                  Incident
                </label>
                <select
                  id="rep-incident"
                  className="select"
                  value={selected}
                  onChange={(e) => {
                    setPreview(null);
                    setParams(e.target.value ? { incident: e.target.value } : {}, { replace: true });
                  }}
                >
                  <option value="">Choose an incident</option>
                  {incidents.data.items.map((i) => (
                    <option key={i.id} value={i.id}>
                      [{i.severity}] {i.title}
                    </option>
                  ))}
                </select>
              </div>
              {incident && (
                <div className="row">
                  <SeverityBadge severity={incident.severity} />
                  <StatusBadge status={incident.status} />
                  <Link to={`/incidents/${incident.id}`}>Open incident</Link>
                </div>
              )}
              <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
                <legend className="label" style={{ marginBottom: 6 }}>
                  Format
                </legend>
                <div className="segmented" role="group" aria-label="Report format">
                  <button aria-pressed={format === 'md'} onClick={() => (setFormat('md'), setPreview(null))}>
                    Markdown
                  </button>
                  <button aria-pressed={format === 'json'} onClick={() => (setFormat('json'), setPreview(null))}>
                    JSON
                  </button>
                </div>
              </fieldset>
              <label className="check">
                <input
                  type="checkbox"
                  checked={mask}
                  onChange={(e) => {
                    setMask(e.target.checked);
                    setPreview(null);
                  }}
                />
                <span>
                  Mask identifiers
                  <span className="help" style={{ display: 'block' }}>
                    Replaces user names, hosts and IP addresses with stable pseudonyms so the report can be shared.
                  </span>
                </span>
              </label>
              {!mask && (
                <div className="banner" data-tone="warn">
                  <div className="banner-body">
                    Unmasked reports contain identifiers from the evidence. Share them only with people who may see
                    that data.
                  </div>
                </div>
              )}
              <div className="row">
                <button className="btn" onClick={showPreview} disabled={!selected || busy}>
                  <Eye size={15} aria-hidden /> Preview
                </button>
                <button className="btn btn-primary" onClick={download} disabled={!selected || busy}>
                  <Download size={15} aria-hidden /> Download
                </button>
              </div>
            </div>
          </Panel>
          <Panel title="Preview" hint={preview ? `${format === 'md' ? 'Markdown' : 'JSON'}, shown as plain text` : undefined}>
            {preview === null ? (
              <EmptyState icon={<ShieldCheck size={28} aria-hidden />} title="Nothing previewed yet">
                Choose an incident and select Preview to see exactly what will be exported.
              </EmptyState>
            ) : (
              <pre className="code" style={{ maxHeight: 640 }} tabIndex={0} aria-label="Report preview">
                {preview}
              </pre>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
