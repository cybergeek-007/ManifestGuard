import { useState } from 'react';
import { downloadReport } from '../api';

interface ReportExportProps {
  scanId: string;
}

const FORMATS = [
  { key: 'pdf' as const, label: 'PDF', tooltip: 'Download detailed PDF report' },
  { key: 'csv' as const, label: 'CSV', tooltip: 'Download data as spreadsheet' },
  { key: 'json' as const, label: 'JSON', tooltip: 'Download raw JSON data' },
  { key: 'html' as const, label: 'HTML', tooltip: 'Download standalone HTML report' },
];

export default function ReportExport({ scanId }: ReportExportProps) {
  const [format, setFormat] = useState<string | null>(null);
  const [error, setError] = useState('');

  async function save(selected: typeof FORMATS[number]['key']) {
    setFormat(selected);
    setError('');
    try {
      const blob = await downloadReport(scanId, selected);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${scanId}.${selected}`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 30000);
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Could not download the report.');
    } finally {
      setFormat(null);
    }
  }

  return (
    <div className="report-actions">
      {FORMATS.map(fmt => (
        <button
          key={fmt.key}
          className="report-btn"
          type="button"
          onClick={() => void save(fmt.key)}
          disabled={format !== null}
          title={fmt.tooltip}
          aria-label={fmt.tooltip}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
            <polyline points="7 10 12 15 17 10" />
            <line x1="12" y1="15" x2="12" y2="3" />
          </svg>
          {format === fmt.key ? 'Downloading…' : fmt.label}
        </button>
      ))}
      {error && <p className="error-banner" role="alert">{error}</p>}
    </div>
  );
}
