import type { ScanRecord, ExtensionFinding } from '../types';
import DonutChart from './DonutChart';

interface ScanSummaryProps {
  scan: ScanRecord;
  extensions: ExtensionFinding[];
}

export default function ScanSummary({ scan, extensions }: ScanSummaryProps) {
  const dist = scan.summary.verdictDistribution;
  const total = scan.summary.totalExtensions;
  const highRisk = (dist.known_malicious ?? 0) + (dist.suspicious ?? 0) + (dist.moderate_risk ?? 0);
  const inconclusive = dist.unknown ?? 0;

  const ratings = extensions.flatMap(extension =>
    extension.reputationScore != null && extension.reputationScore >= 0 ? [extension.reputationScore] : [],
  );
  const avgReputation = ratings.length
    ? Math.round(ratings.reduce((sum, score) => sum + score, 0) / ratings.length)
    : '—';

  const donutData = [
    { label: 'Trusted', value: dist.trusted ?? 0, color: '#10b981' },
    { label: 'Low Concern', value: dist.low_concern ?? 0, color: '#3b82f6' },
    { label: 'Moderate', value: dist.moderate_risk ?? 0, color: '#f59e0b' },
    { label: 'Suspicious', value: dist.suspicious ?? 0, color: '#f97316' },
    { label: 'Malicious', value: dist.known_malicious ?? 0, color: '#ef4444' },
    { label: 'Inconclusive', value: inconclusive, color: '#8693a5' },
  ];

  return (
    <div className="scan-summary" aria-label="Scan summary statistics">
      <div className="summary-stat">
        <div className="summary-stat-label">Total Scanned</div>
        <div className="summary-stat-value">{total}</div>
      </div>
      <div className="summary-stat">
        <div className="summary-stat-label">Elevated findings</div>
        <div className={`summary-stat-value ${highRisk > 0 ? 'risk' : 'safe'}`}>{highRisk}</div>
      </div>
      <div className="summary-stat">
        <div className="summary-stat-label">Inconclusive</div>
        <div className="summary-stat-value">{inconclusive}</div>
      </div>
      <div className="summary-stat">
        <div className="summary-stat-label">Avg Reputation</div>
        <div className="summary-stat-value">{avgReputation}</div>
      </div>
      <div className="summary-stat" style={{ gridColumn: 'span 2' }}>
        <div className="summary-stat-label">Verdict Distribution</div>
        <DonutChart data={donutData} />
      </div>
    </div>
  );
}
