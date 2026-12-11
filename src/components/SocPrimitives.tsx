import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Info,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { Severity } from '../types/soc';

export const SEVERITY_META: Record<
  Severity,
  { label: string; colorClass: string; hex: string }
> = {
  critical: { label: 'Critical', colorClass: 'text-[#FF405A]', hex: '#FF405A' },
  high: { label: 'High', colorClass: 'text-[#FFA940]', hex: '#FFA940' },
  medium: { label: 'Medium', colorClass: 'text-[#2589FF]', hex: '#2589FF' },
  low: { label: 'Low', colorClass: 'text-[#20D69A]', hex: '#20D69A' },
  informational: { label: 'Info', colorClass: 'text-[#8995A7]', hex: '#8995A7' },
};

/**
 * Unboxed semantic severity indicator (icon + text, zero-pill discipline).
 */
export const SeverityIndicator: React.FC<{ severity: Severity }> = ({ severity }) => {
  const meta = SEVERITY_META[severity];
  const Icon =
    severity === 'critical'
      ? AlertOctagon
      : severity === 'high'
        ? ShieldAlert
        : severity === 'medium'
          ? AlertTriangle
          : severity === 'low'
            ? CheckCircle2
            : Info;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${meta.colorClass}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
};

export const StatusLabel: React.FC<{ status: string }> = ({ status }) => {
  const normalized = status.toLowerCase();
  let color = 'text-[#8995A7]';
  if (
    ['active', 'healthy', 'connected', 'resolved', 'patched', 'mitigated', 'completed', 'approved'].includes(
      normalized,
    )
  ) {
    color = 'text-[#20D69A]';
  } else if (['critical', 'error', 'offline', 'failed', 'rejected', 'escalated'].includes(normalized)) {
    color = 'text-[#FF405A]';
  } else if (
    ['pending', 'pending_approval', 'degraded', 'investigating', 'in_progress', 'open', 'new'].includes(
      normalized,
    )
  ) {
    color = 'text-[#FFA940]';
  } else if (['acknowledged', 'contained', 'pending_review'].includes(normalized)) {
    color = 'text-[#2589FF]';
  }

  return (
    <span className={`text-xs font-medium capitalize whitespace-nowrap ${color}`}>
      {status.replace(/_/g, ' ')}
    </span>
  );
};

export const PageHeader: React.FC<{
  title: string;
  subtitle: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between pb-5 border-b border-[#202A38]">
    <div className="space-y-1 min-w-0">
      <h1 className="text-xl sm:text-2xl font-semibold text-[#F4F7FB] tracking-tight">
        {title}
      </h1>
      <p className="text-sm text-[#8995A7]">{subtitle}</p>
    </div>
    {actions && <div className="flex items-center gap-2.5 flex-wrap shrink-0">{actions}</div>}
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="bg-[#101722] border border-[#202A38] rounded-lg p-8 text-center space-y-3">
    <h3 className="text-base font-semibold text-[#F4F7FB]">{title}</h3>
    <p className="text-sm text-[#8995A7] max-w-md mx-auto leading-relaxed">{description}</p>
    {action && <div className="pt-2">{action}</div>}
  </div>
);

export const TableSkeleton: React.FC<{ rows?: number }> = ({ rows = 5 }) => (
  <div className="bg-[#101722] border border-[#202A38] rounded-lg divide-y divide-[#202A38] animate-pulse">
    {Array.from({ length: rows }).map((_, idx) => (
      <div key={idx} className="h-11 px-4 flex items-center gap-4">
        <div className="h-3 w-24 bg-[#151D29] rounded" />
        <div className="h-3 flex-1 bg-[#151D29] rounded" />
        <div className="h-3 w-20 bg-[#151D29] rounded" />
      </div>
    ))}
  </div>
);

export const ModalDialog: React.FC<{
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  maxWidthClass?: string;
}> = ({ open, title, onClose, children, maxWidthClass = 'max-w-xl' }) => {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-xs p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className={`w-full ${maxWidthClass} bg-[#101722] border border-[#202A38] rounded-lg shadow-2xl max-h-[90vh] flex flex-col`}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-[#202A38]">
          <h2 className="text-base font-semibold text-[#F4F7FB]">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label={`Close ${title}`}
            className="p-1.5 rounded text-[#8995A7] hover:text-[#F4F7FB] hover:bg-[#151D29] transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
};

export const ConfirmDialog: React.FC<{
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}> = ({ open, title, description, confirmLabel, danger, onCancel, onConfirm }) => (
  <ModalDialog open={open} title={title} onClose={onCancel} maxWidthClass="max-w-md">
    <div className="space-y-5">
      <p className="text-sm text-[#8995A7] leading-relaxed">{description}</p>
      <div className="flex items-center justify-end gap-3">
        <button
          type="button"
          onClick={onCancel}
          className="px-4 py-2 text-sm font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2F3E54] transition-colors"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={onConfirm}
          className={`px-4 py-2 text-sm font-medium rounded-md text-[#F4F7FB] transition-colors ${
            danger ? 'bg-[#FF405A] hover:bg-[#E0334B]' : 'bg-[#2589FF] hover:bg-[#1B76E3]'
          }`}
        >
          {confirmLabel}
        </button>
      </div>
    </div>
  </ModalDialog>
);

export function formatTimeAgo(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
  if (Number.isNaN(diffSec)) return iso;
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
