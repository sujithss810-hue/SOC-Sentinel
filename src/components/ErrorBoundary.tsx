import React from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || 'An unexpected interface error occurred.' };
  }

  componentDidCatch(error: Error): void {
    console.error('SOC Sentinel ErrorBoundary caught:', error);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#050505] text-[#F4F7FB] flex items-center justify-center p-6">
          <div className="max-w-lg w-full bg-[#101722] border border-[#202A38] rounded-lg p-6 space-y-4">
            <div className="flex items-center gap-3 text-[#FF405A]">
              <ShieldAlert className="w-5 h-5 shrink-0" />
              <h1 className="text-lg font-semibold">SOC Sentinel Interface Recovery</h1>
            </div>
            <p className="text-sm text-[#8995A7] leading-relaxed">
              A runtime exception interrupted the current view. Your backend session and persisted records remain intact.
            </p>
            <div className="bg-[#080C12] border border-[#202A38] rounded p-3 text-xs font-mono text-[#8995A7] break-words">
              {this.state.message}
            </div>
            <button
              type="button"
              onClick={() => {
                this.setState({ hasError: false, message: '' });
                window.location.href = '/';
              }}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-md bg-[#2589FF] text-[#F4F7FB] hover:bg-[#1B76E3] transition-colors"
            >
              <RotateCcw className="w-4 h-4" />
              Return to Overview
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
