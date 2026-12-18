// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import { Component, ErrorInfo, ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error?.message || 'Unbekannter Darstellungsfehler in der Oberfläche.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[BT-Sanitizer Pro] UI-Render-Fehler:', error, info.componentStack);
  }

  handleReload = (): void => {
    window.location.reload();
  };

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#0B0F17] text-[#E6ECF5] flex items-center justify-center p-6">
          <div className="max-w-lg w-full rounded-lg border border-[#3A2229] bg-[#141A26] p-6 space-y-4">
            <div className="space-y-1">
              <h1 className="text-base font-semibold text-[#F87171]">
                BT-Sanitizer Pro — Oberfläche wurde abgefangen
              </h1>
              <p className="text-xs text-[#9AA8BF]">
                Ein unerwarteter Fehler beim Rendern wurde gestoppt, damit kein leeres Fenster entsteht.
              </p>
            </div>
            <pre className="text-xs font-mono bg-[#0B0F17] border border-[#243148] rounded p-3 text-[#FCA5A5] overflow-x-auto whitespace-pre-wrap break-words">
              {this.state.errorMessage}
            </pre>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={this.handleReload}
                className="px-3.5 py-1.5 text-xs font-semibold bg-[#2B7FFF] hover:bg-[#3A8BFF] text-white rounded-md transition-colors"
              >
                Oberfläche neu laden
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
