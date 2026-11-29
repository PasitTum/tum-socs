// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

export interface NotificationState {
  isOpen: boolean;
  type: 'success' | 'error' | 'info';
  title: string;
  message: string;
}

interface CyberNotificationModalProps {
  notification: NotificationState;
  onClose: () => void;
}

export const CyberNotificationModal: React.FC<CyberNotificationModalProps> = ({
  notification,
  onClose,
}) => {
  if (!notification.isOpen) return null;

  const isError = notification.type === 'error';
  const isSuccess = notification.type === 'success';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75">
      <div
        role="alertdialog"
        aria-modal="true"
        className={`bg-[var(--bg-surface)] border rounded-[3px] w-full max-w-md overflow-hidden ${
          isError
            ? 'border-[var(--state-critical-border)]'
            : isSuccess
            ? 'border-[var(--state-verified-border)]'
            : 'border-[var(--border-strong)]'
        }`}
      >
        <div className="p-5">
          <div className="flex items-start justify-between gap-3 mb-3">
            <div className="flex items-center gap-2.5">
              {isError ? (
                <AlertCircle className="w-4 h-4 text-[var(--state-critical)] shrink-0" />
              ) : isSuccess ? (
                <CheckCircle2 className="w-4 h-4 text-[var(--state-verified)] shrink-0" />
              ) : (
                <Info className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
              )}
              <h4 className="text-sm font-semibold text-[var(--ink-primary)]">
                {notification.title}
              </h4>
            </div>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close notification"
              className="text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] p-0.5 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <p className="text-xs text-[var(--ink-secondary)] leading-relaxed mb-5">
            {notification.message}
          </p>

          <div className="flex justify-end">
            <button
              type="button"
              onClick={onClose}
              className={`px-3.5 py-1.5 rounded-[3px] text-xs font-semibold cursor-pointer transition-colors ${
                isError
                  ? 'bg-[var(--state-critical-tint)] hover:bg-[var(--state-critical)] hover:text-white text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                  : 'bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)]'
              }`}
            >
              Dismiss
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
