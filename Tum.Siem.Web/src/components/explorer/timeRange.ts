// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

/** Selectable look-back windows; the default keeps searches bounded (columnar stores prune by time). */
export const TIME_RANGES = [
  { key: '15m', minutes: 15, th: '15 นาที', en: '15 min' },
  { key: '1h', minutes: 60, th: '1 ชั่วโมง', en: '1 hour' },
  { key: '24h', minutes: 24 * 60, th: '24 ชั่วโมง', en: '24 hours' },
  { key: '7d', minutes: 7 * 24 * 60, th: '7 วัน', en: '7 days' },
  { key: '30d', minutes: 30 * 24 * 60, th: '30 วัน', en: '30 days' },
] as const;

export type TimeRangeKey = (typeof TIME_RANGES)[number]['key'];
export const DEFAULT_TIME_RANGE: TimeRangeKey = '24h';
export const TIME_RANGE_STORAGE_KEY = 'tum.logExplorer.timeRange';

export function loadTimeRange(): TimeRangeKey {
  try {
    const saved = localStorage.getItem(TIME_RANGE_STORAGE_KEY);
    return TIME_RANGES.some((r) => r.key === saved) ? (saved as TimeRangeKey) : DEFAULT_TIME_RANGE;
  } catch {
    return DEFAULT_TIME_RANGE;
  }
}

/** ISO start of the window ending now. */
export function fromUtcFor(range: TimeRangeKey, now: Date = new Date()): string {
  const minutes = TIME_RANGES.find((r) => r.key === range)?.minutes ?? 24 * 60;
  return new Date(now.getTime() - minutes * 60_000).toISOString();
}
