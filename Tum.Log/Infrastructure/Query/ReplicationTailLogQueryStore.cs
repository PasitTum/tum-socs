// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>
    /// Read-your-writes for a columnar store that is filled asynchronously from the WORM ledger: an event is
    /// acknowledged once it is sealed, but reaches the columnar store a moment later. This store runs the query in
    /// the columnar store, evaluates it over the newest ledger entries too, asks the columnar store which of those
    /// matches it already holds, and adds the ones it does not (not yet replicated) to the result.
    /// <para>
    /// The first page gets the missing entries merged in timestamp order; later pages keep the columnar page and only
    /// the total includes them. Only the newest <see cref="TailSize"/> ledger entries are checked: replication lag is
    /// normally a second or two, so that covers it.
    /// </para>
    /// </summary>
    public sealed class ReplicationTailLogQueryStore : ILogQueryStore
    {
        /// <summary>Newest ledger entries checked for not-yet-replicated matches.</summary>
        public const int TailSize = 200;

        private readonly ILogQueryStore _columnar;
        private readonly ITamperProofLogStorage _ledger;
        private readonly IEventQueryEngine _engine;

        public ReplicationTailLogQueryStore(ILogQueryStore columnar, ITamperProofLogStorage ledger, IEventQueryEngine engine)
        {
            _columnar = columnar ?? throw new ArgumentNullException(nameof(columnar));
            _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
            _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        }

        /// <inheritdoc />
        public async Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            if (request == null) throw new ArgumentNullException(nameof(request));

            var result = await _columnar.QueryAsync(request, cancellationToken).ConfigureAwait(false);

            var tail = await _ledger.GetRecentEntriesAsync(TailSize, cancellationToken).ConfigureAwait(false);
            var tailMatches = _engine.ExecuteQuery(tail, new EventQueryRequest
            {
                Query = request.Query,
                FromUtc = request.FromUtc,
                ToUtc = request.ToUtc,
                Category = request.Category,
                Limit = TailSize,
                Offset = 0
            }).Items;

            var onPage = new HashSet<string>(result.Items.Select(e => e.LogId), StringComparer.Ordinal);
            var candidates = tailMatches.Where(e => !string.IsNullOrEmpty(e.LogId) && !onPage.Contains(e.LogId)).ToList();
            if (candidates.Count == 0)
            {
                return result;
            }

            // Which of them does the columnar store already hold (on another page)? Ask by id, within the candidates' own
            // time span (a few seconds of the tail, ±1 ms for millisecond rounding) rather than the whole request range:
            // ClickHouse then reads only the granules of that span instead of scanning the full window again (TS-124).
            var oldest = candidates.Min(e => e.TimestampUtc).AddMilliseconds(-1);
            var newest = candidates.Max(e => e.TimestampUtc).AddMilliseconds(1);
            var held = await _columnar.QueryAsync(new EventQueryRequest
            {
                Query = string.Join(" OR ", candidates.Select(e => "logid:" + e.LogId)),
                FromUtc = request.FromUtc is { } from && from > oldest ? from : oldest,
                ToUtc = request.ToUtc is { } to && to < newest ? to : newest,
                Limit = candidates.Count,
                Offset = 0
            }, cancellationToken).ConfigureAwait(false);
            var heldIds = new HashSet<string>(held.Items.Select(e => e.LogId), StringComparer.Ordinal);

            var missing = candidates.Where(e => !heldIds.Contains(e.LogId)).ToList();
            if (missing.Count == 0)
            {
                return result;
            }

            result.TotalMatched += missing.Count;
            if (request.Offset == 0)
            {
                // Same order as the columnar store: newest first, then log id descending.
                result.Items = result.Items.Concat(missing)
                    .OrderByDescending(e => e.TimestampUtc)
                    .ThenByDescending(e => e.LogId, StringComparer.Ordinal)
                    .Take(Math.Clamp(request.Limit, 1, 10_000))
                    .ToList();
            }

            return result;
        }
    }
}
