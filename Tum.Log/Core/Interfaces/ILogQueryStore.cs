// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// Read side of log storage: executes an event query where the data lives.
    /// </summary>
    public interface ILogQueryStore
    {
        /// <summary>
        /// Executes the query. Implementations must not silently substitute a smaller data set
        /// when their store is unreachable; they throw <see cref="LogStoreUnavailableException"/>.
        /// </summary>
        Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default);
    }

    /// <summary>
    /// The configured log store could not answer a query (unreachable, timed out, or returned an error).
    /// Surfaced to API callers as HTTP 503.
    /// </summary>
    public sealed class LogStoreUnavailableException : Exception
    {
        public LogStoreUnavailableException(string message, Exception? innerException = null)
            : base(message, innerException)
        {
        }
    }
}
