// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Core.Interfaces
{
    /// <summary>
    /// Metadata descriptor describing a registered raw log decoder in the normalization pipeline.
    /// </summary>
    /// <param name="Name">Unique decoder name.</param>
    /// <param name="Priority">Execution priority (lower numbers run earlier).</param>
    /// <param name="Description">Human-readable summary of formats handled by this decoder.</param>
    /// <param name="SupportedFormats">Explicit list of normalized log format identifiers supported.</param>
    public sealed record DecoderDescriptor(
        string Name,
        int Priority,
        string Description,
        IReadOnlyList<string> SupportedFormats);

    /// <summary>
    /// Defines a Native-AOT-compatible, ReDoS-protected raw log decoder capable of parsing
    /// a specific wire or file format into normalized security telemetry.
    /// </summary>
    public interface ILogDecoder
    {
        /// <summary>
        /// Gets the unique name of this decoder.
        /// </summary>
        string Name { get; }

        /// <summary>
        /// Gets the evaluation priority of this decoder (lower values are evaluated first).
        /// </summary>
        int Priority { get; }

        /// <summary>
        /// Gets a concise description of the log sources handled by this decoder.
        /// </summary>
        string Description { get; }

        /// <summary>
        /// Gets the list of log format identifiers supported by this decoder.
        /// </summary>
        IReadOnlyList<string> SupportedFormats { get; }

        /// <summary>
        /// Performs a fast, bounded heuristic check to determine whether the raw log line
        /// is a candidate for this decoder.
        /// </summary>
        /// <param name="rawLog">The raw log payload.</param>
        /// <returns><c>true</c> if the decoder can attempt to parse the log; otherwise <c>false</c>.</returns>
        bool CanDecode(string rawLog);

        /// <summary>
        /// Attempts to decode a raw log line into a normalized <see cref="DecodedLogResult"/>.
        /// Fails closed on malformed input, oversized lines, or timeout conditions.
        /// </summary>
        /// <param name="rawLog">The raw log payload.</param>
        /// <param name="result">When this method returns <c>true</c>, contains the decoded result; otherwise <c>null</c>.</param>
        /// <returns><c>true</c> if the log was successfully decoded; otherwise <c>false</c>.</returns>
        bool TryDecode(string rawLog, out DecodedLogResult? result);
    }

    /// <summary>
    /// Orchestrates an ordered chain of <see cref="ILogDecoder"/> instances with syslog envelope
    /// cascading and normalization into <see cref="TumLogEntry"/> records.
    /// </summary>
    public interface ILogDecoderPipeline
    {
        /// <summary>
        /// Gets immutable metadata describing all registered decoders in execution order.
        /// </summary>
        IReadOnlyList<DecoderDescriptor> RegisteredDecoders { get; }

        /// <summary>
        /// Decodes a raw log string using the ordered decoder pipeline (including syslog cascading).
        /// Always returns a non-null <see cref="DecodedLogResult"/>; <see cref="DecodedLogResult.Success"/>
        /// is <c>false</c> when no structured decoder matched or input failed safety checks.
        /// </summary>
        /// <param name="rawLog">The raw log string to decode.</param>
        /// <returns>The decoded telemetry result.</returns>
        DecodedLogResult Decode(string rawLog);

        /// <summary>
        /// Decodes a raw log string and converts it directly into a <see cref="TumLogEntry"/>
        /// ready for PII sanitization, WORM chaining, Sigma evaluation, and Dynamic Risk scoring.
        /// </summary>
        /// <param name="rawLog">The raw log string to decode.</param>
        /// <param name="sourceHint">Optional source or collector hint used when the log lacks an application name.</param>
        /// <returns>A populated <see cref="TumLogEntry"/>.</returns>
        TumLogEntry DecodeToEntry(string rawLog, string? sourceHint = null);
    }
}
