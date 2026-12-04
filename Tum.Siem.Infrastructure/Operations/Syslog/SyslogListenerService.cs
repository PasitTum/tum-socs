// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Infrastructure.Operations.Syslog;

/// <summary>
/// Receives syslog over UDP (RFC 5426) and TCP (RFC 6587) and feeds each message through the same
/// decode → <see cref="IEventIngestionPipeline"/> path as <c>POST /api/decoders/ingest</c>.
/// Network receive and ingestion are decoupled by a bounded queue: UDP drops (and counts) on overflow,
/// TCP applies backpressure. On shutdown, messages already accepted are drained into the ledger.
/// </summary>
public sealed class SyslogListenerService : BackgroundService
{
    // Up to LogsController.MaxBatchSize: the consumer takes whatever is queued, so a backlog seals in fewer, larger group
    // commits (one fsync each) instead of falling further behind. A 100 cap lost ~8.5% of UDP at 5k EPS (TS-123).
    private const int IngestBatchSize = 500;
    // ponytail: fixed; the kernel caps it at net.core.rmem_max, raise that on the host for bursts beyond this.
    private const int UdpReceiveBufferBytes = 8 * 1024 * 1024;
    private const string SourceHint = "syslog";
    private static readonly TimeSpan ShutdownDrainTimeout = TimeSpan.FromSeconds(5);

    private readonly SyslogListenerOptions _options;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogDecoderPipeline _decoder;
    private readonly ILogger<SyslogListenerService> _logger;
    private readonly Channel<SyslogMessage> _queue;
    private readonly SemaphoreSlim _connectionSlots;
    private readonly ConcurrentDictionary<Guid, Task> _connections = new();
    private readonly CancellationTokenSource _drainCts = new();

    private UdpClient? _udp;
    private TcpListener? _tcp;
    private TcpListener? _tls;
    private X509Certificate2? _tlsCertificate;
    private X509Certificate2Collection? _tlsIntermediates;
    private SslStreamCertificateContext? _tlsContext;
    private ClientCertificateTrust? _clientTrust;
    private long _droppedMessages;
    private long _queuedBytes;   // UTF-16 size of the strings in _queue; bounded by SyslogListenerOptions.QueueMaxBytes
    private long _ingestedMessages;
    private long _abortedOnShutdown;

    public SyslogListenerService(
        IOptions<SyslogListenerOptions> options,
        IServiceScopeFactory scopeFactory,
        ILogDecoderPipeline decoder,
        ILogger<SyslogListenerService> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _decoder = decoder ?? throw new ArgumentNullException(nameof(decoder));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        _queue = Channel.CreateBounded<SyslogMessage>(new BoundedChannelOptions(Math.Max(1, _options.QueueCapacity))
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        _connectionSlots = new SemaphoreSlim(Math.Max(1, _options.MaxTcpConnections));
        _tenantSources = ParseTenantSources(_options.TenantSources);
    }

    private readonly IReadOnlyList<(IPNetwork Range, string TenantId)> _tenantSources;

    /// <summary>Bad ranges or tenant ids stop startup instead of silently sending a tenant's logs to the default tenant.</summary>
    private static IReadOnlyList<(IPNetwork Range, string TenantId)> ParseTenantSources(IEnumerable<SyslogTenantSource>? sources)
    {
        var parsed = new List<(IPNetwork Range, string TenantId)>();
        foreach (var source in sources ?? Enumerable.Empty<SyslogTenantSource>())
        {
            if (!IPNetwork.TryParse(source.Cidr?.Trim(), out var range))
            {
                throw new InvalidOperationException($"Siem:Syslog:TenantSources: '{source.Cidr}' is not a CIDR range.");
            }

            string tenant = TenantIds.Normalize(source.TenantId);
            if (!TenantIds.IsValid(tenant))
            {
                throw new InvalidOperationException($"Siem:Syslog:TenantSources: '{source.TenantId}' is not a valid tenant id.");
            }

            // Peers arrive as plain IPv4 (mapped ones are unmapped in TenantFor), so ::ffff:a.b.c.d/n becomes a.b.c.d/(n-96).
            if (range.BaseAddress.IsIPv4MappedToIPv6 && range.PrefixLength >= 96)
            {
                range = new IPNetwork(range.BaseAddress.MapToIPv4(), range.PrefixLength - 96);
            }

            parsed.Add((range, tenant));
        }

        return parsed.OrderByDescending(s => s.Range.PrefixLength).ToList();   // most specific first
    }

    /// <summary>Indexes 0..count-1 split into runs of consecutive items with the same tenant, in order.</summary>
    public static List<(string Tenant, List<int> Indexes)> TenantRuns(int count, Func<int, string> tenantOf)
    {
        var runs = new List<(string Tenant, List<int> Indexes)>();
        for (int i = 0; i < count; i++)
        {
            string tenant = tenantOf(i);
            if (runs.Count == 0 || runs[^1].Tenant != tenant)
            {
                runs.Add((tenant, new List<int>()));
            }

            runs[^1].Indexes.Add(i);
        }

        return runs;
    }

    /// <summary>The tenant a sender belongs to (most specific matching range), or the default tenant.</summary>
    public string TenantFor(IPAddress peer)
    {
        IPAddress address = peer.IsIPv4MappedToIPv6 ? peer.MapToIPv4() : peer;
        foreach (var (range, tenant) in _tenantSources)
        {
            if (range.Contains(address))
            {
                return tenant;
            }
        }

        return TenantIds.Default;
    }

    /// <summary>Bound UDP endpoint, once started (useful when the configured port is 0).</summary>
    public IPEndPoint? UdpEndpoint { get; private set; }

    /// <summary>Bound TCP endpoint, once started.</summary>
    public IPEndPoint? TcpEndpoint { get; private set; }

    /// <summary>Bound TLS (RFC 5425) endpoint, once started.</summary>
    public IPEndPoint? TlsEndpoint { get; private set; }

    /// <summary>UDP messages discarded because the queue was full or the datagram was oversized.</summary>
    public long DroppedMessages => Interlocked.Read(ref _droppedMessages);

    /// <summary>Messages handed to the ingestion pipeline.</summary>
    public long IngestedMessages => Interlocked.Read(ref _ingestedMessages);

    /// <summary>Accepted messages (UDP or TCP) still queued when the shutdown drain deadline passed, and so not ingested.</summary>
    public long AbortedOnShutdown => Interlocked.Read(ref _abortedOnShutdown);

    /// <summary>Binds the sockets before the host reports started, so a port conflict fails start-up loudly.</summary>
    public override Task StartAsync(CancellationToken cancellationToken)
    {
        var address = IPAddress.Parse(_options.BindAddress);

        if (_options.UdpPort is { } udpPort)
        {
            _udp = new UdpClient(new IPEndPoint(address, udpPort));
            _udp.Client.ReceiveBufferSize = UdpReceiveBufferBytes;
            UdpEndpoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
            _logger.LogInformation("Syslog UDP listener bound to {Endpoint}.", UdpEndpoint);
        }

        if (_options.TcpPort is { } tcpPort)
        {
            _tcp = new TcpListener(address, tcpPort);
            _tcp.Start();
            TcpEndpoint = (IPEndPoint)_tcp.LocalEndpoint;
            _logger.LogInformation("Syslog TCP listener bound to {Endpoint}.", TcpEndpoint);
        }

        if (_options.TlsPort is { } tlsPort)
        {
            // Fail start-up loudly on a missing or unreadable certificate rather than silently running without TLS.
            (_tlsCertificate, _tlsIntermediates) = LoadTlsCertificate(_options);
            // Build the certificate context (chain incl. bundled intermediates) once, offline, at start-up: per-connection
            // preparation could otherwise download issuers synchronously, outside the handshake timeout.
            _tlsContext = SslStreamCertificateContext.Create(_tlsCertificate, _tlsIntermediates, offline: true);
            if (!string.IsNullOrWhiteSpace(_options.TlsClientCaPath))
            {
                // Throws on a missing or invalid CA/CRL file: start-up fails rather than accepting unchecked senders.
                _clientTrust = new ClientCertificateTrust(_options.TlsClientCaPath, _options.TlsClientCrlPath, _logger);
            }
            else if (!string.IsNullOrWhiteSpace(_options.TlsClientCrlPath))
            {
                throw new InvalidOperationException("Siem:Syslog:TlsClientCrlPath requires Siem:Syslog:TlsClientCaPath (mutual TLS).");
            }
            _tls = new TcpListener(address, tlsPort);
            _tls.Start();
            TlsEndpoint = (IPEndPoint)_tls.LocalEndpoint;
            _logger.LogInformation("Syslog TLS listener bound to {Endpoint} (certificate {Subject}).", TlsEndpoint, _tlsCertificate.Subject);
        }

        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var consumer = ConsumeAsync(_drainCts.Token);
        try
        {
            await Task.WhenAll(
                ReceiveUdpAsync(stoppingToken),
                AcceptTcpAsync(_tcp, null, stoppingToken),
                AcceptTcpAsync(_tls, _tlsContext, stoppingToken)).ConfigureAwait(false);
        }
        finally
        {
            // Bound shutdown drain so stalled storage cannot wedge connection handlers or host shutdown indefinitely.
            _drainCts.CancelAfter(ShutdownDrainTimeout);
            try
            {
                await Task.WhenAll(_connections.Values).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Bounded drain deadline expired while connections were waiting on queue capacity.
            }

            _queue.Writer.TryComplete();
            try
            {
                await consumer.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                long left = 0;
                while (_queue.Reader.TryRead(out _))
                {
                    left++;
                }

                long aborted = Interlocked.Add(ref _abortedOnShutdown, left);
                // A batch already handed to the pipeline when the deadline hit may be partly sealed; it is not counted here.
                _logger.LogWarning("Syslog shutdown drain exceeded {Timeout}s; {Aborted} accepted messages were not ingested.",
                    ShutdownDrainTimeout.TotalSeconds, aborted);
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        // Cancel first: ReceiveAsync/AcceptSocketAsync/ReadAsync all observe the stopping token, so the
        // loops exit through cancellation rather than racing a closed socket. Release the ports afterwards.
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        _udp?.Dispose();
        _tcp?.Stop();
        _tls?.Stop();
    }

    public override void Dispose()
    {
        _drainCts.Dispose();
        _udp?.Dispose();
        _tcp?.Stop();
        _tls?.Stop();
        _tlsCertificate?.Dispose();
        if (_tlsIntermediates != null)
        {
            foreach (var intermediate in _tlsIntermediates)
            {
                intermediate.Dispose();
            }
        }
        _connectionSlots.Dispose();
        base.Dispose();
    }

    private async Task ReceiveUdpAsync(CancellationToken stoppingToken)
    {
        if (_udp == null)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            UdpReceiveResult datagram;
            try
            {
                datagram = await _udp.ReceiveAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException || stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (SocketException ex)
            {
                // e.g. ICMP port-unreachable surfaced on Windows; the socket remains usable.
                _logger.LogDebug(ex, "Syslog UDP receive error.");
                continue;
            }

            if (datagram.Buffer.Length > LogDecoderPipeline.MaxRawLogLength)
            {
                RecordDrop("oversized datagram");
                continue;
            }

            string raw = SyslogFrameReader.Decode(new ReadOnlySequence<byte>(datagram.Buffer));
            if (raw.Length > 0)
            {
                long size = QueuedSize(raw);
                if (!TryReserveQueueBytes(size))
                {
                    RecordDrop("queue full");
                }
                else if (!_queue.Writer.TryWrite(new SyslogMessage(raw, datagram.RemoteEndPoint.Address)))
                {
                    Interlocked.Add(ref _queuedBytes, -size);
                    RecordDrop("queue full");
                }
            }
        }
    }

    private async Task AcceptTcpAsync(TcpListener? listener, SslStreamCertificateContext? tlsContext, CancellationToken stoppingToken)
    {
        if (listener == null)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = await listener.AcceptSocketAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or InvalidOperationException
                                       || stoppingToken.IsCancellationRequested)
            {
                // InvalidOperationException: the listener was stopped (e.g. by Dispose) between accepts.
                return;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning(ex, "Syslog TCP accept failed.");
                continue;
            }

            if (!_connectionSlots.Wait(0))
            {
                _logger.LogWarning("Syslog TCP connection from {Peer} rejected: {Max} concurrent connections reached.",
                    socket.RemoteEndPoint, _options.MaxTcpConnections);
                socket.Dispose();
                continue;
            }

            // Register before attaching cleanup: if the handler has already finished, the continuation
            // runs inline, and it must find the entry to remove or the dictionary would grow forever.
            var id = Guid.NewGuid();
            var handler = HandleConnectionAsync(socket, tlsContext, stoppingToken);
            _connections[id] = handler;
            _ = handler.ContinueWith(_ => ReleaseConnection(id), CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }

    private void ReleaseConnection(Guid id)
    {
        _connections.TryRemove(id, out _);
        try
        {
            _connectionSlots.Release();
        }
        catch (ObjectDisposedException)
        {
            // Service already disposed during shutdown.
        }
    }

    /// <summary>Open TCP connections (for diagnostics and tests).</summary>
    public int OpenTcpConnections => _connections.Count;

    private async Task HandleConnectionAsync(Socket socket, SslStreamCertificateContext? tlsContext, CancellationToken stoppingToken)
    {
        var peer = (socket.RemoteEndPoint as IPEndPoint)?.Address ?? IPAddress.None;
        var idleTimeout = TimeSpan.FromSeconds(Math.Max(1, _options.TcpIdleTimeoutSeconds));

        await using var network = new NetworkStream(socket, ownsSocket: true);
        Stream stream = network;
        SslStream? tls = null;
        if (tlsContext != null)
        {
            // RFC 5425: TLS 1.2+ wrapping the same octet-counted framing. The handshake gets the idle budget, so a
            // client that connects and never completes it cannot hold a connection slot.
            tls = new SslStream(network, leaveInnerStreamOpen: false);
            var trust = _clientTrust?.Current();   // one view of the CA/CRL files for this whole handshake
            using var handshake = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            handshake.CancelAfter(idleTimeout);
            try
            {
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = tlsContext,
                    // SslStream builds the peer chain itself before our callback: never let that fetch issuers named in an
                    // unauthenticated client's certificate (AIA caIssuers URIs would be an SSRF primitive).
                    CertificateChainPolicy = trust == null ? null : ClientChainPolicy(trust.Roots),
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ClientCertificateRequired = trust != null,
                    RemoteCertificateValidationCallback = trust == null ? null : (_, certificate, chain, _) => ValidateClientCertificate(trust, peer, certificate, chain)
                }, handshake.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException or OperationCanceledException)
            {
                _logger.LogWarning("Syslog TLS handshake with {Peer} failed: {Reason}", peer, ex.GetType().Name);
                await tls.DisposeAsync().ConfigureAwait(false);
                return;
            }

            stream = tls;
        }

        await using var tlsScope = tls;
        var reader = PipeReader.Create(stream);
        try
        {
            while (true)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                idle.CancelAfter(idleTimeout);

                ReadResult result;
                try
                {
                    result = await reader.ReadAsync(idle.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogDebug("Syslog TCP connection from {Peer} closed after {Timeout} idle.", peer, idleTimeout);
                    return;
                }

                var buffer = result.Buffer;
                while (true)
                {
                    var status = SyslogFrameReader.TryReadFrame(ref buffer, LogDecoderPipeline.MaxRawLogLength, out string? message);
                    if (status == SyslogFrameStatus.Incomplete)
                    {
                        break;
                    }

                    if (status == SyslogFrameStatus.Invalid)
                    {
                        _logger.LogWarning("Syslog TCP connection from {Peer} closed: malformed or oversized frame.", peer);
                        return;
                    }

                    if (!string.IsNullOrEmpty(message))
                    {
                        // Backpressure: a slow pipeline slows the sender instead of dropping its messages.
                        await EnqueueWithBackpressureAsync(new SyslogMessage(message, peer)).ConfigureAwait(false);
                    }
                }

                if (result.IsCompleted)
                {
                    // A final newline-framed message without trailing LF is still a message (common with
                    // `logger --tcp`). A truncated octet-counted frame is not: its length says bytes are missing.
                    if (!buffer.IsEmpty &&
                        buffer.Length <= LogDecoderPipeline.MaxRawLogLength &&
                        !SyslogFrameReader.StartsWithOctetCount(buffer))
                    {
                        string tail = SyslogFrameReader.Decode(buffer);
                        if (tail.Length > 0)
                        {
                            await EnqueueWithBackpressureAsync(new SyslogMessage(tail, peer)).ConfigureAwait(false);
                        }
                    }

                    return;
                }

                reader.AdvanceTo(buffer.Start, buffer.End);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            // Peer reset or host shutdown.
        }
        finally
        {
            await reader.CompleteAsync().ConfigureAwait(false);
        }
    }

    private async Task ConsumeAsync(CancellationToken drainToken)
    {
        var batch = new List<SyslogMessage>(IngestBatchSize);
        while (await _queue.Reader.WaitToReadAsync(drainToken).ConfigureAwait(false))
        {
            batch.Clear();
            while (batch.Count < IngestBatchSize && _queue.Reader.TryRead(out var message))
            {
                Interlocked.Add(ref _queuedBytes, -QueuedSize(message.Raw));
                batch.Add(message);
            }

            // Dequeued but not yet handed to the pipeline: counted as aborted if the drain deadline cuts this batch short.
            int pending = batch.Count;
            try
            {
                // IEventIngestionPipeline is scoped; one scope per batch.
                await using var scope = _scopeFactory.CreateAsyncScope();
                var pipeline = scope.ServiceProvider.GetRequiredService<IEventIngestionPipeline>();

                drainToken.ThrowIfCancellationRequested();
                var entries = new List<Tum.Trust.Security.Core.Models.Logging.TumLogEntry>(batch.Count);
                var peers = new List<IPAddress>(batch.Count);
                foreach (var message in batch)
                {
                    try
                    {
                        var decoded = _decoder.Decode(message.Raw);
                        var entry = decoded.ToTumLogEntry(SourceHint);
                        if (string.IsNullOrWhiteSpace(decoded.ClientIp))
                        {
                            // No address in the message itself: attribute it to the sending host.
                            entry.ClientIp = message.Peer.ToString();
                        }

                        entries.Add(entry);
                        peers.Add(message.Peer);
                    }
                    catch (Exception ex)
                    {
                        pending--;   // failed, not aborted
                        _logger.LogError(ex, "Failed to decode syslog message from {Peer}.", message.Peer);
                    }
                }

                // One batch call per run of consecutive same-tenant messages: each run seals with a single fsync (group
                // commit), and runs go in arrival order, so the order is kept even when tenancy is off and every run lands in
                // the default ledger. Bounded by ShutdownDrainTimeout once stopping begins so stalled storage cannot hang shutdown.
                // ponytail: interleaved tenants mean more, smaller batches; group per tenant only if that cost shows up.
                foreach (var (tenant, indexes) in TenantRuns(entries.Count, i => TenantFor(peers[i])))
                {
                    // Past the drain deadline: no new submissions; the rest is aborted (and counted) like the queued messages.
                    drainToken.ThrowIfCancellationRequested();
                    pending -= indexes.Count;   // handed to the pipeline: its outcome is the pipeline's, not counted as aborted

                    using var tenantScope = TenantScope.Use(tenant);
                    var results = await pipeline.IngestBatchAsync(indexes.Select(i => entries[i]).ToList(), drainToken).ConfigureAwait(false);
                    for (int r = 0; r < results.Count; r++)
                    {
                        if (results[r].Error is { } error)
                        {
                            _logger.LogError(error, "Failed to ingest syslog message from {Peer}.", peers[indexes[r]]);
                        }
                        else
                        {
                            Interlocked.Increment(ref _ingestedMessages);
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (drainToken.IsCancellationRequested)
            {
                Interlocked.Add(ref _abortedOnShutdown, pending);
                throw;
            }
        }
    }

    private const string ClientAuthEku = "1.3.6.1.5.5.7.3.2";

    /// <summary>Configured CA roots only, offline: no issuer downloads, no machine trust store.</summary>
    private static X509ChainPolicy ClientChainPolicy(X509Certificate2Collection roots)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            // Platform revocation stays off: it would fetch CRL/OCSP URLs named in an unauthenticated client's certificate.
            // Revocation is checked offline against Siem:Syslog:TlsClientCrlPath (ClientCertificateTrust) instead.
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };
        policy.CustomTrustStore.AddRange(roots);
        policy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid(ClientAuthEku));
        return policy;
    }

    /// <summary>
    /// Mutual TLS: the sender's certificate must chain to a configured CA (not the machine trust store) and carry an
    /// explicit clientAuth EKU. Intermediates the sender presented are used for path building but never trusted as roots.
    /// </summary>
    private bool ValidateClientCertificate(ClientCertificateTrust.Snapshot trust, IPAddress peer, X509Certificate? certificate, X509Chain? presentedChain)
    {
        if (certificate == null)
        {
            return false;
        }

        using var client = new X509Certificate2(certificate);
        if (!HasExplicitClientAuthEku(client))
        {
            return false;
        }

        using var chain = new X509Chain { ChainPolicy = ClientChainPolicy(trust.Roots) };
        if (presentedChain != null)
        {
            chain.ChainPolicy.ExtraStore.AddRange(presentedChain.ChainPolicy.ExtraStore);
            foreach (var element in presentedChain.ChainElements)
            {
                if (!element.Certificate.RawData.AsSpan().SequenceEqual(client.RawData))
                {
                    chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                }
            }
        }

        if (!chain.Build(client))
        {
            return false;
        }

        // ChainElements[1] is the certificate whose key verified the leaf (a root, or an intermediate the client sent).
        var issuer = chain.ChainElements.Count > 1 ? chain.ChainElements[1].Certificate : client;
        if (!trust.IsAllowed(client, issuer, DateTimeOffset.UtcNow, out string reason))
        {
            _logger.LogWarning("Syslog TLS client {Peer} ({Subject}) rejected: {Reason}", peer, client.Subject, reason);
            return false;
        }

        return true;
    }

    /// <summary>A certificate without an EKU extension is "unrestricted" to chain policy; require clientAuth explicitly.</summary>
    public static bool HasExplicitClientAuthEku(X509Certificate2 certificate)
        => certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(eku => eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == ClientAuthEku));

    /// <summary>
    /// Loads the TLS server certificate (PKCS#12, or PEM certificate + key) with its private key, plus any intermediate
    /// certificates bundled in the same file so the full chain is sent to clients.
    /// </summary>
    public static (X509Certificate2 Leaf, X509Certificate2Collection Intermediates) LoadTlsCertificate(SyslogListenerOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.TlsCertificatePath) || !File.Exists(options.TlsCertificatePath))
        {
            throw new InvalidOperationException(
                "Siem:Syslog:TlsPort is set but Siem:Syslog:TlsCertificatePath does not point to an existing certificate file.");
        }

        X509Certificate2 leaf;
        var bundle = new X509Certificate2Collection();
        if (!string.IsNullOrWhiteSpace(options.TlsCertificateKeyPath))
        {
            using var pem = X509Certificate2.CreateFromPemFile(options.TlsCertificatePath, options.TlsCertificateKeyPath);
            // Re-import so the key is usable by SslStream on every platform (ephemeral PEM keys are not, on Windows).
            leaf = new X509Certificate2(pem.Export(X509ContentType.Pkcs12));
            bundle.ImportFromPemFile(options.TlsCertificatePath);
        }
        else
        {
            leaf = new X509Certificate2(options.TlsCertificatePath, options.TlsCertificatePassword);
            bundle.Import(options.TlsCertificatePath, options.TlsCertificatePassword, X509KeyStorageFlags.DefaultKeySet);
        }

        if (!leaf.HasPrivateKey)
        {
            leaf.Dispose();
            throw new InvalidOperationException("The syslog TLS certificate has no private key.");
        }

        var intermediates = new X509Certificate2Collection();
        foreach (var certificate in bundle)
        {
            if (certificate.Thumbprint != leaf.Thumbprint && !certificate.HasPrivateKey)
            {
                intermediates.Add(certificate);
            }
            else
            {
                certificate.Dispose();
            }
        }

        return (leaf, intermediates);
    }

    private static long QueuedSize(string raw) => raw.Length * 2L;

    /// <summary>Claims room for <paramref name="size"/> bytes in the queue's byte budget; on <c>false</c> nothing is claimed.</summary>
    private bool TryReserveQueueBytes(long size)
    {
        if (Interlocked.Add(ref _queuedBytes, size) <= _options.QueueMaxBytes)
        {
            return true;
        }

        Interlocked.Add(ref _queuedBytes, -size);
        return false;
    }

    /// <summary>TCP: waits for room in both the count and the byte budget, so a slow pipeline slows the sender.</summary>
    private async Task EnqueueWithBackpressureAsync(SyslogMessage message)
    {
        long size = QueuedSize(message.Raw);
        // ponytail: 10 ms poll on the byte budget; the count bound already waits without polling.
        while (!TryReserveQueueBytes(size))
        {
            await Task.Delay(10, _drainCts.Token).ConfigureAwait(false);
        }

        try
        {
            await _queue.Writer.WriteAsync(message, _drainCts.Token).ConfigureAwait(false);
        }
        catch
        {
            Interlocked.Add(ref _queuedBytes, -size);
            throw;
        }
    }

    private void RecordDrop(string reason)
    {
        long dropped = Interlocked.Increment(ref _droppedMessages);
        if (dropped == 1 || dropped % 1000 == 0)
        {
            _logger.LogWarning("Dropped syslog UDP message ({Reason}); {Dropped} dropped in total.", reason, dropped);
        }
    }

    private readonly record struct SyslogMessage(string Raw, IPAddress Peer);
}
