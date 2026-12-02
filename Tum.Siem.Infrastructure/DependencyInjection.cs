// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Siem.Infrastructure.Persistence;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;

namespace Tum.Siem.Infrastructure;

/// <summary>
/// Registers Clean Architecture Infrastructure adapters, durable PostgreSQL/JSON persistence stores,
/// and core Tum.Log ingestion/analytics engines.
/// </summary>
public static class DependencyInjection
{
    public static IServiceCollection AddSiemInfrastructureLayer(
        this IServiceCollection services,
        IConfiguration configuration,
        SiemServerOptions siemOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(siemOptions);

        string storageDirectory = Path.IsPathRooted(siemOptions.StorageDirectory)
            ? siemOptions.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, siemOptions.StorageDirectory);

        // 0.5 ClickHouse columnar log store (registered ONLY when Siem:Storage:ClickHouse:Endpoint is configured).
        // Registered before AddTumLog so its TryAdd registration of ClickHouseSinkAdapter picks up these options.
        var clickHouseOptions = configuration.GetSection(ClickHouseStorageOptions.SectionName).Get<ClickHouseStorageOptions>()
            ?? new ClickHouseStorageOptions();
        clickHouseOptions.Validate();
        if (clickHouseOptions.IsConfigured)
        {
            string trimmedEndpoint = clickHouseOptions.Endpoint!.Trim();
            bool hasCredentials = !string.IsNullOrEmpty(clickHouseOptions.Username) || !string.IsNullOrEmpty(clickHouseOptions.Password);
            bool usesHttpWithCreds = hasCredentials && Uri.TryCreate(trimmedEndpoint, UriKind.Absolute, out var chUri) && chUri.Scheme == Uri.UriSchemeHttp;

            services.AddSingleton(new ClickHouseSinkOptions
            {
                EndpointUri = trimmedEndpoint,
                Database = clickHouseOptions.Database,
                TableName = clickHouseOptions.Table,
                Username = clickHouseOptions.Username,
                Password = clickHouseOptions.Password,
                AllowInsecureTransport = clickHouseOptions.AllowInsecureTransport,
                BatchSize = clickHouseOptions.BatchSize,
                IsEnabled = true
            });
            services.AddSingleton(sp =>
            {
                var logger = sp.GetRequiredService<ILogger<ColumnarLedgerReplicator>>();
                if (usesHttpWithCreds)
                {
                    logger.LogWarning(
                        "ClickHouse endpoint '{Endpoint}' uses unencrypted http:// with credentials; use https:// outside trusted private networks.",
                        trimmedEndpoint);
                }

                return new ColumnarLedgerReplicator(
                    sp.GetRequiredService<ClickHouseSinkAdapter>(),
                    new LedgerFileReader(storageDirectory),
                    Path.Combine(storageDirectory, ".replication", clickHouseOptions.CheckpointFileName),
                    clickHouseOptions.BatchSize,
                    logger);
            });
            services.AddHostedService<ColumnarReplicationService>();
        }

        // 0.6 Embedded DuckDB analytical projection (registered ONLY when Siem:Storage:DuckDb:DatabasePath is set).
        var duckDbOptions = configuration.GetSection(DuckDbStorageOptions.SectionName).Get<DuckDbStorageOptions>()
            ?? new DuckDbStorageOptions();
        duckDbOptions.Validate();
        if (duckDbOptions.IsConfigured)
        {
            services.AddSingleton(new DuckDbSinkOptions
            {
                DatabasePath = duckDbOptions.ResolveDatabasePath(storageDirectory),
                TableName = duckDbOptions.Table,
                BatchSize = duckDbOptions.BatchSize,
                IsEnabled = true
            });
            services.AddSingleton(sp => new ColumnarLedgerReplicator(
                sp.GetRequiredService<DuckDbSinkAdapter>(),
                new LedgerFileReader(storageDirectory),
                Path.Combine(storageDirectory, ".replication", duckDbOptions.CheckpointFileName(storageDirectory)),
                duckDbOptions.BatchSize,
                sp.GetRequiredService<ILogger<ColumnarLedgerReplicator>>()));
            services.AddHostedService<ColumnarReplicationService>();   // TryAddEnumerable: one service drives all replicators
        }
        else
        {
            // AddTumLog always registers the adapter; keep it inert unless configured (no stray tum_siem_edge.duckdb).
            services.AddSingleton(new DuckDbSinkOptions { IsEnabled = false });
        }

        // Optional HMAC key for keyed ledger hashing (hash v3). Base64, >= 32 bytes; from a secret store / env, never the ledger dir.
        string? ledgerKeyBase64 = configuration["Siem:Ledger:HmacKey"];
        byte[]? ledgerHmacKey = null;
        if (!string.IsNullOrWhiteSpace(ledgerKeyBase64))
        {
            try
            {
                ledgerHmacKey = Convert.FromBase64String(ledgerKeyBase64.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException("Siem:Ledger:HmacKey must be base64 (at least 32 bytes decoded).", ex);
            }
        }

        // 1. OpenSIEM / TumLog Core Compliance & WORM Engine
        services.AddTumLog(opts =>
        {
            opts.ApplicationName = siemOptions.ApplicationName;
            opts.Environment = siemOptions.Environment;
            opts.EnableAutoPiiMasking = siemOptions.EnableAutoPiiMasking;
            opts.EnableThreatDetection = siemOptions.EnableThreatDetection;
            opts.EnableMerkleChaining = siemOptions.EnableMerkleChaining;
            opts.WormRetentionDays = siemOptions.WormRetentionDays;
            opts.StorageDirectory = storageDirectory;
            opts.NtpServerHost = siemOptions.NtpServerHost;
            opts.RecentEntryCacheSize = siemOptions.RecentEntryCacheSize;
            opts.LedgerHmacKey = ledgerHmacKey;
            Tum.Trust.Security.Infrastructure.Logging.CompliancePolicyPersistence.ApplyIfPresent(opts);
        });

        // 2. Analytics & Query Engines
        services.AddSingleton<IEventQueryEngine, EventQueryEngine>();
        if (clickHouseOptions.IsConfigured)
        {
            services.AddSingleton<ILogQueryStore>(sp => sp.GetRequiredService<ClickHouseSinkAdapter>());
        }
        else
        {
            services.AddSingleton<ILogQueryStore, InMemoryRecentLogQueryStore>();
        }
        services.AddSingleton<IThreatAnalyticsEngine, ThreatAnalyticsEngine>();

        // 3. Durable PostgreSQL Control-Plane Store (registered ONLY when ConnectionStrings:AppDatabase is configured)
        string? appDatabaseConnectionString = configuration.GetConnectionString(ControlPlanePersistenceOptions.ConnectionStringName);
        if (!string.IsNullOrWhiteSpace(appDatabaseConnectionString))
        {
            string trimmedConnString = appDatabaseConnectionString.Trim();
            services.Configure<ControlPlanePersistenceOptions>(opts =>
            {
                opts.ConnectionString = trimmedConnString;
            });
            services.AddSingleton<IControlPlaneStore>(sp => new PostgresControlPlaneStore(
                trimmedConnString,
                sp.GetRequiredService<ILogger<PostgresControlPlaneStore>>()));
        }

        // 4. Infrastructure Implementations of Application Ports
        services.AddSingleton<IAuthService>(sp => new AuthService(
            sp.GetRequiredService<ILogger<AuthService>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<ISigmaRuleLoaderService, SigmaRuleLoaderService>();
        services.AddSingleton<ISigmaBacktestService, SigmaBacktestService>();
        services.AddSingleton<IDigitalReceiptService, DigitalReceiptService>();
        // ponytail: software key next to the ledger by default; point Siem:KeyCustody:KeyPath elsewhere or register an HSM IKeyCustody.
        services.AddSingleton<IKeyCustody>(_ => new SoftwareKeyCustody(configuration["Siem:KeyCustody:KeyPath"] ?? Path.Combine(storageDirectory, "keys", "ledger-signing.p8")));
        services.AddSingleton<ILedgerCheckpointService, LedgerCheckpointService>();
        services.AddSingleton<IEbpfFileTracingService, EbpfFileTracingService>();
        services.AddSingleton<ISmartSamplingGovernor, SmartSamplingGovernor>();
        services.AddSingleton<IDeploymentGeneratorService, DeploymentGeneratorService>();
        services.AddHttpClient();
        services.AddHttpClient(AiThreatAnalyzerService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(sp => OutboundHttpSecurity.CreateSsrfProtectedHandler(
                AiNetworkPolicy.FromConfiguration(sp.GetRequiredService<IConfiguration>()).IsAllowed));
        services.AddHttpClient(SoarPlaybookService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddSingleton<SoarPlaybookService>();
        services.AddSingleton<ISoarPlaybookService>(sp => sp.GetRequiredService<SoarPlaybookService>());
        services.AddHostedService<SoarSlaMonitor>();
        services.AddHttpClient(OidcFederationService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddHttpClient(KevPrioritizerService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttpSecurity.CreateSsrfProtectedHandler());
        services.AddSingleton<IKevPrioritizerService, KevPrioritizerService>();
        services.AddSingleton<IPersonaReportService, PersonaReportService>();
        services.AddHostedService<KevSyncBackgroundService>();
        services.AddSingleton<IHostTelemetryService, HostTelemetryService>();
        var ec2Options = configuration.GetSection(AwsEc2FleetOptions.SectionName).Get<AwsEc2FleetOptions>() ?? new AwsEc2FleetOptions();
        if (ec2Options.Enabled && (!string.IsNullOrWhiteSpace(ec2Options.ImageId) || !string.IsNullOrWhiteSpace(ec2Options.LaunchTemplateId)))
        {
            // Credentials come from the SDK's default chain (instance role, env, profile); none are stored here.
            services.AddSingleton<Amazon.EC2.IAmazonEC2>(_ =>
            {
                var config = new Amazon.EC2.AmazonEC2Config();
                if (!string.IsNullOrWhiteSpace(ec2Options.Region))
                {
                    config.RegionEndpoint = Amazon.RegionEndpoint.GetBySystemName(ec2Options.Region);
                }

                if (!string.IsNullOrWhiteSpace(ec2Options.ServiceUrl))
                {
                    config.ServiceURL = ec2Options.ServiceUrl;
                    config.AuthenticationRegion = ec2Options.Region;
                }

                return new Amazon.EC2.AmazonEC2Client(config);
            });
            services.AddSingleton(sp => new AwsEc2FleetProvisioner(sp.GetRequiredService<Amazon.EC2.IAmazonEC2>(), ec2Options));
            services.AddSingleton<IInfraOrchestratorService>(sp => new InfraOrchestratorService(sp.GetRequiredService<AwsEc2FleetProvisioner>()));
        }
        else
        {
            services.AddSingleton<IInfraOrchestratorService>(_ => new InfraOrchestratorService());
        }
        services.AddSingleton<IAiEvalService>(sp => new AiEvalService(
            sp.GetRequiredService<IAiThreatAnalyzerService>(), sp.GetRequiredService<ITamperProofLogStorage>(), sp.GetRequiredService<IOptions<SiemServerOptions>>()));
        services.AddSingleton<IContainmentApprovalService>(sp => new ContainmentApprovalService(
            sp.GetRequiredService<ITamperProofLogStorage>(), sp.GetService<IContainmentExecutor>()));
        services.AddSingleton<IAiThreatAnalyzerService>(sp => new AiThreatAnalyzerService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ITumPiiSanitizer>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<ILogger<AiThreatAnalyzerService>>(),
            sp.GetService<IControlPlaneStore>(),
            sp.GetService<IAlertDispatcher>()));
        services.AddSingleton<IAlertChannelManagerService>(sp => new AlertChannelManagerService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ILogger<AlertChannelManagerService>>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<IAgentFleetService>(sp => new AgentFleetService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<AgentFleetService>>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<IIncidentManagementService>(sp => new IncidentManagementService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<IncidentManagementService>>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<ILogDecoderPipeline>(_ => LogDecoderPipeline.CreateDefault());
        services.AddSingleton<IPostureAndCveService>(sp => new PostureAndCveService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetService<ISmartSamplingGovernor>(),
            sp.GetRequiredService<ILogger<PostureAndCveService>>()));
        services.AddSingleton<IOidcProviderService>(sp => new OidcProviderService(
            sp.GetRequiredService<IAuthService>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<OidcProviderService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IOidcFederationService>(sp => new OidcFederationService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<IOidcProviderService>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<ILogger<OidcFederationService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IWebAuditService>(sp => new WebAuditService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<WebAuditService>>(),
            sp.GetService<ITamperProofLogStorage>(),
            sp.GetService<ITumPiiSanitizer>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IEndpointDepthService>(sp => new EndpointDepthService(
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IAgentFleetService>(),
            sp.GetRequiredService<IPostureAndCveService>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ILogger<EndpointDepthService>>(),
            sp.GetService<IEbpfFileTracingService>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IEvidenceCitationVerifier>(sp => new EvidenceCitationVerifier.Service(sp.GetRequiredService<ILogQueryStore>()));
        services.AddSingleton<IThreatHuntingService>(sp => new ThreatHuntingService(
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetRequiredService<IAgentFleetService>(),
            sp.GetRequiredService<IEndpointDepthService>(),
            sp.GetService<IEbpfFileTracingService>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IComplianceFrameworksService>(sp => new ComplianceFrameworksService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ISigmaRuleEngine>(),
            sp.GetRequiredService<IPostureAndCveService>(),
            sp.GetRequiredService<IWebAuditService>(),
            sp.GetRequiredService<IEndpointDepthService>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IControlPlaneStore>(),
            sp.GetService<ITimeSyncStatus>()));
        services.AddSingleton<ICloudConnectorsService>(sp => new CloudConnectorsService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<CloudConnectorsService>>(),
            sp.GetService<ITumPiiSanitizer>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<ProcessLineageTracker>();
        services.AddSingleton<IdentityRiskScorer>();
        services.AddSingleton<IIdentityRiskView>(sp => sp.GetRequiredService<IdentityRiskScorer>());   // per-identity windows outlive a request scope
        services.AddSingleton<IBehavioralAnalyzer, BehavioralAnalyzer>();   // per-source state must outlive a request scope
        services.AddSingleton<ICanaryTokenService, CanaryTokenService>();
        services.AddScoped<IEventIngestionPipeline, EventIngestionPipeline>();
        services.AddScoped<IDatasetIngestionService, DatasetIngestionService>();

        // 5. Syslog receiver (registered ONLY when Siem:Syslog:UdpPort and/or TcpPort is configured)
        var syslogSection = configuration.GetSection(SyslogListenerOptions.SectionName);
        if ((syslogSection.Get<SyslogListenerOptions>() ?? new SyslogListenerOptions()).IsEnabled)
        {
            services.Configure<SyslogListenerOptions>(syslogSection);
            services.AddSingleton<SyslogListenerService>();
            services.AddHostedService(sp => sp.GetRequiredService<SyslogListenerService>());
        }

        // Clock integrity for WORM timestamps: poll Siem:NtpServerHost (disable with Siem:NtpCheckEnabled=false).
        if (!string.IsNullOrWhiteSpace(siemOptions.NtpServerHost) && configuration.GetValue("Siem:NtpCheckEnabled", true))
        {
            services.AddSingleton(sp => new NtpTimeSyncService(
                siemOptions.NtpServerHost,
                logger: sp.GetRequiredService<ILogger<NtpTimeSyncService>>()));
            services.AddSingleton<ITimeSyncStatus>(sp => sp.GetRequiredService<NtpTimeSyncService>());
            services.AddHostedService(sp => sp.GetRequiredService<NtpTimeSyncService>());
        }

        // SIEM self-defense: silent-sensor tamper alerts, and alert-storm clustering in front of the dispatcher.
        services.AddSingleton<SensorSilenceMonitor>();
        services.AddHostedService(sp => sp.GetRequiredService<SensorSilenceMonitor>());
        if (services.LastOrDefault(d => d.ServiceType == typeof(IAlertDispatcher)) is { } dispatcher)
        {
            services.Remove(dispatcher);
            services.AddSingleton(sp => new AlertStormShield(
                (IAlertDispatcher)(dispatcher.ImplementationInstance
                    ?? dispatcher.ImplementationFactory?.Invoke(sp)
                    ?? ActivatorUtilities.CreateInstance(sp, dispatcher.ImplementationType!))));
            // SOAR playbooks react to every alert after it went out through the shield.
            services.AddSingleton<IAlertDispatcher>(sp => new SoarTriggerDispatcher(
                sp.GetRequiredService<AlertStormShield>(), sp.GetRequiredService<SoarPlaybookService>(), sp.GetRequiredService<ILogger<SoarTriggerDispatcher>>()));
            services.AddHostedService(sp => new AlertStormFlusher(
                sp.GetRequiredService<AlertStormShield>(), sp.GetRequiredService<ILogger<AlertStormFlusher>>()));
        }

        return services;
    }
}
