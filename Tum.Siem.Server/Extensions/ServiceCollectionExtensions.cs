// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.OpenApi.Models;
using Tum.Log;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Authorization;
using Tum.Siem.Server.Configuration;
using Tum.Siem.Server.Persistence;
using Tum.Siem.Server.Services;
using Tum.Siem.Server.Services.Syslog;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;

namespace Tum.Siem.Server.Extensions;

public static class ServiceCollectionExtensions
{
    public const string AuthRateLimitPolicyName = "auth-endpoint-limit";

    public static IServiceCollection AddSiemInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        // 1. Strongly typed options
        var siemSection = configuration.GetSection(SiemServerOptions.SectionName);
        services.Configure<SiemServerOptions>(siemSection);
        var siemOptions = siemSection.Get<SiemServerOptions>() ?? new SiemServerOptions();
        string storageDirectory = Path.IsPathRooted(siemOptions.StorageDirectory)
            ? siemOptions.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, siemOptions.StorageDirectory);

        // 1.5 ClickHouse columnar log store (registered ONLY when Siem:Storage:ClickHouse:Endpoint is configured).
        // ClickHouse is a projection of the WORM ledger: ColumnarReplicationService tails the ledger files and
        // writes batches from a persisted checkpoint, so ingestion never waits on (or loses data to) ClickHouse.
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

        // 2. Add OpenSIEM / TumLog Core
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
        });

        // 3. Analytics & Query Engines
        services.AddSingleton<IEventQueryEngine, EventQueryEngine>();

        // Query store: full history in ClickHouse when configured, otherwise the recent in-memory ledger window.
        if (clickHouseOptions.IsConfigured)
        {
            services.AddSingleton<ILogQueryStore>(sp => sp.GetRequiredService<ClickHouseSinkAdapter>());
        }
        else
        {
            services.AddSingleton<ILogQueryStore, InMemoryRecentLogQueryStore>();
        }
        services.AddSingleton<IThreatAnalyticsEngine, ThreatAnalyticsEngine>();

        // 3.5 Durable PostgreSQL Control-Plane Store (registered ONLY when ConnectionStrings:AppDatabase is configured)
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

        // 4. Server-level Domain Services
        services.AddSingleton<IAuthService>(sp => new AuthService(
            sp.GetRequiredService<ILogger<AuthService>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<ISigmaRuleLoaderService, SigmaRuleLoaderService>();
        services.AddSingleton<IDigitalReceiptService, DigitalReceiptService>();
        services.AddSingleton<IEbpfFileTracingService, EbpfFileTracingService>();
        services.AddSingleton<ISmartSamplingGovernor, SmartSamplingGovernor>();
        services.AddSingleton<IDeploymentGeneratorService, DeploymentGeneratorService>();
        services.AddHttpClient();
        services.AddSingleton<IHostTelemetryService, HostTelemetryService>();
        services.AddSingleton<IInfraOrchestratorService, InfraOrchestratorService>();
        services.AddSingleton<IAiThreatAnalyzerService>(sp => new AiThreatAnalyzerService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ITumPiiSanitizer>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<ILogger<AiThreatAnalyzerService>>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<IAlertChannelManagerService>(sp => new AlertChannelManagerService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ILogger<AlertChannelManagerService>>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<IAgentFleetService>(sp => new AgentFleetService(
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<AgentFleetService>>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<IIncidentManagementService>(sp => new IncidentManagementService(
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<IncidentManagementService>>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IControlPlaneStore>()));
        services.AddSingleton<ILogDecoderPipeline>(_ => LogDecoderPipeline.CreateDefault());
        services.AddSingleton<IPostureAndCveService>(sp => new PostureAndCveService(
            sp.GetRequiredService<TumLogOptions>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetService<ISmartSamplingGovernor>(),
            sp.GetRequiredService<ILogger<PostureAndCveService>>()));
        services.AddSingleton<IOidcProviderService>(sp => new OidcProviderService(
            sp.GetRequiredService<IAuthService>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<OidcProviderService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IOidcFederationService>(sp => new OidcFederationService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<IOidcProviderService>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<ILogger<OidcFederationService>>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IWebAuditService>(sp => new WebAuditService(
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<WebAuditService>>(),
            sp.GetService<ITamperProofLogStorage>(),
            sp.GetService<ITumPiiSanitizer>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton<IEndpointDepthService>(sp => new EndpointDepthService(
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<IAgentFleetService>(),
            sp.GetRequiredService<IPostureAndCveService>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<ILogger<EndpointDepthService>>(),
            sp.GetService<IEbpfFileTracingService>(),
            sp.GetService<TimeProvider>()));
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
            sp.GetService<TimeProvider>()));
        services.AddSingleton<ICloudConnectorsService>(sp => new CloudConnectorsService(
            sp.GetRequiredService<IHttpClientFactory>(),
            sp.GetRequiredService<ITamperProofLogStorage>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<SiemServerOptions>>(),
            sp.GetRequiredService<ILogger<CloudConnectorsService>>(),
            sp.GetService<ITumPiiSanitizer>(),
            sp.GetService<TimeProvider>()));
        services.AddScoped<IEventIngestionPipeline, EventIngestionPipeline>();
        services.AddScoped<IDatasetIngestionService, DatasetIngestionService>();

        // 5. Authentication & Authorization (Bearer Token + Granular RBAC Permission Policies)
        services.AddAuthentication(BearerAuthenticationDefaults.AuthenticationScheme)
            .AddScheme<AuthenticationSchemeOptions, BearerTokenAuthenticationHandler>(
                BearerAuthenticationDefaults.AuthenticationScheme,
                _ => { });
        services.AddAuthorization(options =>
        {
            foreach (string permission in SiemPermissions.AllCodes)
            {
                options.AddPolicy(permission, policy =>
                {
                    policy.RequireAuthenticatedUser();
                    policy.RequireClaim(SiemPermissions.ClaimType, permission);
                });
            }
        });

        // 6. Controllers & Web API
        services.AddControllers()
            .AddJsonOptions(options =>
            {
                options.JsonSerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
            });

        // 7. Swagger / OpenAPI Documentation
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(c =>
        {
            c.SwaggerDoc("v1", new OpenApiInfo
            {
                Title = "TUM-SOC Platform API (Phase 1: SIEM Core)",
                Version = "v2.0",
                Description = "Sovereign Enterprise SOC Platform - Phase 1: Real-time SIEM & Security Mesh (Thai CCA Sec 26 & ISO 27001 compliant)",
                Contact = new OpenApiContact
                {
                    Name = "TUM Trust Security Engineering",
                    Url = new Uri("https://tum.trustsecurity.io")
                }
            });

            c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
            {
                Description = "Enter JWT / Sovereign Bearer token (e.g. 'Bearer {token}')",
                Name = "Authorization",
                In = ParameterLocation.Header,
                Type = SecuritySchemeType.ApiKey,
                Scheme = "Bearer"
            });

            c.AddSecurityRequirement(new OpenApiSecurityRequirement
            {
                {
                    new OpenApiSecurityScheme
                    {
                        Reference = new OpenApiReference
                        {
                            Type = ReferenceType.SecurityScheme,
                            Id = "Bearer"
                        }
                    },
                    Array.Empty<string>()
                }
            });
        });

        // 8. CORS (explicit configurable origins only; never wildcard AllowAnyOrigin by default)
        string[] configuredOrigins = (siemOptions.CorsOrigins ?? Array.Empty<string>())
            .Where(o => !string.IsNullOrWhiteSpace(o) && !string.Equals(o.Trim(), "*", StringComparison.Ordinal))
            .Select(o => o.Trim().TrimEnd('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (configuredOrigins.Length == 0)
        {
            configuredOrigins = ["http://localhost:5173", "http://localhost:5200"];
        }

        services.AddCors(opts =>
        {
            opts.AddDefaultPolicy(p =>
            {
                p.WithOrigins(configuredOrigins)
                 .AllowAnyHeader()
                 .AllowAnyMethod()
                 .AllowCredentials();
            });
        });

        // 8.5 Rate Limiting for anonymous authentication & SSO endpoints (brute-force protection)
        int authPermitLimit = int.TryParse(configuration["Auth:RateLimitPerMinute"], out int configuredAuthLimit) && configuredAuthLimit > 0
            ? configuredAuthLimit
            : 60;

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, cancellationToken) =>
            {
                var problem = new ProblemDetails
                {
                    Title = "Too Many Requests",
                    Detail = "Authentication rate limit exceeded. Please retry later.",
                    Status = StatusCodes.Status429TooManyRequests
                };
                await context.HttpContext.Response.WriteAsJsonAsync(
                    problem,
                    options: null,
                    contentType: "application/problem+json",
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            };
            options.AddPolicy(AuthRateLimitPolicyName, httpContext =>
            {
                string partitionKey = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return RateLimitPartition.GetFixedWindowLimiter(
                    partitionKey,
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = authPermitLimit,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                        AutoReplenishment = true
                    });
            });
        });

        // 9. Health Checks
        services.AddHealthChecks();

        // 10. Syslog receiver (registered ONLY when Siem:Syslog:UdpPort and/or TcpPort is configured)
        var syslogSection = configuration.GetSection(SyslogListenerOptions.SectionName);
        if ((syslogSection.Get<SyslogListenerOptions>() ?? new SyslogListenerOptions()).IsEnabled)
        {
            services.Configure<SyslogListenerOptions>(syslogSection);
            services.AddSingleton<SyslogListenerService>();
            services.AddHostedService(sp => sp.GetRequiredService<SyslogListenerService>());
        }

        return services;
    }
}
