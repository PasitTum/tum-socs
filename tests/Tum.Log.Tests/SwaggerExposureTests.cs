// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>The OpenAPI surface is not published outside Development unless an operator opts in (Admin only).</summary>
public class SwaggerExposureTests
{
    private const string AdminPassword = "SwaggerAdmin!2026";
    private const string AnalystPassword = "SwaggerAnalyst!2026";

    private static async Task<(WebApplication App, HttpClient Client, string Dir)> StartAsync(string environment, bool optIn)
    {
        string dir = Path.Combine(Path.GetTempPath(), "swagger_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_swagger_test",
            ["Auth:SigningKey"] = "swagger-exposure-test-signing-key-32-bytes-min!!",
            ["Auth:AdminPassword"] = AdminPassword,
            ["Auth:AnalystPassword"] = AnalystPassword,
            ["Auth:AuditorPassword"] = "SwaggerAuditor!2026",
            [WebApplicationExtensions.SwaggerOptInKey] = optIn ? "true" : "false"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(AuthController).Assembly);

        var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        return (app, new HttpClient { BaseAddress = new Uri(app.Urls.First()) }, dir);
    }

    private static async Task StopAsync(WebApplication app, HttpClient client, string dir)
    {
        client.Dispose();
        await app.StopAsync();
        await app.DisposeAsync();
        try { Directory.Delete(dir, recursive: true); } catch { }
    }

    private static async Task<string> TokenAsync(HttpClient client, string username, string password)
    {
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<LoginResponse>())!.Token;
    }

    [Fact]
    public async Task Production_Without_Opt_In_Does_Not_Publish_The_Api_Surface()
    {
        var (app, client, dir) = await StartAsync("Production", optIn: false);
        try
        {
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/swagger/v1/swagger.json")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/swagger/index.html")).StatusCode);
        }
        finally
        {
            await StopAsync(app, client, dir);
        }
    }

    [Fact]
    public async Task Development_Serves_Swagger_As_Before()
    {
        var (app, client, dir) = await StartAsync("Development", optIn: false);
        try
        {
            var doc = await client.GetAsync("/swagger/v1/swagger.json");
            Assert.Equal(HttpStatusCode.OK, doc.StatusCode);
            Assert.Contains("\"openapi\"", await doc.Content.ReadAsStringAsync());
        }
        finally
        {
            await StopAsync(app, client, dir);
        }
    }

    [Fact]
    public async Task Production_Opt_In_Requires_An_Admin_Session()
    {
        var (app, client, dir) = await StartAsync("Production", optIn: true);
        try
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/swagger/v1/swagger.json")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/swagger/index.html")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/swaggerindex.html")).StatusCode);   // alternate UI path

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(client, "analyst", AnalystPassword));
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/swagger/v1/swagger.json")).StatusCode);

            client.DefaultRequestHeaders.Authorization = null;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(client, "admin", AdminPassword));
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/swagger/v1/swagger.json")).StatusCode);
        }
        finally
        {
            await StopAsync(app, client, dir);
        }
    }
}
