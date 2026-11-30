// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using Amazon.EC2;
using Amazon.EC2.Model;
using Amazon.Runtime;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// The EC2 fleet provisioner. Input checks run everywhere; the scale tests need AWS Emulator
/// (https://github.com/aws/aws-emulator): set TUM_TEST_AWS_EMULATOR_DIR to its per-port folder
/// (e.g. %USERPROFILE%\.aws\emulator\9297, holding config, emulator_credentials and ca.pem). Without it they return at once.
/// </summary>
[Trait("Category", "AwsEmulator")]
public sealed class AwsEc2FleetProvisionerTests
{
    private static readonly string? EmulatorDir = Environment.GetEnvironmentVariable("TUM_TEST_AWS_EMULATOR_DIR");

    [Theory]
    [InlineData("../etc", 1, "t3.micro")]
    [InlineData("fleet", -1, "t3.micro")]
    [InlineData("fleet", 21, "t3.micro")]                  // above MaxInstances
    [InlineData("fleet", 1, "t3.micro; rm -rf")]
    [InlineData("fleet", 1, "m5.large")]                   // not in AllowedInstanceTypes
    public async Task Bad_Requests_Are_Rejected_Before_Any_Aws_Call(string fleet, int replicas, string type)
    {
        // Points at a closed port: any AWS call would throw instead of returning a rejection.
        using var ec2 = new AmazonEC2Client(new BasicAWSCredentials("x", "y"), new AmazonEC2Config { ServiceURL = "http://127.0.0.1:9", MaxErrorRetry = 0 });
        var provisioner = new AwsEc2FleetProvisioner(ec2, new AwsEc2FleetOptions { Enabled = true, ImageId = "ami-1", AllowedInstanceTypes = ["t3.micro"] });

        var result = await provisioner.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, TargetDeploymentName = fleet, DesiredReplicas = replicas, InstanceType = type }, CancellationToken.None);

        Assert.False(result.Success);
        Assert.Equal("[REJECTED_AWS_EC2_REQUEST]", result.ProviderAttribution);
    }

    [Fact]
    public async Task Scales_A_Fleet_Up_And_Down_On_Aws_Emulator_And_Leaves_Other_Instances_Alone()
    {
        if (string.IsNullOrWhiteSpace(EmulatorDir))
        {
            return;
        }

        using var ec2 = EmulatorClient(EmulatorDir);
        var options = new AwsEc2FleetOptions { Enabled = true, ImageId = "ami-0123456789abcdef0" };
        var orchestrator = new InfraOrchestratorService(new AwsEc2FleetProvisioner(ec2, options));
        string fleet = "tum-it-" + Guid.NewGuid().ToString("N")[..8];

        // An untagged instance the provisioner must never terminate.
        var bystander = (await ec2.RunInstancesAsync(new RunInstancesRequest { ImageId = options.ImageId, InstanceType = InstanceType.T3Micro, MinCount = 1, MaxCount = 1 })).Reservation.Instances[0].InstanceId;

        var up = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, TargetDeploymentName = fleet, DesiredReplicas = 3, InstanceType = "t3.micro" });
        Assert.True(up.Success, up.Message);
        Assert.Equal("[AWS_EC2_SDK]", up.ProviderAttribution);
        Assert.Equal((0, 3), (up.PreviousReplicas, up.CurrentReplicas));

        var same = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, TargetDeploymentName = fleet, DesiredReplicas = 3, InstanceType = "t3.micro" });
        Assert.Equal((3, 3), (same.PreviousReplicas, same.CurrentReplicas));

        var down = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, TargetDeploymentName = fleet, DesiredReplicas = 1, InstanceType = "t3.micro" });
        Assert.True(down.Success, down.Message);
        Assert.Equal((3, 1), (down.PreviousReplicas, down.CurrentReplicas));

        var zero = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, TargetDeploymentName = fleet, DesiredReplicas = 0, InstanceType = "t3.micro" });
        Assert.Equal((1, 0), (zero.PreviousReplicas, zero.CurrentReplicas));

        var other = await ec2.DescribeInstancesAsync(new DescribeInstancesRequest { InstanceIds = [bystander] });
        Assert.NotEqual(InstanceStateName.Terminated, other.Reservations[0].Instances[0].State.Name);
        await ec2.TerminateInstancesAsync(new TerminateInstancesRequest { InstanceIds = [bystander] });
    }

    [Fact]
    public async Task An_Aws_Error_Is_Reported_Not_Thrown()
    {
        if (string.IsNullOrWhiteSpace(EmulatorDir))
        {
            return;
        }

        using var ec2 = EmulatorClient(EmulatorDir, secretOverride: "wrong-secret");
        var orchestrator = new InfraOrchestratorService(new AwsEc2FleetProvisioner(ec2, new AwsEc2FleetOptions { Enabled = true, ImageId = "ami-0123456789abcdef0" }));

        var result = await orchestrator.ScaleAsync(new CloudScaleRequest { Provider = CloudProviderType.AwsEc2, TargetDeploymentName = "tum-it-badauth", DesiredReplicas = 1, InstanceType = "t3.micro" });

        Assert.False(result.Success);
        Assert.Equal("[AWS_EC2_ERROR]", result.ProviderAttribution);
    }

    private static AmazonEC2Client EmulatorClient(string dir, string? secretOverride = null)
    {
        var creds = Ini(Path.Combine(dir, "emulator_credentials"));
        var config = Ini(Path.Combine(dir, "config"));
        var ec2Config = new AmazonEC2Config
        {
            ServiceURL = config["endpoint_url"],
            AuthenticationRegion = config["region"],
            MaxErrorRetry = 0,
            HttpClientFactory = new TrustCaHttpClientFactory(Path.Combine(dir, "ca.pem"))
        };
        return new AmazonEC2Client(new BasicAWSCredentials(creds["aws_access_key_id"], secretOverride ?? creds["aws_secret_access_key"]), ec2Config);
    }

    private static Dictionary<string, string> Ini(string path) => File.ReadAllLines(path)
        .Select(l => l.Split('=', 2))
        .Where(p => p.Length == 2 && !string.IsNullOrWhiteSpace(p[1]))
        .ToDictionary(p => p[0].Trim(), p => p[1].Trim());

    /// <summary>Trusts only the emulator's self-signed CA (on Windows the SDK ignores SSL_CERT_FILE).</summary>
    private sealed class TrustCaHttpClientFactory(string caPath) : HttpClientFactory
    {
        public override HttpClient CreateHttpClient(IClientConfig clientConfig)
        {
            var ca = X509Certificate2.CreateFromPem(File.ReadAllText(caPath));
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                {
                    if (cert == null)
                    {
                        return false;
                    }

                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(ca);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(cert);
                }
            };
            return new HttpClient(handler);
        }
    }
}
