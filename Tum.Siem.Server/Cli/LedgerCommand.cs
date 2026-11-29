// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Server.Cli;

/// <summary>
/// Offline ledger maintenance, run instead of the web host:
/// <c>dotnet Tum.Siem.Server.dll ledger scrub-raw-pii --storage &lt;dir&gt; (--backup &lt;dir&gt; | --dry-run)</c>.
/// Exit codes: 0 success, 1 aborted (nothing changed or changes restored), 2 usage error.
/// </summary>
public static class LedgerCommand
{
    public const string Name = "ledger";

    private const string Usage = """
        Usage:
          ledger scrub-raw-pii --storage <ledger-dir> --backup <empty-dir>
          ledger scrub-raw-pii --storage <ledger-dir> --dry-run

        Removes the legacy RawSnippet field (unmasked PII written by releases before the fix) from
        existing tumlog_*.jsonl files. The chain is verified before and after; files are backed up
        first and restored automatically if anything fails. STOP THE SERVER before running.
        If the ledger is HMAC-keyed, set the same key the server uses in the Siem__Ledger__HmacKey
        environment variable (base64); it is not accepted on the command line.
        """;

    public const string HmacKeyVariable = "Siem__Ledger__HmacKey";

    public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken = default)
    {
        if (args.Length == 0 || args[0] != "scrub-raw-pii")
        {
            await stderr.WriteLineAsync(Usage);
            return 2;
        }

        string? storage = null;
        string? backup = null;
        bool dryRun = false;
        for (int i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--storage" when i + 1 < args.Length:
                    storage = args[++i];
                    break;
                case "--backup" when i + 1 < args.Length:
                    backup = args[++i];
                    break;
                case "--dry-run":
                    dryRun = true;
                    break;
                default:
                    await stderr.WriteLineAsync($"Unknown or incomplete argument '{args[i]}'.{Environment.NewLine}{Usage}");
                    return 2;
            }
        }

        bool hasBackup = backup != null;
        if (storage == null || hasBackup == dryRun) // exactly one of --backup / --dry-run
        {
            await stderr.WriteLineAsync($"Specify --storage and exactly one of --backup or --dry-run.{Environment.NewLine}{Usage}");
            return 2;
        }

        byte[]? hmacKey = null;
        string? encodedKey = Environment.GetEnvironmentVariable(HmacKeyVariable);
        if (!string.IsNullOrWhiteSpace(encodedKey))
        {
            try
            {
                hmacKey = Convert.FromBase64String(encodedKey);
            }
            catch (FormatException)
            {
                await stderr.WriteLineAsync($"{HmacKeyVariable} must be base64.");
                return 2;
            }
        }

        LedgerScrubResult result;
        try
        {
            result = await new LedgerPiiScrubber(storage, hmacKey: hmacKey).ScrubAsync(backup, dryRun, cancellationToken);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            await stderr.WriteLineAsync(ex.Message);
            return 1;
        }

        var output = result.Succeeded ? stdout : stderr;
        await output.WriteLineAsync(result.Message);
        await output.WriteLineAsync($"files scanned: {result.FilesScanned}, files changed: {result.FilesChanged}, lines changed: {result.LinesChanged}");
        if (result.RemovedCheckpoints.Count > 0)
        {
            await output.WriteLineAsync($"replication checkpoints reset (columnar stores will re-sync): {string.Join(", ", result.RemovedCheckpoints)}");
        }

        return result.Succeeded ? 0 : 1;
    }
}
