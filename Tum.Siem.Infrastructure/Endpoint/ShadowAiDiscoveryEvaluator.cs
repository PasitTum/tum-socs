using System.Text.RegularExpressions;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Evaluates endpoint process and listening-socket inventory for unauthorized or exposed
/// local LLM daemons, MCP servers, and AI agent frameworks (TS-47).
/// </summary>
public static partial class ShadowAiDiscoveryEvaluator
{
    private const int OllamaDefaultPort = 11434;

    private sealed record RuntimeMatch(
        string Runtime,
        string Category,
        int? DefaultPort,
        string MitreTechnique,
        bool IsHttpMcpHint);

    [GeneratedRegex(@"--port(?:=|\s+)(\d{2,5})", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex PortFlagRegex();

    public static IReadOnlyList<ShadowAiFindingDto> Evaluate(AgentInventorySnapshotDto? inventory)
    {
        if (inventory == null) return Array.Empty<ShadowAiFindingDto>();

        var ports = inventory.ListeningPorts ?? Array.Empty<InventoryPortDto>();
        var processes = inventory.Processes ?? Array.Empty<InventoryProcessDto>();
        var detectedAt = inventory.ReceivedAtUtc == default ? DateTimeOffset.UtcNow : inventory.ReceivedAtUtc;

        var findings = new List<ShadowAiFindingDto>();
        var matchedPorts = new HashSet<int>();
        var dedupKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var proc in processes)
        {
            var match = MatchProcess(proc);
            if (match == null) continue;

            int? explicitPort = ExtractPortFromCommandLine(proc.CommandLine);
            InventoryPortDto? boundPort = FindListeningPort(ports, explicitPort ?? match.DefaultPort);

            bool hasSocket = boundPort != null;
            bool isExposed = hasSocket && !IsLoopbackAddress(boundPort!.LocalAddress);

            if (hasSocket)
            {
                matchedPorts.Add(boundPort!.LocalPort);
            }

            (string severity, int riskScore) = ScoreFinding(isExposed, hasSocket, match.IsHttpMcpHint);

            string evidence = hasSocket
                ? $"Process '{proc.Name}' (PID {proc.Pid}) bound to {boundPort!.LocalAddress}:{boundPort.LocalPort}/{boundPort.Protocol}"
                : $"Process '{proc.Name}' (PID {proc.Pid}) matched {match.Runtime} signature";

            string dedupKey = $"{match.Runtime}|{proc.Pid}|{boundPort?.LocalPort}";
            if (!dedupKeys.Add(dedupKey)) continue;

            findings.Add(new ShadowAiFindingDto
            {
                AgentId = inventory.AgentId,
                Hostname = inventory.Hostname,
                Runtime = match.Runtime,
                Category = match.Category,
                Severity = severity,
                RiskScore = riskScore,
                Pid = proc.Pid,
                ProcessName = proc.Name,
                ExecutablePath = proc.ExecutablePath,
                CommandLine = proc.CommandLine,
                ListeningAddress = boundPort?.LocalAddress,
                ListeningPort = boundPort?.LocalPort,
                Protocol = boundPort?.Protocol,
                IsExposedNonLoopback = isExposed,
                MitreTechnique = match.MitreTechnique,
                Evidence = evidence,
                DetectedAtUtc = detectedAt
            });
        }

        // Dedicated Ollama port fallback when process list was truncated or lacked cmdline visibility.
        // Generic ports (8000, 8080, 1234, 7860) are intentionally NOT flagged without process/cmdline proof
        // to avoid false positives on nginx, dotnet, node, or standard web servers.
        foreach (var port in ports)
        {
            if (port.LocalPort != OllamaDefaultPort || matchedPorts.Contains(port.LocalPort)) continue;

            bool isExposed = !IsLoopbackAddress(port.LocalAddress);
            (string severity, int riskScore) = ScoreFinding(isExposed, hasSocket: true, isHttpMcpHint: false);

            findings.Add(new ShadowAiFindingDto
            {
                AgentId = inventory.AgentId,
                Hostname = inventory.Hostname,
                Runtime = "Ollama",
                Category = "LocalLlmDaemon",
                Severity = severity,
                RiskScore = riskScore,
                ListeningAddress = port.LocalAddress,
                ListeningPort = port.LocalPort,
                Protocol = port.Protocol,
                IsExposedNonLoopback = isExposed,
                MitreTechnique = "T1588.002",
                Evidence = $"Dedicated Ollama port {port.LocalAddress}:{port.LocalPort}/{port.Protocol} is listening",
                DetectedAtUtc = detectedAt
            });
        }

        return findings
            .OrderByDescending(f => f.RiskScore)
            .ThenBy(f => f.Runtime, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static RuntimeMatch? MatchProcess(InventoryProcessDto proc)
    {
        string name = (proc.Name ?? string.Empty).Trim();
        string exe = (proc.ExecutablePath ?? string.Empty).Trim();
        string cmd = (proc.CommandLine ?? string.Empty).Trim();
        string combined = $"{name} {exe} {cmd}".ToLowerInvariant();

        if (string.IsNullOrWhiteSpace(combined)) return null;

        // MCP servers first (often hosted via node/npx/python/uvx)
        bool hasMcpIndicator =
            combined.Contains("@modelcontextprotocol/", StringComparison.Ordinal) ||
            combined.Contains("mcp-server", StringComparison.Ordinal) ||
            combined.Contains("fastmcp", StringComparison.Ordinal) ||
            combined.Contains("mcp run", StringComparison.Ordinal) ||
            combined.Contains("mcp-proxy", StringComparison.Ordinal) ||
            (ContainsToken(combined, "mcp") &&
             (combined.Contains("--transport sse", StringComparison.Ordinal) ||
              combined.Contains("--transport streamable-http", StringComparison.Ordinal) ||
              combined.Contains("--transport stdio", StringComparison.Ordinal)));

        if (hasMcpIndicator)
        {
            bool isHttpMcp =
                combined.Contains("sse", StringComparison.Ordinal) ||
                combined.Contains("streamable-http", StringComparison.Ordinal) ||
                combined.Contains("mcp-proxy", StringComparison.Ordinal);

            return new RuntimeMatch("MCP Server", "McpServer", null, "AML.T0051", isHttpMcp);
        }

        if (ContainsToken(name.ToLowerInvariant(), "ollama") ||
            combined.Contains("ollama serve", StringComparison.Ordinal) ||
            combined.Contains("/ollama", StringComparison.Ordinal) ||
            combined.Contains("\\ollama", StringComparison.Ordinal))
        {
            return new RuntimeMatch("Ollama", "LocalLlmDaemon", OllamaDefaultPort, "T1588.002", false);
        }

        if (ContainsToken(name.ToLowerInvariant(), "vllm") ||
            combined.Contains("vllm serve", StringComparison.Ordinal) ||
            combined.Contains("vllm.entrypoints", StringComparison.Ordinal))
        {
            return new RuntimeMatch("vLLM", "LocalLlmDaemon", 8000, "T1588.002", false);
        }

        if (combined.Contains("llama-server", StringComparison.Ordinal) ||
            combined.Contains("llama.cpp", StringComparison.Ordinal) ||
            (combined.Contains(".gguf", StringComparison.Ordinal) &&
             (combined.Contains("--model", StringComparison.Ordinal) || combined.Contains(" -m ", StringComparison.Ordinal))))
        {
            return new RuntimeMatch("llama.cpp", "LocalLlmDaemon", 8080, "T1588.002", false);
        }

        if (combined.Contains("local-ai", StringComparison.Ordinal) ||
            ContainsToken(name.ToLowerInvariant(), "localai"))
        {
            return new RuntimeMatch("LocalAI", "LocalLlmDaemon", 8080, "T1588.002", false);
        }

        if (combined.Contains("lmstudio", StringComparison.Ordinal) ||
            combined.Contains("lm studio", StringComparison.Ordinal) ||
            (ContainsToken(name.ToLowerInvariant(), "lms") && combined.Contains(".lmstudio", StringComparison.Ordinal)))
        {
            return new RuntimeMatch("LM Studio", "LocalLlmDaemon", 1234, "T1588.002", false);
        }

        if (combined.Contains("langflow", StringComparison.Ordinal))
        {
            return new RuntimeMatch("Langflow", "AgentFramework", 7860, "AML.T0051", false);
        }

        if (combined.Contains("open-webui", StringComparison.Ordinal) ||
            combined.Contains("open_webui", StringComparison.Ordinal))
        {
            return new RuntimeMatch("Open WebUI", "AgentFramework", 8080, "AML.T0051", false);
        }

        if (combined.Contains("crewai", StringComparison.Ordinal))
        {
            return new RuntimeMatch("CrewAI", "AgentFramework", null, "AML.T0051", false);
        }

        if (combined.Contains("autogpt", StringComparison.Ordinal))
        {
            return new RuntimeMatch("AutoGPT", "AgentFramework", null, "AML.T0051", false);
        }

        return null;
    }

    private static bool ContainsToken(string text, string token)
    {
        if (string.IsNullOrEmpty(text)) return false;
        int idx = 0;
        while ((idx = text.IndexOf(token, idx, StringComparison.Ordinal)) >= 0)
        {
            bool leftOk = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
            int end = idx + token.Length;
            bool rightOk = end >= text.Length || !char.IsLetterOrDigit(text[end]);
            if (leftOk && rightOk) return true;
            idx = end;
        }
        return false;
    }

    private static int? ExtractPortFromCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var m = PortFlagRegex().Match(commandLine);
        if (m.Success && int.TryParse(m.Groups[1].Value, out int port) && port is > 0 and <= 65535)
        {
            return port;
        }
        return null;
    }

    private static InventoryPortDto? FindListeningPort(IReadOnlyList<InventoryPortDto> ports, int? targetPort)
    {
        if (targetPort is null or <= 0) return null;

        // Prefer non-loopback binding if multiple sockets share the same port
        InventoryPortDto? loopbackFallback = null;
        foreach (var port in ports)
        {
            if (port.LocalPort != targetPort.Value) continue;
            if (!IsLoopbackAddress(port.LocalAddress)) return port;
            loopbackFallback ??= port;
        }
        return loopbackFallback;
    }

    public static bool IsLoopbackAddress(string? localAddress)
    {
        if (string.IsNullOrWhiteSpace(localAddress)) return false;
        string trimmed = localAddress.Trim().Trim('[', ']');
        return string.Equals(trimmed, "127.0.0.1", StringComparison.Ordinal) ||
               string.Equals(trimmed, "::1", StringComparison.Ordinal) ||
               string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("127.", StringComparison.Ordinal);
    }

    private static (string Severity, int RiskScore) ScoreFinding(
        bool isExposedNonLoopback,
        bool hasSocket,
        bool isHttpMcpHint)
    {
        if (isExposedNonLoopback) return ("Critical", 90);
        if (hasSocket || isHttpMcpHint) return ("High", 70);
        return ("Warning", 50);
    }
}
