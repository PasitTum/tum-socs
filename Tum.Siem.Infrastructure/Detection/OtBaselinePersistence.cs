// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Keeps OT drift baselines across restarts, so a device does not relearn for 30 samples after every deploy: the
/// control-plane store (setting <see cref="SettingKey"/>) when PostgreSQL is configured, else a JSON file next to the
/// ledger. Loaded at start, saved every minute and on stop.
/// </summary>
public sealed class OtBaselinePersistence : BackgroundService
{
    public const string SettingKey = "ot.drift.baselines";

    private readonly OtDriftDetector _detector;
    private readonly IControlPlaneStore? _store;
    private readonly string _file;
    private readonly ILogger<OtBaselinePersistence> _logger;
    private bool _restored;

    /// <summary>Whether the saved baselines were read successfully; nothing is saved before that (it would overwrite them).</summary>
    public bool Restored => _restored;

    public OtBaselinePersistence(OtDriftDetector detector, IControlPlaneStore? store, string fallbackFile, ILogger<OtBaselinePersistence> logger)
    {
        _detector = detector;
        _store = store;
        _file = fallbackFile;
        _logger = logger;
    }

    public void LoadNow()
    {
        if (_restored)
        {
            return;
        }

        try
        {
            string? json = _store != null ? _store.LoadSettingJson(SettingKey)?.SettingValueJson : File.Exists(_file) ? File.ReadAllText(_file) : null;
            if (!string.IsNullOrWhiteSpace(json) && AotJson.Deserialize<List<OtBaseline>>(json) is { } baselines)
            {
                _detector.Load(baselines);   // merged with anything learned meanwhile
            }

            _restored = true;   // read succeeded (an empty store counts)
        }
        catch (Exception ex) when (ex is not OperationCanceledException)   // incl. ControlPlanePersistenceException: never stops the host
        {
            _logger.LogWarning(ex, "OT drift baselines could not be loaded; devices relearn");
        }
    }

    public void SaveNow()
    {
        if (!_restored)
        {
            return;   // the stored baselines were never read: saving now would replace them with partial state
        }

        try
        {
            string json = AotJson.Serialize(_detector.Baselines().ToList());
            if (_store != null)
            {
                _store.UpsertSettingJson(SettingKey, json, "ot-drift", DateTimeOffset.UtcNow);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_file))!);
                File.WriteAllText(_file + ".tmp", json);
                File.Move(_file + ".tmp", _file, overwrite: true);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)   // a store outage is logged and retried next tick
        {
            _logger.LogWarning(ex, "OT drift baselines could not be saved");
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LoadNow();
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                LoadNow();   // retries a failed start-up restore; a no-op once restored
                SaveNow();
            }
        }
        catch (OperationCanceledException)
        {
        }

        SaveNow();
    }
}
