using Oma.OAuth2.Api.Services;

internal sealed class AuthCodeCleanupService(IAuthCodeStore store, ILogger<AuthCodeCleanupService> logger) : BackgroundService
{
    private readonly IAuthCodeStore _store = store;
    private readonly ILogger<AuthCodeCleanupService> _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Lab cadence
        var period = TimeSpan.FromSeconds(30);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var removed = _store.PurgeExpired(DateTimeOffset.UtcNow);
                if (removed > 0)
                    _logger.LogInformation("Purged {Count} expired auth codes.", removed);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Auth code purge failed.");
            }

            await Task.Delay(period, stoppingToken);
        }
    }
}
