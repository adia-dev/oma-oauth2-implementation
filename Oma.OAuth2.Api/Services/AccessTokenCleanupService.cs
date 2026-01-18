using Oma.OAuth2.Api.Services;

internal sealed class AccessTokenCleanupService(IAccessTokenStore store, ILogger<AccessTokenCleanupService> logger) : BackgroundService
{
    private readonly IAccessTokenStore _store = store;
    private readonly ILogger<AccessTokenCleanupService> _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var period = TimeSpan.FromSeconds(30);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var removed = _store.PurgeExpired(DateTimeOffset.UtcNow);
                if (removed > 0)
                    _logger.LogInformation("Purged {Count} expired access token.", removed);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Access token purge failed.");
            }

            await Task.Delay(period, stoppingToken);
        }
    }
}