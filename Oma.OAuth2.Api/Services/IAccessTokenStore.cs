namespace Oma.OAuth2.Api.Services;

public interface IAccessTokenStore
{
    ValueTask StoreAsync(string jti, string rawAuthorizationCode, DateTimeOffset expiresAt, CancellationToken ct);
    ValueTask<int> RevokeByAuthorizationCodeAsync(string rawAuthorizationCode, CancellationToken ct);
    ValueTask<bool> Contains(string jti, CancellationToken ct);

    int PurgeExpired(DateTimeOffset nowUtc);
}