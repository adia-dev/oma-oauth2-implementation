using Oma.OAuth2.Api.Models;

namespace Oma.OAuth2.Api.Services;

public interface IAuthCodeStore
{
    ValueTask StoreAsync(AuthorizationCodeRecord record, CancellationToken ct);
    ValueTask<AuthorizationCodeRecord?> TryConsumeAsync(string rawAuthorizationCode, CancellationToken ct);

    int PurgeExpired(DateTimeOffset nowUtc);
}
