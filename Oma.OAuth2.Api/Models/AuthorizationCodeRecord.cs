namespace Oma.OAuth2.Api.Models;

public sealed record AuthorizationCodeRecord
{
    public required string CodeHash { get; init; }
    public required string ClientId { get; init; }
    public required string RedirectUri { get; init; }
    public string[] Scopes { get; init; } = [];
    public string Nonce { get; init; } = string.Empty;
    public string Subject { get; init; } = string.Empty;
    public DateTimeOffset ExpiresAt { get; init; } = DateTimeOffset.UtcNow.AddMinutes(1);
    public DateTimeOffset? AuthTimeUtc { get; set; }
}