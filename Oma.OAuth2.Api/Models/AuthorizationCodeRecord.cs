namespace Oma.OAuth2.Api.Models;

public sealed record AuthorizationCodeRecord
{
    public required string AuthorizationCodeHash { get; init; }
    public required string ClientId { get; init; }
    public required string RedirectUri { get; init; }
    public string[] Scopes { get; init; } = [];
    public string? State { get; init; }
    public string? Nonce { get; init; }
    public string? Subject { get; init; }
    public string? CodeChallenge { get; init; }
    public string? CodeChallengeMethod { get; init; }

    public DateTimeOffset? AuthTimeUtc { get; set; }

    public DateTimeOffset ExpiresAt { get; init; } = DateTimeOffset.UtcNow.AddMinutes(1);
}
