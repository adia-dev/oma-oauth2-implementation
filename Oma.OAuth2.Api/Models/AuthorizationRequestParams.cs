using System.Text.Json.Serialization;

namespace Oma.OAuth2.Api.Models;

public sealed record AuthorizationRequestParams
{
    public required string RedirectUri { get; init; }
    public required string ClientId { get; init; }
    public string? Scope { get; init; }
    public string? State { get; init; }
    public string? Nonce { get; init; }
    public string? CodeChallenge { get; init; }
    public string? CodeChallengeMethod { get; init; }

    [JsonIgnore]
    public string[] Scopes => Scope?.Split(" ") ?? [];
}