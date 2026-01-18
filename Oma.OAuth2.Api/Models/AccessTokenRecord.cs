namespace Oma.OAuth2.Api.Models;

public sealed record AccessTokenRecord
{
    public required string AuthorizationCodeHash { get; init; }
    public required string Jti { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
}