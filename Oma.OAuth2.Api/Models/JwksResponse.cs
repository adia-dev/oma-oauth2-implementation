using Microsoft.IdentityModel.Tokens;

namespace Oma.OAuth2.Api.Models;

public sealed record JwksResponse
{
    public required JsonWebKey[] Keys { get; set; }
}