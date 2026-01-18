namespace Oma.OAuth2.Api.Models;

public sealed class OIDCClient
{
    public required string ClientId { get; set; }
    public string? ClientSecret { get; set; }
    public required string RedirectUri { get; set; }
}