using System.Text.Json.Serialization;

namespace Oma.OAuth2.Api.Models;

public record AuthorizationServerMetadata
{
    [JsonPropertyName("issuer")]
    public required string Issuer { get; init; }

    [JsonPropertyName("authorization_endpoint")]
    public required string AuthorizationEndpoint { get; init; }

    [JsonPropertyName("token_endpoint")]
    public required string TokenEndpoint { get; init; }

    [JsonPropertyName("userinfo_endpoint")]
    public required string UserInfoEndpoint { get; init; }

    [JsonPropertyName("scopes_supported")]
    public string[] ScopesSupported { get; init; } = [];

    [JsonPropertyName("response_types_supported")]
    public required string[] ResponseTypesSupported { get; init; } = ["code", "token"];

    [JsonPropertyName("jwks_uri")]
    public required string JwksUri { get; init; }
}