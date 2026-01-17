using System.Text.Json.Serialization;

using Microsoft.AspNetCore.Mvc;

namespace Oma.OAuth2.Api.Models;

public sealed record AuthorizationRequestParams
{
    [FromQuery(Name = "redirect_uri")]
    public string RedirectUri { get; init; } = string.Empty;

    [FromQuery(Name = "scope")]
    public string Scope { get; init; } = string.Empty;

    [FromQuery(Name = "state")]
    public string State { get; init; } = string.Empty;

    [FromQuery(Name = "nonce")]
    public string Nonce { get; init; } = string.Empty;

    [FromQuery(Name = "response_type")]
    public string ResponseType { get; init; } = string.Empty;

    [JsonIgnore]
    public string[] Scopes => Scope.Split(" ");

    [FromQuery(Name = "client_id")]
    public string ClientId { get; init; } = string.Empty;
}
