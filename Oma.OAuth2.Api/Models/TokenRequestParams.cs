using Microsoft.AspNetCore.Mvc;

namespace Oma.OAuth2.Api.Models;

public sealed record TokenRequestParams
{
    [FromForm(Name = "grant_type")]
    public required string GrantType { get; init; }

    [FromForm(Name = "code")]
    public required string Code { get; init; }

    [FromForm(Name = "redirect_uri")]
    public required string RedirectUri { get; init; }

    [FromForm(Name = "client_id")]
    public required string ClientId { get; init; }

    [FromForm(Name = "client_secret")]
    public string? ClientSecret { get; init; }

    [FromForm(Name = "code_verifier")]
    public string? CodeVerifier { get; init; }
}