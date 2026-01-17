using Microsoft.AspNetCore.Mvc;

namespace Oma.OAuth2.Api.Models;

public sealed record TokenRequestParams
{
    [FromForm(Name = "grant_type")]
    public string GrantType { get; init; } = string.Empty;

    [FromForm(Name = "code")]
    public string Code { get; init; } = string.Empty;

    [FromForm(Name = "redirect_uri")]
    public string RedirectUri { get; init; } = string.Empty;
}