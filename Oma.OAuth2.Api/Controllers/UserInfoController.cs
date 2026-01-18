using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

using Oma.OAuth2.Api.Extensions;
using Oma.OAuth2.Api.Services;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Authorize]
[Route("/userinfo")]
[Produces("application/json")]
public class UserInfoController(IAccessTokenStore accessTokenStore) : ControllerBase
{
    private readonly IAccessTokenStore _accessTokenStore = accessTokenStore;

    [HttpGet]
    public Task<IActionResult> GetUserInfo(CancellationToken ct) => ExtractScopedUserInfoAndRespond(ct);

    [HttpPost]
    public Task<IActionResult> PostUserInfo(CancellationToken ct) => ExtractScopedUserInfoAndRespond(ct);

    private async Task<IActionResult> ExtractScopedUserInfoAndRespond(CancellationToken ct)
    {
        if (!await _accessTokenStore.Contains(User.FindFirst("jti")?.Value ?? "", ct))
        {
            HttpContext.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
            return Unauthorized();
        }

        var sub = User.FindFirst("sub")?.Value;
        if (string.IsNullOrEmpty(sub))
        {
            return Unauthorized();
        }

        var scopes = User.GetScopes();

        if (!scopes.Contains("openid"))
            return Forbid();

        var userinfo = ExtractScopedUserInfo(sub, scopes);
        return Ok(userinfo);
    }

    private static Dictionary<string, object?> ExtractScopedUserInfo(string sub, IReadOnlySet<string> scopes)
    {
        var userinfo = new Dictionary<string, object?>
        {
            { "sub", sub }
        };

        if (scopes.Contains("email"))
        {
            userinfo.Add("email", "admin@adia.dev");
            userinfo.Add("email_verified", true);
        }

        if (scopes.Contains("profile"))
        {
            userinfo.Add("name", "Admin");
            userinfo.Add("given_name", "Super");
            userinfo.Add("family_name", "Admin");
            userinfo.Add("middle_name", ".D");
            userinfo.Add("nickname", "S. Admin");
            userinfo.Add("preferred_username", "admin");
            userinfo.Add("profile", "https://adia.dev/about");
            userinfo.Add("picture", "https://64.media.tumblr.com/d4a20911acd66f47e122872da026bf29/5378d17fc150c4f2-3c/s1280x1920/1250f2636926ca14a08d467ebdfea57cf76d7e3f.jpg");
            userinfo.Add("website", "https://www.github.com/adia-dev");
            userinfo.Add("gender", "male");
            userinfo.Add("birthdate", "2000-08-31");
            userinfo.Add("zoneinfo", "Europe/Paris");
            userinfo.Add("locale", "fr-FR");
            userinfo.Add("updated_at", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        }

        if (scopes.Contains("phone"))
        {
            userinfo.Add("phone_number", "+33 7 12 34 56 78");
            userinfo.Add("phone_number_verified", true);
        }

        if (scopes.Contains("address"))
        {
            userinfo.Add("address", new
            {
                formatted = "123 Main Street, Anytown, CA 91234",
                street_address = "123 Main Street",
                locality = "Anytown",
                region = "CA",
                postal_code = "91234",
                country = "US"
            });
        }

        return userinfo;
    }

}