using System.Security.Cryptography;

using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

using Oma.OAuth2.Api.Models;
using Oma.OAuth2.Api.Services;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Route("/authorize")]
public class AuthorizationController(IAuthCodeStore authCodeStore, ILogger<AuthorizationController> logger) : ControllerBase
{
    private readonly IAuthCodeStore _store = authCodeStore;
    private readonly ILogger<AuthorizationController> _logger = logger;

    [HttpGet]
    public async Task<IActionResult> Authorize([FromQuery] AuthorizationRequestParams authorizationRequestParams, CancellationToken ct)
    {
        var authorizationCode = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        var codeHash = InMemoryAuthCodeStore.HashCode(authorizationCode);

        _logger.LogInformation($"[AuthorizationController] Authorization code: {authorizationCode}, Hash: {codeHash}");

        var record = new AuthorizationCodeRecord
        {
            Subject = "user-123",
            CodeHash = codeHash,
            ClientId = authorizationRequestParams.ClientId,
            RedirectUri = authorizationRequestParams.RedirectUri,
            Nonce = authorizationRequestParams.Nonce,
            Scopes = authorizationRequestParams.Scopes
        };

        await _store.StoreAsync(record, ct);

        var redirect = QueryHelpers.AddQueryString(
                authorizationRequestParams.RedirectUri,
                new Dictionary<string, string?>
                {
                    ["code"] = authorizationCode,
                    ["nonce"] = authorizationRequestParams.Nonce,
                    ["state"] = authorizationRequestParams.State,
                });

        return Redirect(redirect);
    }
}