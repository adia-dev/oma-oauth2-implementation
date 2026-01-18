using System.Security.Cryptography;

using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

using Oma.OAuth2.Api.Models;
using Oma.OAuth2.Api.Services;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Route("/authorize")]
public class AuthorizationController(IAuthCodeStore authCodeStore,
                                     IOptions<OIDCClient> clientOptions,
                                     ILogger<AuthorizationController> logger) : ControllerBase
{
    private readonly IAuthCodeStore _store = authCodeStore;
    private readonly OIDCClient _clientOptions = clientOptions.Value;
    private readonly ILogger<AuthorizationController> _logger = logger;

    [AcceptVerbs("GET", "POST")]
    public async Task<IActionResult> Authorize(CancellationToken ct)
    {
        var values = new Dictionary<string, string?>(StringComparer.Ordinal);

        foreach (var kv in Request.Query)
            values[kv.Key] = kv.Value.ToString();

        if (Request.HasFormContentType)
        {
            var form = await Request.ReadFormAsync(ct);
            foreach (var kv in form)
                values[kv.Key] = kv.Value.ToString();
        }

        string? Get(string name) => values.TryGetValue(name, out var v) ? v : null;

        var req = new AuthorizationRequestParams
        {
            ClientId = Get("client_id") ?? "",
            RedirectUri = Get("redirect_uri") ?? "",
            Scope = Get("scope"),
            State = Get("state"),
            Nonce = Get("nonce"),
            CodeChallenge = Get("code_challenge"),
            CodeChallengeMethod = Get("code_challenge_method"),
        };

        var responseType = Get("response_type");
        return await AuthorizeInternal(responseType, req, ct);
    }

    private async Task<IActionResult> AuthorizeInternal(string? responseType, AuthorizationRequestParams authorizationRequestParams, CancellationToken ct)
    {
        if (authorizationRequestParams.ClientId != _clientOptions.ClientId)
        {
            return BadRequest(new { error = "invalid_client" });
        }

        // for testing purposes allow the 'http://192.168.1.53:8181/api/v1/callback' redirect uri
        if (authorizationRequestParams.RedirectUri != _clientOptions.RedirectUri && authorizationRequestParams.RedirectUri != "http://192.168.1.53:8181/api/v1/callback")
        {
            return BadRequest(new { error = "invalid_request", error_description = "The redirect uri doesn't match the one registered for this client." });
        }

        if (string.IsNullOrEmpty(responseType))
        {
            var errorRedirect = QueryHelpers.AddQueryString(
                    authorizationRequestParams.RedirectUri,
                    new Dictionary<string, string?>
                    {
                        ["error"] = "invalid_request",
                        ["error_description"] = "Missing response_type parameter value.",
                        ["state"] = authorizationRequestParams.State,
                    });
            return Redirect(errorRedirect);
        }

        if (responseType.Contains("token") && string.IsNullOrWhiteSpace(authorizationRequestParams.Nonce))
        {
            var errorRedirect = QueryHelpers.AddQueryString(
                    authorizationRequestParams.RedirectUri,
                    new Dictionary<string, string?>
                    {
                        ["error"] = "invalid_request",
                        ["error_description"] = "Missing nonce for a request issuing a token at the authorization endpoint.",
                        ["state"] = authorizationRequestParams.State,
                    });
            return Redirect(errorRedirect);
        }

        var authorizationCode = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        var authorizationCodeHash = InMemoryAuthCodeStore.HashCode(authorizationCode);

        _logger.LogInformation($"[AuthorizationController] Authorization code: {authorizationCode}, Hash: {authorizationCodeHash}");

        if (!string.IsNullOrEmpty(authorizationRequestParams.CodeChallenge))
        {
            _logger.LogInformation($"[AuthorizationController] Using PKCE: {authorizationRequestParams.CodeChallenge}");
        }

        var record = new AuthorizationCodeRecord
        {
            Subject = "user-123",
            AuthorizationCodeHash = authorizationCodeHash,
            ClientId = authorizationRequestParams.ClientId,
            RedirectUri = authorizationRequestParams.RedirectUri,
            State = authorizationRequestParams.State,
            Nonce = authorizationRequestParams.Nonce,
            Scopes = authorizationRequestParams.Scopes,
            CodeChallenge = authorizationRequestParams.CodeChallenge,
            CodeChallengeMethod = authorizationRequestParams.CodeChallengeMethod,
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