using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

using Oma.OAuth2.Api.Keys;
using Oma.OAuth2.Api.Models;
using Oma.OAuth2.Api.Services;

using JwtRegisteredClaimNames = System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames;

namespace Oma.OAuth2.Api.Controllers;

[ApiController]
[Route("/token")]
[Consumes("application/x-www-form-urlencoded")]
public sealed class TokenController(
    IAuthCodeStore authCodeStore,
    IAccessTokenStore accessTokenStore,
    IRsaKeyStore rsaKeyStore,
    IOptions<AuthorizationServerMetadata> options,
    ILogger<TokenController> logger,
    IOptions<OIDCClient> clientOptions) : ControllerBase
{
    private readonly AuthorizationServerMetadata _meta = options.Value;
    private readonly IAuthCodeStore _authCodeStore = authCodeStore;
    private readonly IAccessTokenStore _accessTokenStore = accessTokenStore;
    private readonly OIDCClient _clientOptions = clientOptions.Value;
    private readonly ILogger<TokenController> _logger = logger;

    [HttpPost]
    public async Task<IActionResult> Token([FromForm] TokenRequestParams p, CancellationToken ct)
    {
        if (p.ClientId != _clientOptions.ClientId)
        {
            HttpContext.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_client\"";
            return BadRequest(new { error = "invalid_client" });
        }

        if (!string.IsNullOrEmpty(p.ClientSecret) && p.ClientSecret != _clientOptions.ClientSecret)
        {
            HttpContext.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_client\"";
            return BadRequest(new { error = "invalid_client" });
        }

        // for testing purposes allow the 'http://192.168.1.53:8181/api/v1/callback' redirect uri
        if (p.RedirectUri != _clientOptions.RedirectUri && p.RedirectUri != "http://192.168.1.53:8181/api/v1/callback")
        {
            return BadRequest(new { error = "invalid_request", error_description = "The redirect uri doesn't match the one registered for this client." });
        }

        var record = await _authCodeStore.TryConsumeAsync(p.Code, ct);
        if (record is null)
        {
            var revoked = await _accessTokenStore.RevokeByAuthorizationCodeAsync(p.Code, ct);
            _logger.LogInformation($"Authorization code invalid, revoked: {revoked} access tokens.");

            return BadRequest(new
            {
                error = "invalid_grant",
                error_description = "The authorization code is not found or has expired."
            });
        }

        if (!string.IsNullOrEmpty(record.CodeChallenge))
        {
            _logger.LogInformation("Authorization request initiated with PKCE, should check the code challenge against the code verifier. {}", p.CodeVerifier);
            if (string.IsNullOrEmpty(p.CodeVerifier))
            {
                HttpContext.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_request\"";
                return BadRequest(new { error = "invalid_request", error_description = "Authorization request initiated with PKCE, missing code_verifier parameter." });
            }

            if (!CheckPkceS256(record.CodeChallenge, p.CodeVerifier))
            {
                HttpContext.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_request\"";
                return BadRequest(new { error = "invalid_request", error_description = "Authorization request initiated with PKCE failed, code_verifier not matching the code challenge." });
            }
        }

        var now = DateTimeOffset.UtcNow;
        var issuer = _meta.Issuer;

        var signingCredentials = new SigningCredentials(
            rsaKeyStore.SigningKey,
            SecurityAlgorithms.RsaSha256);

        var jti = Guid.NewGuid().ToString("N");
        string accessToken = CreateAccessToken(jti, now, record, issuer, signingCredentials);

        await _accessTokenStore.StoreAsync(jti, p.Code, now.AddMinutes(15), ct);

        string? idToken = null;
        if (record.Scopes.Contains("openid"))
        {
            idToken = CreateIdToken(record, issuer, signingCredentials);
        }

        return Ok(new TokenResponse()
        {
            AccessToken = accessToken,
            IdToken = idToken,
            TokenType = "Bearer",
            ExpiresIn = 900,
            State = record.State
        });
    }

    private static string CreateAccessToken(string jti, DateTimeOffset now, AuthorizationCodeRecord record, string issuer, SigningCredentials signingCredentials)
    {
        var audience = "lab-api";
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, record.Subject ?? "user-123"),
            new(JwtRegisteredClaimNames.Jti, jti),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new("scope", string.Join(' ', record.Scopes)),
        };

        var jwt = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            notBefore: now.UtcDateTime,
            expires: now.AddMinutes(15).UtcDateTime,
            signingCredentials: signingCredentials);

        var accessToken = new JwtSecurityTokenHandler().WriteToken(jwt);
        return accessToken;
    }

    private static string CreateIdToken(AuthorizationCodeRecord record, string issuer, SigningCredentials signingCredentials)
    {
        var now = DateTimeOffset.UtcNow;

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, record.Subject ?? "user-123"),
            new(JwtRegisteredClaimNames.Iss, issuer),
            new(JwtRegisteredClaimNames.Aud, record.ClientId),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new("nonce", record.Nonce ?? string.Empty)
        };

        if (record.AuthTimeUtc is not null)
        {
            claims.Add(new("auth_time",
                ((DateTimeOffset)record.AuthTimeUtc).ToUnixTimeSeconds().ToString(),
                ClaimValueTypes.Integer64));
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = record.ClientId,
            Subject = new ClaimsIdentity(claims),
            Expires = now.AddMinutes(5).UtcDateTime,
            SigningCredentials = signingCredentials,
            IncludeKeyIdInHeader = true,
        };

        var handler = new JsonWebTokenHandler();
        return handler.CreateToken(descriptor);
    }

    private bool CheckPkceS256(string codeChallenge, string codeVerifier)
    {
        if (!IsValidVerifier(codeVerifier))
            return false;

        byte[] verifierBytes = Encoding.ASCII.GetBytes(codeVerifier);
        byte[] hash = SHA256.HashData(verifierBytes);

        string computedChallenge = Base64UrlEncodeNoPadding(hash);

        byte[] a = Encoding.ASCII.GetBytes(codeChallenge);
        byte[] b = Encoding.ASCII.GetBytes(computedChallenge);

        _logger.LogInformation("{}", a);
        _logger.LogInformation("{}", b);

        _logger.LogDebug("PKCE check method={Method} challengeLen={Len}", "S256", codeChallenge.Length);


        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static string Base64UrlEncodeNoPadding(ReadOnlySpan<byte> data)
    {
        string base64 = Convert.ToBase64String(data);
        return base64.Replace('+', '-')
                     .Replace('/', '_')
                     .TrimEnd('=');
    }

    private static bool IsValidVerifier(string v)
    {
        if (v.Length is < 43 or > 128) return false;

        foreach (char c in v)
        {
            bool ok =
                (c >= 'a' && c <= 'z') ||
                (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') ||
                c is '-' or '.' or '_' or '~';

            if (!ok) return false;
        }
        return true;
    }
}