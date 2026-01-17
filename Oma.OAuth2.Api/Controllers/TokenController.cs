using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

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
    IRsaKeyStore rsaKeyStore,
    ILogger<TokenController> logger,
    IOptions<AuthorizationServerMetadata> options) : ControllerBase
{
    private readonly AuthorizationServerMetadata _meta = options.Value;
    private readonly IAuthCodeStore _store = authCodeStore;
    private readonly ILogger<TokenController> _logger = logger;

    [HttpPost]
    public async Task<IActionResult> Token([FromForm] TokenRequestParams p, CancellationToken ct)
    {
        var record = await _store.TryConsumeAsync(p.Code, ct);
        if (record is null)
        {
            return BadRequest(new
            {
                error = "invalid_grant",
                error_description = "The authorization code is not found or has expired."
            });
        }

        var now = DateTimeOffset.UtcNow;
        var issuer = _meta.Issuer;

        var audience = "resource-api";

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, record.Subject ?? "user-123"),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new("scope", string.Join(' ', record.Scopes)),
        };

        var signingCredentials = new SigningCredentials(
            rsaKeyStore.SigningKey,
            SecurityAlgorithms.RsaSha256);

        var jwt = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            notBefore: now.UtcDateTime,
            expires: now.AddMinutes(15).UtcDateTime,
            signingCredentials: signingCredentials);

        var accessToken = new JwtSecurityTokenHandler().WriteToken(jwt);
        var idToken = CreateIModelsken(record, issuer, rsaKeyStore.SigningKey);

        return Ok(new
        {
            access_token = accessToken,
            id_token = idToken,
            token_type = "Bearer",
            expires_in = 900
        });
    }

    private string CreateIModelsken(
    AuthorizationCodeRecord record,
    string issuer,
    SecurityKey signingKey)
    {
        var now = DateTimeOffset.UtcNow;

        var claims = new List<Claim>
    {
        new(JwtRegisteredClaimNames.Sub, record.Subject),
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
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.RsaSha256),
            IncludeKeyIdInHeader = true,
        };

        var handler = new JsonWebTokenHandler();
        return handler.CreateToken(descriptor);
    }
}