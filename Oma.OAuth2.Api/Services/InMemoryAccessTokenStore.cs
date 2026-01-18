using System.Collections.Concurrent;
using System.Security.Cryptography;

using Microsoft.IdentityModel.Tokens;

using Oma.OAuth2.Api.Models;

namespace Oma.OAuth2.Api.Services;

public sealed class InMemoryAccessTokenStore(ILogger<InMemoryAccessTokenStore> logger) : IAccessTokenStore
{
    private readonly ConcurrentDictionary<string, AccessTokenRecord> _tokens = new();
    private readonly ILogger<InMemoryAccessTokenStore> _logger = logger;

    public ValueTask StoreAsync(string jti, string rawAuthorizationCode, DateTimeOffset expiresAt, CancellationToken ct)
    {
        _tokens[jti] = new() { Jti = jti, AuthorizationCodeHash = HashCode(rawAuthorizationCode), ExpiresAt = expiresAt };
        return ValueTask.CompletedTask;
    }

    public ValueTask<int> RevokeByAuthorizationCodeAsync(string rawAuthorizationCode, CancellationToken ct)
    {
        var authorizationCodeHash = HashCode(rawAuthorizationCode);
        var revoked = 0;


        foreach (var (k, v) in _tokens)
        {
            if (v.AuthorizationCodeHash == authorizationCodeHash)
            {
                if (_tokens.TryRemove(k, out _))
                {
                    revoked++;
                }
            }
        }

        return ValueTask.FromResult(revoked);
    }

    public ValueTask<bool> Contains(string jti, CancellationToken ct)
    {
        return ValueTask.FromResult(_tokens.ContainsKey(jti));
    }

    public int PurgeExpired(DateTimeOffset nowUtc)
    {
        var removed = 0;

        foreach (var (k, v) in _tokens)
        {
            if (v.ExpiresAt <= nowUtc)
            {
                if (_tokens.TryRemove(k, out _))
                    removed++;
            }
        }

        return removed;
    }

    public static string HashCode(string rawAuthorizationCode)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(rawAuthorizationCode);
        var hash = SHA256.HashData(bytes);
        return Base64UrlEncoder.Encode(hash);
    }
}