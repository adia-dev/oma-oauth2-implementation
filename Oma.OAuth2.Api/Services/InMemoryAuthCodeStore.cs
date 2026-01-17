using System.Collections.Concurrent;
using System.Security.Cryptography;

using Microsoft.IdentityModel.Tokens;

using Oma.OAuth2.Api.Models;

namespace Oma.OAuth2.Api.Services;

public sealed class InMemoryAuthCodeStore : IAuthCodeStore
{
    private readonly ConcurrentDictionary<string, AuthorizationCodeRecord> _codes = new();

    public ValueTask StoreAsync(AuthorizationCodeRecord record, CancellationToken ct)
    {
        _codes[record.CodeHash] = record;
        return ValueTask.CompletedTask;
    }

    public ValueTask<AuthorizationCodeRecord?> TryConsumeAsync(string rawCode, CancellationToken ct)
    {
        var codeHash = HashCode(rawCode);

        if (!_codes.TryRemove(codeHash, out var record))
            return ValueTask.FromResult<AuthorizationCodeRecord?>(null);

        if (record.ExpiresAt <= DateTimeOffset.UtcNow)
            return ValueTask.FromResult<AuthorizationCodeRecord?>(null);

        return ValueTask.FromResult<AuthorizationCodeRecord?>(record);
    }

    public int PurgeExpired(DateTimeOffset nowUtc)
    {
        var removed = 0;

        foreach (var (k, v) in _codes)
        {
            if (v.ExpiresAt <= nowUtc)
            {
                if (_codes.TryRemove(k, out _))
                    removed++;
            }
        }

        return removed;
    }

    public static string HashCode(string rawCode)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(rawCode);
        var hash = SHA256.HashData(bytes);
        return Base64UrlEncoder.Encode(hash);
    }
}