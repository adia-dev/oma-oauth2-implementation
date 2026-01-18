using System.Security.Claims;

namespace Oma.OAuth2.Api.Extensions;

public static class ClaimsPrincipalExtensions
{
    public static IReadOnlySet<string> GetScopes(this ClaimsPrincipal user)
    {
        var scope = user.FindFirst("scope")?.Value;
        if (string.IsNullOrWhiteSpace(scope))
            return new HashSet<string>(StringComparer.Ordinal);

        return scope
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet(StringComparer.Ordinal);
    }

    public static bool HasScope(this ClaimsPrincipal user, string required)
        => user.GetScopes().Contains(required);
}
