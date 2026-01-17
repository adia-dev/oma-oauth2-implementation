using Microsoft.IdentityModel.Tokens;

namespace Oma.OAuth2.Api.Keys;

public interface IRsaKeyStore
{
    SecurityKey SigningKey { get; }
    JsonWebKey PublicJwk { get; }
}
