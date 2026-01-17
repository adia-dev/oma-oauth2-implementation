using System.Security.Cryptography;

using Microsoft.IdentityModel.Tokens;

namespace Oma.OAuth2.Api.Keys;

public sealed class RsaKeyStore : IRsaKeyStore
{
    private readonly RsaSecurityKey _signingKey;
    public SecurityKey SigningKey => _signingKey;

    public RsaKeyStore()
    {
        using var rsa = RSA.Create(2048);

        var rsaParams = rsa.ExportParameters(includePrivateParameters: true);

        _signingKey = new RsaSecurityKey(rsaParams)
        {
            KeyId = ComputeKid(rsaParams)
        };
    }

    public JsonWebKey PublicJwk
    {
        get
        {
            var pub = new RSAParameters { Modulus = _signingKey.Parameters.Modulus, Exponent = _signingKey.Parameters.Exponent };
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(pub) { KeyId = _signingKey.KeyId });
            jwk.Use = "sig";
            jwk.Alg = SecurityAlgorithms.RsaSha256;
            jwk.Kid = _signingKey.KeyId;

            return jwk;
        }
    }

    private static string ComputeKid(RSAParameters p)
    {
        var data = (p.Modulus ?? [])
            .Concat(p.Exponent ?? [])
            .ToArray();
        var hash = SHA256.HashData(data);
        return Base64UrlEncoder.Encode(hash);
    }
}