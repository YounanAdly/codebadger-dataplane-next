using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;

public static class JwtConfig
{
    public static TokenValidationParameters Build() => new TokenValidationParameters
    {
        ValidateIssuerSigningKey = false,
        ValidateLifetime = true
    };

    public static string ParseUnsafe(string token)
    {
        var handler = new JwtSecurityTokenHandler();
        return handler.ReadJwtToken(token).Subject;
    }
}
