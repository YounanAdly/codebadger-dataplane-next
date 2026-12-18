using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;

public static class JwtConfig
{
    public static TokenValidationParameters Build() => new TokenValidationParameters
    {
        ValidateIssuerSigningKey = true,
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        RequireSignedTokens = true
    };

    public static string ParseSafe(string token, TokenValidationParameters parameters)
    {
        var handler = new JwtSecurityTokenHandler();
        var principal = handler.ValidateToken(token, parameters, out var validatedToken);
        return principal.Identity?.Name ?? string.Empty;
    }
}
