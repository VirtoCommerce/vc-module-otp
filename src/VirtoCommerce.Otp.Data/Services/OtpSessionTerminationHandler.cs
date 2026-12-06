using System.Threading.Tasks;
using VirtoCommerce.Otp.Core;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Security.OpenIddict;

namespace VirtoCommerce.Otp.Data.Services;

/// <summary>
/// Terminates the sessions a user had before an OTP sign-in confirmed their email: a new security stamp alone
/// doesn't revoke refresh tokens that were issued earlier. Runs after every sign-in check, before the new token is issued.
/// </summary>
public class OtpSessionTerminationHandler(IUserSessionsService userSessionsService) : ITokenRequestHandler
{
    public virtual async Task HandleAsync(ApplicationUser user, TokenRequestContext context)
    {
        if (context.Request?.GrantType == ModuleConstants.Security.GrantType &&
            context.AdditionalParameters.TryGetValue(ModuleConstants.Security.EmailConfirmedParameter, out var value) &&
            value is true)
        {
            await userSessionsService.TerminateAllUserSessions(user.Id);
        }
    }
}
