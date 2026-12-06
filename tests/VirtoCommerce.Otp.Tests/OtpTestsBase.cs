using System;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using VirtoCommerce.CustomerModule.Core.Model;
using VirtoCommerce.CustomerModule.Core.Services;
using VirtoCommerce.NotificationsModule.Core.Model;
using VirtoCommerce.NotificationsModule.Core.Services;
using VirtoCommerce.Otp.Core;
using VirtoCommerce.Otp.Core.Notifications;
using VirtoCommerce.Otp.Core.Services;
using VirtoCommerce.Otp.Data.Services;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.Platform.Security.Exceptions;
using VirtoCommerce.Platform.Security.SignInMethods;
using VirtoCommerce.StoreModule.Core.Model;
using VirtoCommerce.StoreModule.Core.Services;
using VirtoCommerce.StoreModule.Data.Services;
using OtpModuleSettings = VirtoCommerce.Otp.Core.ModuleConstants.Settings.General;

namespace VirtoCommerce.Otp.Tests;

public abstract class OtpTestsBase
{
    public const string StoreId = "test-store";
    public const string OtpDisabledStoreId = "otp-disabled-store";
    public const string NoOtpSchemeStoreId = "no-otp-scheme-store";
    public const string UnknownStoreId = "unknown-store";
    public const string TrustedStoreId = "trusted-store";
    public const string UntrustedStoreId = "untrusted-store";
    public const string ContactId = "contact-1";
    public const string EmployeeId = "employee-1";
    public const string NoLanguageContactId = "contact-without-language";
    public const string StoreLanguage = "en-US";
    public const string ContactLanguage = "de-DE";
    public const string EmployeeLanguage = "fr-FR";

    public const string ActiveUserEmail = "active@acme.com";
    public const string TemporarilyLockedUserEmail = "temporarily-locked@acme.com";
    public const string PermanentlyLockedUserEmail = "permanently-locked@acme.com";
    public const string LockoutDisabledUserEmail = "lockout-disabled@acme.com";
    public const string UntrustedStoreUserEmail = "untrusted-store@acme.com";
    public const string UnconfirmedEmailUserEmail = "unconfirmed-email@acme.com";
    public const string UnconfirmedEmailWithPasswordUserEmail = "unconfirmed-email-with-password@acme.com";
    public const string SignInNotAllowedUserEmail = "sign-in-not-allowed@acme.com";
    public const string TrustedStoreUserEmail = "trusted-store@acme.com";
    public const string NoStoreUserEmail = "no-store@acme.com";
    public const string AdministratorUserEmail = "administrator@acme.com";
    public const string EmployeeUserEmail = "employee@acme.com";
    public const string OwnStoreAdministratorUserEmail = "own-store-administrator@acme.com";
    public const string OwnStoreEmployeeUserEmail = "own-store-employee@acme.com";
    public const string NoLanguageUserEmail = "no-language@acme.com";
    public const string DuplicateEmail = "duplicate@acme.com";
    public const string UnknownEmail = "unknown@acme.com";

    public const string ActiveUserId = "active-user";
    public const string TemporarilyLockedUserId = "temporarily-locked-user";
    public const string PermanentlyLockedUserId = "permanently-locked-user";
    public const string LockoutDisabledUserId = "lockout-disabled-user";
    public const string UntrustedStoreUserId = "untrusted-store-user";
    public const string UnconfirmedEmailUserId = "unconfirmed-email-user";
    public const string UnconfirmedEmailWithPasswordUserId = "unconfirmed-email-with-password-user";
    public const string SignInNotAllowedUserId = "sign-in-not-allowed-user";
    public const string TrustedStoreUserId = "trusted-store-user";
    public const string NoStoreUserId = "no-store-user";
    public const string AdministratorUserId = "administrator-user";
    public const string EmployeeUserId = "employee-user";
    public const string OwnStoreAdministratorUserId = "own-store-administrator-user";
    public const string OwnStoreEmployeeUserId = "own-store-employee-user";
    public const string NoLanguageUserId = "no-language-user";
    public const string FirstDuplicateUserId = "first-duplicate-user";
    public const string SecondDuplicateUserId = "second-duplicate-user";

    public const string ValidCodeStamp = "valid-code-stamp";
    public const string ValidCode = "code-" + ValidCodeStamp;
    public const string InvalidCode = "000000";
    public const int LockoutSeconds = 600;
    public const string PasswordHash = "password-hash";

    private static readonly Expression<Func<UserManager<ApplicationUser>, Task<IdentityResult>>> _setCodeStamp = x =>
        x.SetAuthenticationTokenAsync(It.IsAny<ApplicationUser>(), ModuleConstants.Security.CodeStampLoginProvider, ModuleConstants.Security.CodeStampName, It.IsAny<string>());

    public IOtpService OtpService { get; }

    public Dictionary<string, string> CodeStamps { get; } = [];

    public Mock<UserManager<ApplicationUser>> UserManager { get; }

    public Mock<SignInManager<ApplicationUser>> SignInManager { get; }

    public IOptions<IdentityOptions> IdentityOptions { get; } = Options.Create(new IdentityOptions());

    public Mock<IStoreService> StoreService { get; }

    public Mock<ISettingsManager> SettingsManager { get; } = new();

    public Mock<INotificationSender> NotificationSender { get; }

    public TestDistributedLock DistributedLock { get; } = new();

    public Mock<IUserSessionsService> UserSessionsService { get; } = new();

    public IMemberService MemberService { get; }

    public IStoreAuthenticationService StoreAuthenticationService { get; }

    public INotificationSearchService NotificationSearchService { get; }

    public ApplicationUser ActiveUser { get; }

    public ApplicationUser TemporarilyLockedUser { get; }

    public ApplicationUser PermanentlyLockedUser { get; }

    public ApplicationUser LockoutDisabledUser { get; }

    public ApplicationUser UntrustedStoreUser { get; }

    public ApplicationUser UnconfirmedEmailUser { get; }

    public ApplicationUser UnconfirmedEmailWithPasswordUser { get; }

    public ApplicationUser TrustedStoreUser { get; }

    public ApplicationUser NoStoreUser { get; }

    public ApplicationUser AdministratorUser { get; }

    public ApplicationUser EmployeeUser { get; }

    public ApplicationUser NoLanguageUser { get; }

    protected OtpTestsBase()
    {
        var store = new Store
        {
            Id = StoreId,
            DefaultLanguage = StoreLanguage,
            TrustedGroups = [TrustedStoreId],
        };

        var disabledStore = new Store { Id = OtpDisabledStoreId };
        var noOtpSchemeStore = new Store { Id = NoOtpSchemeStoreId, TrustedGroups = [StoreId] };
        var stores = new[] { store, disabledStore, noOtpSchemeStore };
        StoreService = new Mock<IStoreService>();

        StoreService
            .Setup(x => x.GetAsync(It.IsAny<IList<string>>(), null, false))
            .ReturnsAsync((IList<string> ids, string _, bool _) => stores.Where(x => ids.Contains(x.Id)).ToList());

        var otpSchemes = new[]
        {
            new StoreAuthenticationScheme { StoreId = StoreId, Name = ModuleConstants.Security.SignInType, IsActive = true },
            new StoreAuthenticationScheme { StoreId = OtpDisabledStoreId, Name = ModuleConstants.Security.SignInType, IsActive = false },
        };

        SetupOtpSignInEnabled(isEnabled: true);

        var schemeSearchService = new Mock<IStoreAuthenticationSchemeSearchService>();

        schemeSearchService
            .Setup(x => x.SearchAsync(It.IsAny<StoreAuthenticationSchemeSearchCriteria>(), It.IsAny<bool>()))
            .ReturnsAsync((StoreAuthenticationSchemeSearchCriteria criteria, bool _) =>
            {
                var schemes = otpSchemes.Where(x => x.StoreId == criteria.StoreId).ToList();

                return new StoreAuthenticationSchemeSearchResult { Results = schemes, TotalCount = schemes.Count };
            });

        var signInMethodService = new SignInMethodService([new OtpSignInMethodProvider(SettingsManager.Object)]);

        var storeAuthenticationService = new StoreAuthenticationService(
            new Mock<IStoreAuthenticationSchemeService>().Object,
            schemeSearchService.Object,
            signInMethodService);

        var members = new Member[]
        {
            new Contact { Id = ContactId, DefaultLanguage = ContactLanguage },
            new Employee { Id = EmployeeId, DefaultLanguage = EmployeeLanguage },
            new Contact { Id = NoLanguageContactId },
        };

        var memberService = new Mock<IMemberService>();

        memberService
            .Setup(x => x.GetByIdAsync(It.IsAny<string>(), null, null))
            .ReturnsAsync((string id, string _, string _) => members.FirstOrDefault(x => x.Id == id));

        ActiveUser = CreateUser(ActiveUserId, ActiveUserEmail, StoreId);
        TemporarilyLockedUser = CreateUser(TemporarilyLockedUserId, TemporarilyLockedUserEmail, StoreId, DateTimeOffset.UtcNow.AddSeconds(LockoutSeconds));
        PermanentlyLockedUser = CreateUser(PermanentlyLockedUserId, PermanentlyLockedUserEmail, StoreId, DateTime.MaxValue.ToUniversalTime());
        LockoutDisabledUser = CreateUser(LockoutDisabledUserId, LockoutDisabledUserEmail, StoreId, lockoutEnabled: false);
        UntrustedStoreUser = CreateUser(UntrustedStoreUserId, UntrustedStoreUserEmail, UntrustedStoreId);
        UnconfirmedEmailUser = CreateUser(UnconfirmedEmailUserId, UnconfirmedEmailUserEmail, StoreId, emailConfirmed: false);
        UnconfirmedEmailWithPasswordUser = CreateUser(UnconfirmedEmailWithPasswordUserId, UnconfirmedEmailWithPasswordUserEmail, StoreId, emailConfirmed: false);
        UnconfirmedEmailWithPasswordUser.PasswordHash = PasswordHash;
        TrustedStoreUser = CreateUser(TrustedStoreUserId, TrustedStoreUserEmail, TrustedStoreId);
        NoStoreUser = CreateUser(NoStoreUserId, NoStoreUserEmail, storeId: null);
        AdministratorUser = CreateUser(AdministratorUserId, AdministratorUserEmail, UntrustedStoreId, isAdministrator: true);
        EmployeeUser = CreateUser(EmployeeUserId, EmployeeUserEmail, UntrustedStoreId, memberId: EmployeeId);
        NoLanguageUser = CreateUser(NoLanguageUserId, NoLanguageUserEmail, StoreId, memberId: NoLanguageContactId);

        var users = new[]
        {
            ActiveUser,
            TemporarilyLockedUser,
            PermanentlyLockedUser,
            LockoutDisabledUser,
            UntrustedStoreUser,
            UnconfirmedEmailUser,
            UnconfirmedEmailWithPasswordUser,
            CreateUser(SignInNotAllowedUserId, SignInNotAllowedUserEmail, StoreId),
            TrustedStoreUser,
            NoStoreUser,
            AdministratorUser,
            EmployeeUser,
            CreateUser(OwnStoreAdministratorUserId, OwnStoreAdministratorUserEmail, StoreId, isAdministrator: true),
            CreateUser(OwnStoreEmployeeUserId, OwnStoreEmployeeUserEmail, StoreId, memberId: EmployeeId),
            NoLanguageUser,
            CreateUser(FirstDuplicateUserId, DuplicateEmail, StoreId),
            CreateUser(SecondDuplicateUserId, DuplicateEmail, StoreId),
        };

        foreach (var user in users)
        {
            CodeStamps[user.Id] = ValidCodeStamp;
        }

        var userStore = new Mock<IUserStore<ApplicationUser>>();
        UserManager = new Mock<UserManager<ApplicationUser>>(userStore.Object, null, null, null, null, null, null, null, null);

        UserManager
            .Setup(x => x.FindByEmailAsync(It.IsAny<string>()))
            .Returns((string email) =>
            {
                var matches = users.Where(x => x.Email == email).ToList();

                return matches.Count > 1
                    ? Task.FromException<ApplicationUser>(new DuplicateEmailException(email))
                    : Task.FromResult(matches.SingleOrDefault());
            });

        UserManager
            .Setup(x => x.FindByIdAsync(It.IsAny<string>()))
            .ReturnsAsync((string id) => users.FirstOrDefault(x => x.Id == id));

        UserManager
            .Setup(x => x.GetLockoutEnabledAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) => user.LockoutEnabled);

        UserManager
            .Setup(x => x.IsLockedOutAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) => user.LockoutEnd > DateTimeOffset.UtcNow);

        UserManager
            .Setup(x => x.GenerateUserTokenAsync(It.IsAny<ApplicationUser>(), ModuleConstants.Security.TokenProvider, ModuleConstants.Security.TokenPurpose))
            .ReturnsAsync((ApplicationUser user, string _, string _) => GetCode(CodeStamps[user.Id]));

        UserManager
            .Setup(x => x.VerifyUserTokenAsync(It.IsAny<ApplicationUser>(), ModuleConstants.Security.TokenProvider, ModuleConstants.Security.TokenPurpose, It.IsAny<string>()))
            .ReturnsAsync((ApplicationUser user, string _, string _, string code) => code == GetCode(CodeStamps[user.Id]));

        UserManager
            .Setup(_setCodeStamp)
            .ReturnsAsync((ApplicationUser user, string _, string _, string codeStamp) =>
            {
                CodeStamps[user.Id] = codeStamp;
                return IdentityResult.Success;
            });

        UserManager
            .Setup(x => x.IsEmailConfirmedAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) => user.EmailConfirmed);

        UserManager
            .Setup(x => x.HasPasswordAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) => user.PasswordHash != null);

        UserManager
            .Setup(x => x.RemovePasswordAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) =>
            {
                user.PasswordHash = null;
                user.SecurityStamp = Guid.NewGuid().ToString("N");
                return IdentityResult.Success;
            });

        UserManager
            .Setup(x => x.UpdateSecurityStampAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) =>
            {
                user.SecurityStamp = Guid.NewGuid().ToString("N");
                return IdentityResult.Success;
            });

        SignInManager = new Mock<SignInManager<ApplicationUser>>(
            UserManager.Object,
            new Mock<IHttpContextAccessor>().Object,
            new Mock<IUserClaimsPrincipalFactory<ApplicationUser>>().Object,
            IdentityOptions,
            new Mock<ILogger<SignInManager<ApplicationUser>>>().Object,
            new Mock<IAuthenticationSchemeProvider>().Object,
            new Mock<IUserConfirmation<ApplicationUser>>().Object);

        SignInManager.Object.UserManager = UserManager.Object;

        SignInManager
            .Setup(x => x.CanSignInAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync((ApplicationUser user) => user.EmailConfirmed && user.Id != SignInNotAllowedUserId);

        SignInManager
            .Setup(x => x.CreateUserPrincipalAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(new ClaimsPrincipal(new ClaimsIdentity()));

        var notificationSearchService = new Mock<INotificationSearchService>();

        notificationSearchService
            .Setup(x => x.SearchNotificationsAsync(It.IsAny<NotificationSearchCriteria>()))
            .ReturnsAsync(new NotificationSearchResult { Results = [new OtpSignInEmailNotification()] });

        NotificationSender = new Mock<INotificationSender>();
        MemberService = memberService.Object;
        NotificationSearchService = notificationSearchService.Object;
        StoreAuthenticationService = storeAuthenticationService;

        OtpService = new OtpService(
            UserManager.Object,
            StoreService.Object,
            storeAuthenticationService,
            memberService.Object,
            notificationSearchService.Object,
            NotificationSender.Object,
            DistributedLock,
            UserSessionsService.Object);
    }

    protected static string GetCode(string codeStamp)
    {
        return $"code-{codeStamp}";
    }

    protected void SetupOtpSignInEnabled(bool isEnabled)
    {
        SettingsManager
            .Setup(x => x.GetObjectSettingAsync(OtpModuleSettings.OtpSignInEnabled.Name, null, null))
            .ReturnsAsync(new ObjectSettingEntry { Value = isEnabled });
    }

    protected void SetupCodeStampFailure(bool throwsDuplicateEmail = false)
    {
        var setup = UserManager.Setup(_setCodeStamp);

        if (throwsDuplicateEmail)
        {
            setup.ThrowsAsync(new DuplicateEmailException(ActiveUserEmail));
        }
        else
        {
            setup.ReturnsAsync(IdentityResult.Failed(new IdentityError { Code = "ConcurrencyFailure" }));
        }
    }

    protected void VerifyCodeStampUpdated(Times times)
    {
        UserManager.Verify(_setCodeStamp, times);
    }

    protected static ApplicationUser CreateUser(string id, string email, string storeId, DateTimeOffset? lockoutEnd = null, bool lockoutEnabled = true, bool emailConfirmed = true, string memberId = ContactId, bool isAdministrator = false)
    {
        return new ApplicationUser
        {
            Id = id,
            Email = email,
            MemberId = memberId,
            StoreId = storeId,
            LockoutEnd = lockoutEnd,
            LockoutEnabled = lockoutEnabled,
            EmailConfirmed = emailConfirmed,
            IsAdministrator = isAdministrator,
        };
    }
}
