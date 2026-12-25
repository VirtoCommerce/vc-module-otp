using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Settings;

namespace VirtoCommerce.Otp.Core;

public static class ModuleConstants
{
    public static class Security
    {
        public const string SignInType = "OTP";
        public const string GrantType = "otp_email";
        public const string TokenPurpose = "OtpSignIn";
        public const string TokenProvider = "OtpEmail";
        public const string CodeStampLoginProvider = "VirtoCommerce.Otp";
        public const string CodeStampName = "CodeStamp";
        public const string CodeLockResourcePrefix = "VirtoCommerce.Otp:Code";
        /// <summary>
        /// The name of the code request for the captcha module's list of protected operations.
        /// </summary>
        public const string RequestCodeCaptchaOperation = "request-otp-code";

        public const string EmailConfirmedParameter = "VirtoCommerce.Otp:EmailConfirmed";

        public static class Parameters
        {
            public const string StoreId = "storeId";
            public const string Email = "email";
            public const string Code = "code";
        }

        public static class FailureReason
        {
            public const string StoreNotFound = "StoreNotFound";
            public const string OtpDisabled = "OtpDisabled";
            public const string LockoutDisabled = "LockoutDisabled";
            public const string InvalidCode = "InvalidCode";
            public const string CodeStampNotUpdated = "CodeStampNotUpdated";
            public const string AccountNotUpdated = "AccountNotUpdated";
        }
    }

    public static class Settings
    {
        public static class General
        {
            public static readonly SettingDescriptor OtpSignInEnabled = new()
            {
                Name = "OtpSignIn.Enabled",
                GroupName = "OTP Sign-In|General",
                ValueType = SettingValueType.Boolean,
                DefaultValue = true,
                IsPublic = true,
            };
        }

        public static IEnumerable<SettingDescriptor> AllSettings
        {
            get
            {
                yield return General.OtpSignInEnabled;
            }
        }
    }
}
