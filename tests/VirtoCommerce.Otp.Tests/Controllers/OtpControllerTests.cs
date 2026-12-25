using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using VirtoCommerce.Otp.Core.Models;
using VirtoCommerce.Otp.Web.Controllers.Api;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Captcha;
using Xunit;

namespace VirtoCommerce.Otp.Tests.Controllers;

[Trait("Category", "Unit")]
public class OtpControllerTests : OtpTestsBase
{
    [Theory]
    [InlineData(StoreId, ActiveUserEmail, false, null)]
    [InlineData(UnknownStoreId, ActiveUserEmail, true, "store_not_found")]
    [InlineData(UnknownStoreId, ActiveUserEmail, false, "store_not_found")]
    [InlineData(OtpDisabledStoreId, ActiveUserEmail, true, "otp_disabled")]
    [InlineData(OtpDisabledStoreId, ActiveUserEmail, false, "otp_disabled")]
    [InlineData(StoreId, UnknownEmail, true, "user_not_found")]
    [InlineData(StoreId, UnknownEmail, false, null)]
    [InlineData(StoreId, DuplicateEmail, true, "duplicate_email_login_attempt")]
    [InlineData(StoreId, DuplicateEmail, false, null)]
    [InlineData(StoreId, LockoutDisabledUserEmail, true, "lockout_disabled")]
    [InlineData(StoreId, LockoutDisabledUserEmail, false, null)]
    [InlineData(StoreId, TemporarilyLockedUserEmail, true, "user_is_temporary_locked_out")]
    [InlineData(StoreId, TemporarilyLockedUserEmail, false, null)]
    [InlineData(StoreId, PermanentlyLockedUserEmail, true, "user_is_locked_out")]
    [InlineData(StoreId, PermanentlyLockedUserEmail, false, null)]
    [InlineData(StoreId, UntrustedStoreUserEmail, true, "user_cannot_login_in_store")]
    [InlineData(StoreId, UntrustedStoreUserEmail, false, null)]
    public async Task RequestCode_Should_ReturnExpectedResult(string storeId, string email, bool detailedErrors, string expectedErrorCode)
    {
        // Arrange
        var controller = CreateController(detailedErrors);

        // Act
        var actionResult = await controller.RequestCode(new OtpRequest { Email = email, StoreId = storeId });

        // Assert
        var result = Assert.IsType<OtpRequestResult>(Assert.IsType<OkObjectResult>(actionResult.Result).Value);
        Assert.Equal(expectedErrorCode is null, result.Succeeded);
        Assert.Equal(expectedErrorCode, result.Error?.Code);
    }

    [Theory]
    [InlineData(TemporarilyLockedUserEmail, true, LockoutSeconds)]
    [InlineData(TemporarilyLockedUserEmail, false, null)]
    [InlineData(PermanentlyLockedUserEmail, true, int.MaxValue)]
    [InlineData(PermanentlyLockedUserEmail, false, null)]
    public async Task RequestCode_Should_ReportLockoutSeconds_Like_TokenEndpoint(string email, bool detailedErrors, int? expectedSecondsRemaining)
    {
        // Arrange
        var controller = CreateController(detailedErrors);

        // Act
        var actionResult = await controller.RequestCode(new OtpRequest { Email = email, StoreId = StoreId });

        // Assert
        var result = Assert.IsType<OtpRequestResult>(Assert.IsType<OkObjectResult>(actionResult.Result).Value);
        Assert.Equal(expectedSecondsRemaining, result.LockoutSecondsRemaining);
    }

    [Fact]
    public async Task RequestCode_Should_ReturnMaskedEmail()
    {
        // Arrange
        var controller = CreateController(detailedErrors: false);

        // Act
        var actionResult = await controller.RequestCode(new OtpRequest { Email = ActiveUserEmail, StoreId = StoreId });

        // Assert
        var result = Assert.IsType<OtpRequestResult>(Assert.IsType<OkObjectResult>(actionResult.Result).Value);
        Assert.Equal("a•••e@acme.com", result.MaskedEmail);
    }

    [Fact]
    public async Task RequestCode_Should_AskForCaptcha_Of_TheRequestedStoreAndEmail()
    {
        // Arrange
        var guard = new Mock<ICaptchaGuard>();
        guard
            .Setup(x => x.CheckAsync(It.IsAny<CaptchaRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CaptchaCheckResult { Status = CaptchaCheckStatus.Required });

        var httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(guard.Object).BuildServiceProvider(),
        };
        var arguments = new Dictionary<string, object> { ["request"] = new OtpRequest { Email = ActiveUserEmail, StoreId = StoreId } };
        var context = new ActionExecutingContext(new ActionContext(httpContext, new RouteData(), new ActionDescriptor()), [], arguments, controller: null);
        var filter = typeof(OtpController).GetMethod(nameof(OtpController.RequestCode)).GetCustomAttribute<CaptchaProtectedAttribute>();
        var isActionCalled = false;

        // Act
        await filter.OnActionExecutionAsync(context, () =>
        {
            isActionCalled = true;
            return Task.FromResult<ActionExecutedContext>(null);
        });

        // Assert
        Assert.False(isActionCalled);
        Assert.Equal(StatusCodes.Status403Forbidden, Assert.IsType<ObjectResult>(context.Result).StatusCode);
        guard.Verify(x => x.CheckAsync(
            It.Is<CaptchaRequest>(r => r.Operation == "request-otp-code" && r.ScopeType == "Store" && r.ScopeId == StoreId && r.Subject == ActiveUserEmail),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    private OtpController CreateController(bool detailedErrors)
    {
        var passwordLoginOptions = Options.Create(new PasswordLoginOptions { DetailedErrors = detailedErrors });

        return new OtpController(OtpService, passwordLoginOptions);
    }
}
