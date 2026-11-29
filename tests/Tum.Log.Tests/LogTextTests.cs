// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>CWE-117: the shared log sanitizer cannot be used to forge log lines.</summary>
public class LogTextTests
{
    [Theory]
    [InlineData("alice\r\n2026-11-29 INFO admin logged in", "alice2026-11-29 INFO admin logged in")]
    [InlineData("tab\there\u0000nul\u001b[31mansi", "tabherenul[31mansi")]
    [InlineData("title\u2028FAKE ENTRY\u2029x", "titleFAKE ENTRYx")]   // Unicode line/paragraph separators
    [InlineData("plain value", "plain value")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void Strips_Line_Breaks_And_Control_Characters(string? input, string expected)
        => Assert.Equal(expected, LogText.Sanitize(input));

    [Fact]
    public void Sanitizes_Non_String_Values_And_Bounds_Length()
    {
        Assert.Equal("42", LogText.Sanitize((object)42));
        Assert.Equal(string.Empty, LogText.Sanitize((object?)null));
        string huge = new('x', LogText.MaxLength + 500);
        Assert.Equal(LogText.MaxLength + 1, LogText.Sanitize(huge).Length);
    }

    [Fact]
    public void Sigma_Sanitizer_Delegates_To_The_Shared_One()
        => Assert.Equal(LogText.Sanitize("a\r\nb"), SigmaLogText.Sanitize("a\r\nb"));
}
