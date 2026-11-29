// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// AI-powered PII detection and redaction engine for Thai and international compliance.
    /// Recognizes Thai National IDs via Modulo-11, Credit Cards via Luhn, Passports, Phones, Emails, and Secrets.
    /// </summary>
    public class TumPiiSanitizer : ITumPiiSanitizer
    {
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
        private static readonly Regex ThaiIdCandidateRegex = new(@"(?<!\d)\d(?:[ .-]?\d){12}(?!\d)", RegexOptions.Compiled, RegexTimeout);   // any separators; checksum decides
        private static readonly Regex CardCandidateRegex = new(@"(?<!\d)\d(?:[ .-]?\d){14,15}(?!\d)", RegexOptions.Compiled, RegexTimeout);   // 15-16 digits, any separators; Luhn decides
        private static readonly Regex PassportRegex = new(@"\b[A-Z]{1,2}\d{7,8}\b", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex ThaiPhoneRegex = new(@"(?:(?<!\d)0[689](?:[ .-]?\d){8}|(?<!\w)\+66[ .-]?[689](?:[ .-]?\d){8})(?!\d)", RegexOptions.Compiled, RegexTimeout);   // separators anywhere after the 0/+66 prefix digit
        private static readonly Regex EmailRegex = new(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex BearerJwtRegex = new(@"Bearer\s+(eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+)", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex SecretJsonRegex = new(@"(""(?i)(?:password|secret|apiKey|api_key|token|access_token|private_key|pin)""\s*:\s*"")([^""]+)("")", RegexOptions.Compiled, RegexTimeout);

        private readonly TumLogOptions? _options;

        /// <summary>
        /// Initializes a new instance of <see cref="TumPiiSanitizer"/> with optional live PDPA policy options.
        /// </summary>
        public TumPiiSanitizer(TumLogOptions? options = null)
        {
            _options = options;
        }

        private bool IsCategoryEnabled(PiiType type)
        {
            if (_options == null) return true;
            if (!_options.EnableAutoPiiMasking) return false;

            return type switch
            {
                PiiType.ThaiNationalId => _options.MaskThaiNationalId,
                PiiType.CreditCardNumber => _options.MaskCreditCard,
                PiiType.PhoneNumber => _options.MaskPhoneNumber,
                PiiType.EmailAddress => _options.MaskEmailAddress,
                PiiType.PassportNumber => _options.MaskPassportNumber,
                PiiType.BearerToken => _options.MaskBearerToken,
                PiiType.SecretOrPassword => _options.MaskSecretsAndPasswords,
                _ => true
            };
        }

        /// <inheritdoc />
        public (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeText(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return (string.Empty, new List<PiiDetectionResult>());
            }

            if (_options != null && !_options.EnableAutoPiiMasking)
            {
                return (input, new List<PiiDetectionResult>());
            }

            var detections = new List<PiiDetectionResult>();
            // Pass 1 on the original text (secret boundaries intact), pass 2 on its canonical form for
            // obfuscated values (fullwidth, zero-width). Pass 1 masks first, so nothing is reported twice.
            string sanitized = SanitizeCore(input, detections, canonicalPass: false);
            string canonical = Canonicalize(sanitized);
            if (!ReferenceEquals(canonical, sanitized))
            {
                sanitized = SanitizeCore(canonical, detections, canonicalPass: true);
            }

            return (sanitized, detections);
        }

        /// <param name="canonicalPass">
        /// True for the second pass, whose input already went through the first: only there are this call's own masks
        /// recognized and skipped. In the first pass nothing the caller supplied is trusted as a mask.
        /// </param>
        private string SanitizeCore(string input, List<PiiDetectionResult> detections, bool canonicalPass)
        {
            string sanitized = input;

            // 1. Bearer JWT Tokens
            if (IsCategoryEnabled(PiiType.BearerToken))
            sanitized = BearerJwtRegex.Replace(sanitized, match =>
            {
                string raw = match.Groups[1].Value;
                string masked = "eyJ***[REDACTED_JWT]***";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.BearerToken,
                    MaskedSnippet = masked,
                    ConfidenceScore = 1.0,
                    CharacterOffset = match.Index
                });
                return $"Bearer {masked}";
            });

            // 2. Sensitive JSON / Key-Value Secrets & Passwords (preserve JSON key cleanly)
            if (IsCategoryEnabled(PiiType.SecretOrPassword))
            sanitized = SecretJsonRegex.Replace(sanitized, match =>
            {
                if (canonicalPass && match.Groups[2].Value == "[REDACTED_SECRET]")
                {
                    return match.Value;   // the first pass's own mask: not a second secret
                }

                string masked = "[REDACTED_SECRET]";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.SecretOrPassword,
                    MaskedSnippet = masked,
                    ConfidenceScore = 1.0,
                    CharacterOffset = match.Index
                });
                return $"{match.Groups[1].Value}{masked}{match.Groups[3].Value}";
            });

            // 3. Thai National ID (13 Digits with Modulo-11 Checksum Validation)
            if (IsCategoryEnabled(PiiType.ThaiNationalId))
            sanitized = ThaiIdCandidateRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string digits = Regex.Replace(raw, @"[ .-]", string.Empty);
                if (digits.Length == 13 && IsValidThaiNationalId(digits))
                {
                    string masked = $"{digits[0]}-XXXX-XXXXX-XX-{digits[12]}";
                    detections.Add(new PiiDetectionResult
                    {
                        Type = PiiType.ThaiNationalId,
                        MaskedSnippet = masked,
                        ConfidenceScore = 0.99,
                        CharacterOffset = match.Index
                    });
                    return masked;
                }
                return raw;
            });

            // 4. Credit / Debit Cards (with Luhn Validation)
            if (IsCategoryEnabled(PiiType.CreditCardNumber))
            sanitized = CardCandidateRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string digits = Regex.Replace(raw, @"[ .-]", string.Empty);
                if (digits.Length >= 13 && digits.Length <= 19 && IsValidCreditCard(digits))
                {
                    string first4 = digits.Substring(0, 4);
                    string last4 = digits.Substring(digits.Length - 4);
                    string masked = $"{first4}-XXXX-XXXX-{last4}";
                    detections.Add(new PiiDetectionResult
                    {
                        Type = PiiType.CreditCardNumber,
                        MaskedSnippet = masked,
                        ConfidenceScore = 0.98,
                        CharacterOffset = match.Index
                    });
                    return masked;
                }
                return raw;
            });

            // 5. Thai Mobile Phone Numbers
            if (IsCategoryEnabled(PiiType.PhoneNumber))
            sanitized = ThaiPhoneRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string digits = Regex.Replace(raw, @"[ .+-]", string.Empty);
                string masked;
                if (digits.Length >= 10)
                {
                    masked = $"{digits.Substring(0, 3)}-XXX-{digits.Substring(digits.Length - 4)}";
                }
                else
                {
                    masked = "08X-XXX-XXXX";
                }

                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.PhoneNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.95,
                    CharacterOffset = match.Index
                });
                return masked;
            });

            // 6. Passport Numbers
            if (IsCategoryEnabled(PiiType.PassportNumber))
            sanitized = PassportRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string masked = raw.Length >= 4 ? $"{raw.Substring(0, 2)}***{raw.Substring(raw.Length - 2)}" : "[REDACTED_PASSPORT]";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.PassportNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.85,
                    CharacterOffset = match.Index
                });
                return masked;
            });

            // 7. Emails
            string beforeEmails = sanitized;
            if (IsCategoryEnabled(PiiType.EmailAddress))
            sanitized = EmailRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                if (canonicalPass && match.Index > 0 && beforeEmails[match.Index - 1] == '*')
                {
                    return raw;   // the tail of an address the first pass already masked (a***z@...)
                }

                int atIdx = raw.IndexOf('@');
                if (atIdx > 0)
                {
                    string name = raw.Substring(0, atIdx);
                    string domain = raw.Substring(atIdx);
                    string maskedName = name.Length > 2 ? $"{name[0]}***{name[name.Length - 1]}" : "***";
                    string masked = $"{maskedName}{domain}";

                    detections.Add(new PiiDetectionResult
                    {
                        Type = PiiType.EmailAddress,
                        MaskedSnippet = masked,
                        ConfidenceScore = 0.95,
                        CharacterOffset = match.Index
                    });
                    return masked;
                }
                return raw;
            });

            return sanitized;
        }

        /// <summary>
        /// Undoes cheap obfuscation before matching: format characters (zero-width space/joiners, BOM) are removed and
        /// fullwidth ASCII (e.g. fullwidth digits) becomes plain ASCII, so a value can't slip past the patterns that way.
        /// </summary>
        private static string Canonicalize(string input)
        {
            StringBuilder? sb = null;
            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                bool format = char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format;
                bool fullwidth = c >= (char)0xFF01 && c <= (char)0xFF5E;
                if (sb == null && !format && !fullwidth)
                {
                    continue;
                }

                sb ??= new StringBuilder(input, 0, i, input.Length);
                if (!format)
                {
                    sb.Append(fullwidth ? (char)(c - 0xFF01 + '!') : c);
                }
            }

            return sb?.ToString() ?? input;
        }

        /// <inheritdoc />
        public List<PiiDetectionResult> DetectPii(string input)
        {
            var (_, detections) = SanitizeText(input);
            return detections;
        }

        /// <inheritdoc />
        public bool IsValidThaiNationalId(string nationalId)
        {
            if (string.IsNullOrWhiteSpace(nationalId))
            {
                return false;
            }

            string digits = nationalId.Replace("-", string.Empty).Trim();
            if (digits.Length != 13 || !long.TryParse(digits, out _))
            {
                return false;
            }

            int sum = 0;
            for (int i = 0; i < 12; i++)
            {
                sum += (digits[i] - '0') * (13 - i);
            }

            int remainder = sum % 11;
            int checkDigit = (11 - remainder) % 10;

            return checkDigit == (digits[12] - '0');
        }

        /// <inheritdoc />
        public bool IsValidCreditCard(string cardNumber)
        {
            if (string.IsNullOrWhiteSpace(cardNumber))
            {
                return false;
            }

            string digits = Regex.Replace(cardNumber, @"[ -]", string.Empty);
            if (digits.Length < 13 || digits.Length > 19)
            {
                return false;
            }

            int sum = 0;
            bool alternate = false;

            for (int i = digits.Length - 1; i >= 0; i--)
            {
                if (!char.IsDigit(digits[i]))
                {
                    return false;
                }

                int n = digits[i] - '0';
                if (alternate)
                {
                    n *= 2;
                    if (n > 9)
                    {
                        n = (n % 10) + 1;
                    }
                }

                sum += n;
                alternate = !alternate;
            }

            return sum % 10 == 0;
        }
    }
}
