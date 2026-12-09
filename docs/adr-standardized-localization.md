# ADR: Standardized Multilingual Interface

Status: accepted product direction; initial locale catalogue and translations are deferred.

Date: 2026-12-05

## Context

DecentralHost is intended for users and host operators in many countries. Language selection must be a platform capability rather than a feature implemented separately by each screen or application.

## Decision

All first-party DecentralHost interfaces will provide a user-visible language selector backed by a shared localization architecture. This requirement applies to the host desktop application, tenant-facing interfaces, web dashboards, and future first-party clients.

The locale catalogue will use standard language and locale identifiers based on BCP 47 (for example, `en`, `ru`, `de`, and `zh-CN`). The initial supported-language set and translation coverage will be decided separately; this ADR does not claim that translations already exist.

## Requirements

- Store translation resources separately from application logic and avoid hard-coded user-facing strings.
- Use stable message keys and a shared terminology glossary across products.
- Display language names in their native form in the selector (for example, “Русский”, “English”, “Deutsch”).
- Offer a manual language override that takes precedence over automatic detection.
- On first launch, use the operating-system or browser locale when a supported translation is available; otherwise fall back to a configured default.
- Persist the user's selected locale across sessions and, where appropriate, synchronize it across their signed-in devices.
- Support regional variants using BCP 47 tags without treating a language and a region as interchangeable.
- Use locale-aware formatting for dates, times, numbers, decimal separators, currencies, and measurement units.
- Use correct plural rules, interpolation, and parameterized messages; do not build sentences by concatenating translated fragments.
- Support right-to-left layout where required by a supported language, including direction-aware icons and navigation.
- Ensure fonts and text rendering support the scripts used by the selected locales.
- Provide a visible fallback for missing translations and avoid showing raw internal message keys to users.
- Keep security-critical wording, consent, billing, privacy, and error messages reviewed by qualified translators. Machine translation may assist drafting but must not be treated as approved copy.
- Keep locale selection independent of account country, IP geolocation, payment network, and privacy mode. A language choice must not imply a user's nationality or location.
- Do not send private user content to external translation services by default.

## Suggested implementation model

- A shared localization package or service owns locale identifiers, message lookup, fallback rules, formatting helpers, and translation validation.
- Each interface consumes the same message catalogue and terminology conventions.
- Translation resources are versioned and validated in CI for missing keys, invalid placeholders, malformed locale tags, and fallback coverage.
- Locale changes should update the interface without requiring account recreation; where a full restart is technically necessary, the UI must explain that clearly.

## Open decisions

- Initial supported language list and release-by-release translation coverage.
- Default fallback locale.
- Translation file format and extraction tooling.
- Community contribution, review, and release workflow.
- Whether locale preference is stored locally, in the account profile, or both.
- RTL acceptance criteria and supported script/font matrix.

## Acceptance criteria before release

- A user can select a language manually in every first-party interface.
- The selection persists across application restarts.
- Unsupported system locales fall back predictably.
- All user-facing strings are externalized from code.
- CI detects missing keys and placeholder mismatches.
- Date, number, currency, and plural formatting are locale-aware.
- Supported RTL locales pass layout and interaction tests.
- Critical legal, security, payment, and privacy text has human review.
