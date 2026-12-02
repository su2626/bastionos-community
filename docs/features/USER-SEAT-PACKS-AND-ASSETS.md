# Commercial user seat packs and unlimited assets

Status: pricing hypotheses. Local seat counting and the 7-day overage rule are implemented ([LICENSE-VERIFICATION](LICENSE-VERIFICATION.md) §6); the customer dashboard is not.

## Product rules
- Unlimited asset inventory commercially in Community, Pro and Business. Physical performance and storage sizing are documented; no asset-based license hard cap.
- Community: unlimited users and assets for core PAM; premium modules require entitlement.
- Pro includes 10 privileged human users; Business includes 25. Enterprise negotiable.
- Active privileged user means a unique enabled human identity entitled to open a protected privileged session; synced directory users without such entitlement, disabled users, service accounts and assets do not consume seats.
- Seat packs apply on top of paid tier; compatible denominations +5, +10, +25, purchases can stack. Seat entitlement is plan-scoped and license signed.
- Draft monthly add-on pricing: Pro +5 €15, +10 €25, +25 €55; Business +5 €12, +10 €20, +25 €45. Prices subject to review.
- Annual prepaid pricing = ten times monthly price when two months free promotion is active (16.67% discount); pricing and promotion must be configurable per price-book version, not hard coded.
- Define upgrade/downgrade proration, pack removal effective date, next-renewal and over-quota grace. Do not cut off active critical sessions or disable audit/security controls on expiration.
- Customer dashboard shows included seats, purchased seats, entitled count, remaining seats and synced-only users separately.
- Metering tracks asset counts for *informational capacity* only, marked last-reported for offline clients. Never transmit customer asset names, IPs or credentials to license server.
