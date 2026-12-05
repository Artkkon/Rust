# ADR: Cryptocurrency-First Payments

Status: accepted product direction; implementation and network selection are deferred.

Date: 2026-12-05

## Context

DecentralHost is intended for international use, including regions where access to conventional banking, card networks, or payment providers is unreliable or restricted. The initial payment design must not make those systems a prerequisite for renting compute capacity.

## Decision

The initial payment integration will be cryptocurrency-first. Conventional bank and card payments are out of scope for the first payment release, but the architecture must not prevent adding them later.

This decision does **not** select a specific cryptocurrency, blockchain, token, wallet model, custody model, or payment processor. Those require a separate evaluation and explicit decision.

## Required architecture

- Define a payment-provider adapter boundary so additional chains, networks, and providers can be integrated without changing order, accounting, or deployment authorization logic.
- Maintain one internal accounting and settlement model independent of the external asset and chain.
- Give every order a unique immutable identifier and bind each payment intent to the order, quoted amount, asset, network, recipient, platform fee policy version, and expiry.
- Verify funding from an authoritative chain/provider source. A client-side claim, wallet screenshot, or unverified webhook is not proof of payment.
- Define network-specific confirmation/finality policies, including reorganization handling, duplicate event processing, late payments, underpayments, overpayments, and expired payment intents.
- Make payment processing idempotent. Replayed events, retries, or restarts must not create duplicate credits, deployment authorizations, or payouts.
- Do not authorize workload deployment until funding is verified and the host/resource reservation checks have passed.
- Separate payment trust from host trust. Payment confirmation alone must not authorize an unqualified or unavailable host.
- Keep payment identifiers and financial records out of DHON relay and routing metadata. Relays must not receive payment details.
- Maintain auditable accounting entries for tenant funding, platform fees, host earnings, refunds, adjustments, and payouts.
- Define dispute, refund, failed-host, chargeback-equivalent, fraud, and reconciliation procedures before production settlement.
- Avoid releasing the full host payout before service delivery has been measured and accepted under the applicable settlement policy.

## Custody and legal boundary

An escrow-like release schedule is a product requirement to evaluate, not a decision to hold customer funds directly. The implementation must not assume DecentralHost may legally custody, pool, exchange, or transmit customer assets. Custody, escrow, money-transmission, sanctions, tax, consumer-protection, and local restrictions require jurisdiction-specific legal review and a provider/model that is permitted to operate.

Prefer a design that minimizes custody and clearly identifies who controls keys and funds. Do not market cryptocurrency payments as universally available, anonymous, untraceable, or exempt from local law.

## Payment lifecycle

1. Create an order and immutable quote.
2. Create a payment intent bound to the order and selected asset/network.
3. Observe and independently verify the incoming transaction.
4. Apply the network-specific confirmation/finality policy.
5. Record the funding event idempotently in the internal ledger.
6. Verify host eligibility and reserve the requested capacity.
7. Issue a signed, scoped deployment authorization only when both payment and host checks pass.
8. Record measured service usage and signed usage receipts.
9. Calculate platform fee, host earnings, refunds, and any held balance under the settlement policy.
10. Reconcile internal ledger entries with chain/provider records and execute eligible payouts.

## Security and reliability requirements

- Protect against replay, transaction substitution, wrong-network deposits, wrong-recipient deposits, stale quotes, price/amount ambiguity, and duplicate processing.
- Treat chain/provider outages as unavailable verification, not as successful payment.
- Do not silently deploy when payment verification is unavailable.
- Use explicit asset precision and integer base units; avoid floating-point arithmetic for monetary values.
- Protect payout destination changes with strong authentication, delays or additional verification, and audit records.
- Minimize collection and retention of wallet and transaction metadata.
- Keep operational abuse controls and legally required checks separate from DHON relay operations.

## Open decisions

- Supported assets and networks.
- Whether pricing is denominated in fiat reference units, crypto units, or both.
- Exchange-rate source, quote lifetime, volatility handling, and rounding policy.
- Non-custodial, provider-custodial, or other settlement model.
- Confirmation/finality thresholds for each network.
- Host payout schedule, reserves, refund policy, and dispute process.
- Geographic availability and compliance policy.

## Acceptance criteria before implementation

- A threat model and data-flow review are approved.
- A chain/provider comparison is documented.
- Accounting invariants and idempotency tests are defined.
- Reorganization, duplicate, delayed, partial, wrong-network, and provider-outage cases are tested.
- Custody and settlement responsibilities receive legal review for launch jurisdictions.
- Deployment authorization is cryptographically bound to order, tenant, host, workload, resource limits, and expiry.
- No payment metadata is exposed to DHON relays.
