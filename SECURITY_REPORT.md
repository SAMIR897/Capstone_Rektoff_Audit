# 🛡️ MetaLend Collaborative Security Audit Report

**Auditor:** Samir Kumar  
**Date:** August 2026  
**Protocol:** MetaLend — Solana Lending Protocol  
**Scope:** `programs/capstone/src/` (all instruction handlers, contexts, state, and utilities)  
**Framework:** Anchor v0.31.1 / Solana Toolchain  

---

## Executive Summary

With performing a manual as well as  automated review of the MetaLend lending protocol to identify security vulnerabilities, logical flaws, and edge cases.

A total of **19 vulnerabilities** were identified, comprising **11 High** and **8 Medium** severity findings. 

Many of these issues stem from classical Solana pitfalls: missing signer checks, unvalidated account owners, stale account caching, decimal mismatches, and mathematical edge cases where state variables fall out of sync. If deployed to mainnet in its current state, the protocol would be vulnerable to a total vault drain, frozen user withdrawals, oracle spoofing, and account registration griefing.

Below I have documented each issue in detail, complete with severity, location, impact, proof of concept, and specific code recommendations.

| Severity | Count |
|----------|-------|
| 🔴 High | 11 |
| 🟠 Medium | 8 |
| 🟡 Low | 0 |
| 🔵 Informational | 0 |

---

## Findings Summary Table

| ID | Title | Severity | Target Location |
|----|-------|----------|-----------------|
| **[H-01]** | Missing Admin Validation on Market Parameter Updates | 🔴 High | `contexts.rs:325-329`, `market_admin.rs:12-14` |
| **[H-02]** | Rent Refund Theft (Unauthorized Close of User Deposit Account) | 🔴 High | `contexts.rs:305-313`, `user_deposit.rs:91-117` |
| **[H-03]** | Draining Vault Liquidity via Stale Account Caching in Flash Loans | 🔴 High | `flash_loan.rs:73-81` |
| **[H-04]** | Liquidation Prices Collateral and Debt Identically (Single Oracle) | 🔴 High | `liquidate.rs:22-30` |
| **[H-05]** | Phantom Debt Accumulation Bricks the Borrowing Pool | 🔴 High | `liquidate.rs:86-87` |
| **[H-06]** | 98.6x Interest Rate Overcharge due to Solana Slot Clock Miscalculation | 🔴 High | `borrow.rs:90`, `repay.rs:23` |
| **[H-07]** | Borrowers Charged Interest Before Receiving Loans | 🔴 High | `borrow.rs:87-102`, `user_deposit.rs:79` |
| **[H-08]** | Math Underflow Traps and Freezes Supplier Liquidity | 🔴 High | `withdraw.rs:94-97` |
| **[H-09]** | Decimal Mismatches Enable 1000x Over-Borrowing | 🔴 High | `borrow.rs:51-74`, `withdraw.rs:38-58`, `liquidate.rs:23-39` |
| **[H-10]** | Fake Oracles Bypassing Price Feeds (Missing Owner Checks) | 🔴 High | `utils.rs:56-59` |
| **[H-11]** | Zero-Price Oracle Edge Case Allows Collateral-Free Borrowing | 🔴 High | `utils.rs:56-78`, `borrow.rs:67-74` |
| **[M-01]** | Arbitrary Oracle Keys Allow Manipulation of Price Feeds | 🟠 Medium | `contexts.rs`, `borrow.rs:26-27`, `withdraw.rs:34-35` |
| **[M-02]** | Free Flash Loans for Small Amounts (rounding down to zero) | 🟠 Medium | `flash_loan.rs:74` |
| **[M-03]** | Underflow Panics Prevent Debt Repayments | 🟠 Medium | `repay.rs:30-31`, `repay.rs:59-62` |
| **[M-04]** | Dead Circuit Breakers Prevent Emergency Pauses | 🟠 Medium | `state.rs:8, 35` |
| **[M-05]** | PDA Pre-funding Griefing Blocks Account Creation | 🟠 Medium | `user_deposit.rs:15-17` |
| **[M-06]** | Fake Protocol State Account Injection Hijacks Market Counters | 🟠 Medium | `contexts.rs:20-61`, `market.rs:33` |
| **[M-07]** | Unbounded Collateral Factors and Liquidation Thresholds | 🟠 Medium | `market.rs:23-24` |
| **[M-08]** | Liquidation of Bad Debt Blocked by Underflow Panics | 🟠 Medium | `liquidate.rs:41-43`, `liquidate.rs:87` |

---

## Detailed Findings

### [H-01] — Missing Admin Validation on Market Parameter Updates

* **Severity**: High
* **Location**: `contexts.rs:325-329`, `market_admin.rs:12-14`

#### Description
The `UpdateMarketParams` structure references the `authority` signer but omits checking that this key matches the stored `market_admin` inside the `Market` account. As a result, the instruction handler inside `market_admin.rs` modifies configurations without authorization.

#### Impact
An unauthorized user can invoke the instruction, modify critical parameters such as setting the collateral factor or liquidation threshold to 100%, allowing them to borrow maximum funds and evade liquidation.

#### Proof of Concept
```typescript
it("EXPLOIT: Missing Authority Validation in update_market_params", async () => {
  const attacker = Keypair.generate();
  await provider.connection.confirmTransaction(
    await provider.connection.requestAirdrop(attacker.publicKey, 2 * anchor.web3.LAMPORTS_PER_SOL)
  );

  // Attacker arbitrarily modifies the collateral factor to 100%
  await program.methods
    .updateMarketParams(new anchor.BN(10000), new anchor.BN(10000))
    .accounts({
      market: market,
      authority: attacker.publicKey,
    })
    .signers([attacker])
    .rpc();

  const marketAfter = await program.account.market.fetch(market);
  expect(marketAfter.collateralFactor.toNumber()).to.equal(10000);
});
```

#### Recommendation
Enforce the `market_admin` constraint in the context struct using Anchor's `has_one` check:

```diff
 #[derive(Accounts)]
 pub struct UpdateMarketParams<'info> {
-    #[account(mut)]
+    #[account(
+        mut,
+        has_one = market_admin @ LendingError::Unauthorized,
+    )]
     pub market: Account<'info, Market>,
-    pub authority: Signer<'info>,
+    pub market_admin: Signer<'info>,
 }
```

---

### [H-02] — Rent Refund Theft (Unauthorized Close of User Deposit Account)

* **Severity**: High
* **Location**: `contexts.rs:305-313`, `user_deposit.rs:91-117`

#### Description
The `CloseUserDeposit` instruction handler closes the user's `UserDeposit` PDA and sends the reclaimed rent lamports back to the `user` signer. However, it fails to verify that the `user` signer is actually the owner of the `UserDeposit` account (stored in `user_deposit.user`).

#### Impact
An attacker can close any user's empty `UserDeposit` account (or ones that have reached 0 balances) and steal the rent lamports.

#### Proof of Concept
```typescript
it("EXPLOIT: Unauthorized account closure for CloseUserDeposit", async () => {
  const thief = Keypair.generate();
  await provider.connection.confirmTransaction(
    await provider.connection.requestAirdrop(thief.publicKey, 2 * anchor.web3.LAMPORTS_PER_SOL)
  );

  // Thief closes victim's deposit account and steals the lamports
  await program.methods
    .closeUserDeposit()
    .accounts({
      userDeposit: victimDeposit,
      user: thief.publicKey,
    })
    .signers([thief])
    .rpc();
});
```

#### Recommendation
Add a `has_one = user` check to the `user_deposit` account constraint in `contexts.rs`:

```diff
 #[derive(Accounts)]
 pub struct CloseUserDeposit<'info> {
     #[account(
         mut,
+        has_one = user @ LendingError::Unauthorized,
         close = user,
     )]
     pub user_deposit: Account<'info, UserDeposit>,
     #[account(mut)]
     pub user: Signer<'info>,
 }
```

---

### [H-03] — Draining Vault Liquidity via Stale Account Caching in Flash Loans

* **Severity**: High
* **Location**: `flash_loan.rs:73-81`

#### Description
In Solana, when you perform a Cross-Program Instruction (CPI) call (like sending tokens out of the supply vault to a borrower), the balance change happens on-chain, but the deserialized data inside the program's memory (`ctx.accounts.supply_vault.amount`) does *not* auto-refresh. In `flash_loan.rs`, the code calculates the required repayment based on this stale cached amount:
```rust
let final_balance = ctx.accounts.supply_vault.amount; // Stale cached value!
let required_balance = initial_balance + fee;
```

#### Impact
A borrower can execute a flash loan, receive the borrowed funds, but return absolutely nothing to the vault during the callback. Because the final balance check reads the cached `amount` from initialization, the check succeeds, enabling the borrower to steal the entire vault balance.

#### Proof of Concept
1. Borrower initiates a flash loan instruction.
2. The program transfers the loan amount to the borrower's token account.
3. The borrower executes their custom callback, but does NOT pay back any funds to the `supply_vault`.
4. The program reads `supply_vault.amount` from memory, which still reflects the old balance before the loan was transferred.
5. The transaction succeeds, leaving the vault permanently drained.

#### Recommendation
Reload the `supply_vault` account from the runtime state before validating the repayment:

```diff
     // Execute the callback CPI to external program
     invoke(&callback_ix, callback_accounts)?;
 
+    ctx.accounts.supply_vault.reload()?;
+
     // Check final balance after callback execution
     let final_balance = ctx.accounts.supply_vault.amount;
```

---

### [H-04] — Liquidation Prices Collateral and Debt Identically (Single Oracle)

* **Severity**: High
* **Location**: `liquidate.rs:22-30`

#### Description
When a liquidation occurs, the handler pricing logic retrieves only one single oracle account from `ctx.accounts.oracle` and uses it to calculate both the collateral value and the debt value:
```rust
let asset_price = get_asset_price(&ctx.accounts.oracle)?;
let collateral_value = borrower_deposit.collateral_deposited.checked_mul(asset_price)?;
let borrow_value = borrower_deposit.borrowed_amount.checked_mul(asset_price)?;
```

#### Impact
If the collateral asset is different from the borrowed asset (e.g., collateral is ETH, borrow asset is USDC), the protocol prices both at the exact same dollar value. Consequently, healthy positions can be liquidated incorrectly, and undercollateralized positions can be blocked from liquidation.

#### Proof of Concept
1. Borrower deposits 1 ETH ($3000 value) as collateral and borrows 200 USDC.
2. An oracle account for ETH is passed in. Both ETH and USDC are valued using the ETH price ($3000).
3. The computed value of USDC is calculated as `200 * $3000 = $600,000`, causing the position to appear heavily underwater when it is actually completely healthy.

#### Recommendation
Pass separate oracle accounts for the borrow asset and the collateral asset:

```diff
-   let asset_price = get_asset_price(&ctx.accounts.oracle)?;
-   let collateral_value = borrower_deposit.collateral_deposited.checked_mul(asset_price)?;
-   let borrow_value = borrower_deposit.borrowed_amount.checked_mul(asset_price)?;
+   let collateral_price = get_asset_price(&ctx.accounts.collateral_oracle)?;
+   let borrow_price = get_asset_price(&ctx.accounts.borrow_oracle)?;
+   let collateral_value = borrower_deposit.collateral_deposited.checked_mul(collateral_price)?;
+   let borrow_value = borrower_deposit.borrowed_amount.checked_mul(borrow_price)?;
```

---

### [H-05] — Phantom Debt Accumulation Bricks the Borrowing Pool

* **Severity**: High
* **Location**: `liquidate.rs:86-87`

#### Description
During liquidation, the borrower's local balances are reduced correctly. However, the market-wide counters `market.total_borrows` and `market.total_collateral_deposits` are never updated.

#### Impact
Because `market.total_borrows` is never decremented, every liquidation permanently records phantom debt on the market. As liquidations happen, the market's available liquidity capacity shrinks until new borrows are blocked with `InsufficientLiquidity` errors, permanently bricking the lending pool.

#### Proof of Concept
1. Liquidator invokes `liquidate` to repay 100 USDC of debt.
2. The user's deposit account reflects that they owe 100 USDC less.
3. However, `market.total_borrows` remains unchanged.
4. Future borrowers are unable to borrow due to the protocol falsely believing the pool has reached its utilization limit.

#### Recommendation
Add the missing updates to the market state at the end of the liquidation handler:

```diff
     // Update borrower balances
     borrower_deposit.borrowed_amount -= liquidation_amount as u128;
     borrower_deposit.collateral_deposited -= collateral_to_seize as u128;
+
+    market.total_borrows = market.total_borrows
+        .checked_sub(liquidation_amount as u128)
+        .ok_or(LendingError::MathOverflow)?;
+    market.total_collateral_deposits = market.total_collateral_deposits
+        .checked_sub(collateral_to_seize as u128)
+        .ok_or(LendingError::MathOverflow)?;
```

---

### [H-06] — 98.6x Interest Rate Overcharge due to Solana Slot Clock Miscalculation

* **Severity**: High
* **Location**: `borrow.rs:90`, `repay.rs:23`

#### Description
The protocol calculates flat interest based on slots elapsed. The comments state that a `2%` annual rate is represented as `25u128` per slot over `800,000` slots per year. However, Solana produces approximately `78,894,000` slots per year (assuming 400ms slot times).

#### Impact
The math charges an effective APR of `197.2%` instead of the intended `2%`. Over a single epoch (2 days), a borrower is charged over 10% interest.

#### Proof of Concept
A borrower takes a 100 USDC loan. After exactly one epoch (~2 days or 432,000 slots), the accrued interest is calculated as follows:
$$\text{interest} = 100 \times 25 \times 432,000 / 10^9 = 1.08 \text{ USDC}$$
This corresponds to a $10.8\%$ interest rate for 2 days, yielding a $197.2\%$ APR.

#### Recommendation
Recalculate the interest rates using the correct slot counts. Because a correct division (`0.02 * 1e9 / 78,894,000`) results in `0.253`, which truncates to `0` in integer math, interest calculation should scale up parameters further or shift to an epoch-based compounding model.

---

### [H-07] — Borrowers Charged Interest Before Receiving Loans

* **Severity**: High
* **Location**: `borrow.rs:87-102`, `user_deposit.rs:79`

#### Description
The `UserDeposit` account sets its `last_update_slot` to the current slot during initialization. In subsequent borrow requests, interest is calculated using `Clock::get()?.slot - user_deposit.last_update_slot`.

#### Impact
If a user initializes a deposit account and waits several days (thousands of slots) before executing their first borrow, they are instantly charged accrued interest for that elapsed timeframe despite having had no active loan.

#### Proof of Concept
1. User initializes their deposit account at slot 1,000.
2. The user executes a borrow at slot 10,000.
3. The program computes interest accrued over `10,000 - 1,000 = 9,000` slots, charging the user interest for a time period before they ever borrowed funds.

#### Recommendation
In the `borrow` instruction, if the current `borrowed_amount` is zero, update the `last_update_slot` to the current slot before performing calculations:

```diff
     // Apply simple interest to existing borrows (2% annual rate)
     if user_deposit.borrowed_amount > 0 {
         let current_slot = Clock::get()?.slot;
         let slots_elapsed = current_slot.saturating_sub(user_deposit.last_update_slot);
         // ... accrual ...
+    } else {
+        user_deposit.last_update_slot = Clock::get()?.slot;
     }
```

---

### [H-08] — Math Underflow Traps and Freezes Supplier Liquidity

* **Severity**: High
* **Location**: `withdraw.rs:94-97`

#### Description
The protocol tracks raw user deposit amounts in `user_deposit.supply_deposited`. Separately, interest accrues dynamically on each interaction via `update_market_interest`, which increases `exchange_rate` above 1.0. When withdrawing, `tokens_to_withdraw` is calculated from the cToken value scaled by the `exchange_rate`. This makes `tokens_to_withdraw` larger than the initial raw `supply_deposited`. 

The instruction then executes:
```rust
user_deposit.supply_deposited = user_deposit.supply_deposited.checked_sub(tokens_to_withdraw).ok_or(LendingError::MathOverflow)?;
```

#### Impact
Because `tokens_to_withdraw` exceeds the static `supply_deposited` value, the math check underflows and panics. Consequently, suppliers are locked out from ever withdrawing their funds once interest has accrued.

#### Proof of Concept
1. User deposits 100 USDC.
2. Time passes, and interest accrues on the pool. The cTokens are now worth 101 USDC.
3. The user tries to withdraw their entire balance (101 USDC).
4. The code tries to execute `supply_deposited (100) - tokens_to_withdraw (101)`, resulting in a panic, trapping the user's funds inside the vault.

#### Recommendation
Remove `supply_deposited` tracking from the withdrawal path entirely, and rely purely on the user's cToken balances to handle withdrawals and check balances.

---

### [H-09] — Decimal Mismatches Enable 1000x Over-Borrowing

* **Severity**: High
* **Location**: `borrow.rs:51-74`, `withdraw.rs:38-58`, `liquidate.rs:23-39`

#### Description
When verifying collateralization ratios during `borrow`, `withdraw`, or `liquidate` instructions, the values are computed by multiplying the token balance directly by the oracle price. For example:
```rust
let total_collateral_value = user_deposit.collateral_deposited.checked_mul(collateral_price)?;
let new_borrow_value = new_total_borrowed.checked_mul(borrow_price)?;
```
If the collateral token has a different number of decimals than the borrowed token (e.g. ETH with 9 decimals vs USDC with 6 decimals), `total_collateral_value` ends up with a decimal scaling of `15` ($9 + 6$), while `new_borrow_value` has a decimal scaling of `12` ($6 + 6$). The code then directly compares these values without normalization.

#### Impact
In markets with mismatched decimals, the math comparison is broken. If the borrow token has fewer decimals than the collateral (e.g., borrowing USDC against ETH), the user can borrow up to **1000x more** than their actual borrowing capacity allows. If the reverse is true, users cannot borrow any meaningful amounts.

#### Proof of Concept
1. User deposits 1 ETH (scaled to $10^9$) worth $3000. `total_collateral_value` evaluates to $10^9 \times 3000 \times 10^6 = 3 \times 10^{18}$.
2. User tries to borrow 200,000 USDC ($2 \times 10^{11}$ units). `new_borrow_value` evaluates to $2 \times 10^{11} \times 1 \times 10^6 = 2 \times 10^{17}$.
3. Since $2 \times 10^{17} \le 3 \times 10^{18}$, the program allows the transaction, letting the user borrow $200,000 against just $3,000 of collateral.

#### Recommendation
Normalize the values by adjusting for the decimal difference between the two token mints before comparison:

```rust
// Math normalization algorithm
let normalized_borrow_value = new_borrow_value
    .checked_mul(10u128.pow(collateral_decimals as u32))?
    .checked_div(10u128.pow(borrow_decimals as u32))?;
```

---

### [H-10] — Fake Oracles Bypassing Price Feeds (Missing Owner Checks)

* **Severity**: High
* **Location**: `utils.rs:56-59`

#### Description
The helper function `get_asset_price` receives the oracle account as a raw `AccountInfo` and deserializes it directly using `Oracle::try_deserialize`:
```rust
pub fn get_asset_price(oracle_account: &AccountInfo) -> Result<u128> {
    let oracle = Oracle::try_deserialize(&mut &oracle_account.data.borrow()[..])?;
```
However, the function never validates that the owner of the `oracle_account` is actually the `meta_lend` program ID.

#### Impact
An attacker can deploy a custom program that creates an account containing a fake serialized `Oracle` struct with arbitrary prices, and pass this account as the oracle. Because the owner is not checked, the program will successfully deserialize the attacker's fake oracle and accept any arbitrary price, allowing the attacker to borrow infinite funds or trigger unauthorized liquidations.

#### Proof of Concept
1. Attacker deploys a custom program that writes a dummy struct layout resembling the `Oracle` state.
2. The attacker sets the price field in the fake struct to $999,999.
3. The attacker passes this fake account as the `oracle` to the protocol. The deserialization succeeds, allowing the attacker to borrow against fabricated asset values.

#### Recommendation
Add an explicit owner verification check in `get_asset_price`:

```diff
 pub fn get_asset_price(oracle_account: &AccountInfo) -> Result<u128> {
+    require_keys_eq!(
+        *oracle_account.owner,
+        crate::ID,
+        LendingError::InvalidOracleAddress
+    );
     // Deserialize oracle account
     let oracle = Oracle::try_deserialize(&mut &oracle_account.data.borrow()[..])?;
```

---

### [H-11] — Zero-Price Oracle Edge Case Allows Collateral-Free Borrowing

* **Severity**: High
* **Location**: `utils.rs:56-78`, `borrow.rs:67-74`

#### Description
The `get_asset_price` helper retrieves the oracle price and returns it. There is no check verifying if the returned price is strictly greater than zero.

```rust
let new_borrow_value = new_total_borrowed.checked_mul(borrow_price)?;
require!(
    new_borrow_value <= max_borrow_value,
    LendingError::InsufficientCollateral
);
```

#### Impact
If the oracle price for any borrowable asset drops to zero (or is initialized to 0), `new_borrow_value` will evaluate to `0`. The check `0 <= max_borrow_value` will always pass, allowing users to borrow an unlimited quantity of the zero-priced asset without posting any collateral.

#### Proof of Concept
1. An asset price crashes to 0 on the oracle feed.
2. A user initiates a borrow request for 1,000,000 units of that asset.
3. Since `borrow_price` is 0, the computed debt value is `0`.
4. The borrow succeeds without requiring any collateral deposits.

#### Recommendation
Enforce that oracle prices must be strictly positive:

```diff
     if oracle.confidence > oracle.price / 20 {
         // ...
     }
+    require!(oracle.price > 0, LendingError::InvalidOracleData);
```

---

### [M-01] — Arbitrary Oracle Keys Allow Manipulation of Price Feeds

* **Severity**: Medium
* **Location**: `contexts.rs`, `borrow.rs:26-27`, `withdraw.rs:34-35`

#### Description
In the `Borrow` and `Withdraw` contexts, the oracle accounts used to price assets are supplied as raw `AccountInfo` arguments without checking their address integrity against the initialized values in the `Market` state account.

#### Impact
An attacker can swap the oracle accounts (e.g. use USDC oracle for ETH price) or create a fake oracle to inflate/deflate prices to exploit the protocol's loan thresholds.

#### Proof of Concept
1. Attacker supplies a custom oracle account that outputs a low price for their borrow asset and a high price for their collateral asset.
2. The transaction proceeds, pricing assets according to the attacker-supplied oracles rather than the officially configured oracles.

#### Recommendation
Add address constraints in the Anchor context to match the oracle accounts against `market.supply_oracle` and `market.collateral_oracle`:

```diff
 #[derive(Accounts)]
 pub struct Borrow<'info> {
     // ...
+    #[account(
+        address = market.collateral_oracle @ LendingError::InvalidOracleAddress
+    )]
+    /// CHECK: Checked against market state
+    pub collateral_oracle: AccountInfo<'info>,
+    #[account(
+        address = market.supply_oracle @ LendingError::InvalidOracleAddress
+    )]
+    /// CHECK: Checked against market state
+    pub borrow_oracle: AccountInfo<'info>,
 }
```

---

### [M-02] — Free Flash Loans for Small Amounts (rounding down to zero)

* **Severity**: Medium
* **Location**: `flash_loan.rs:74`

#### Description
The flash loan fee calculation is implemented as:
```rust
let fee = amount * 30 / 10000;
```
If the requested loan `amount` is less than `334`, the division rounds down to `0`.

#### Impact
Borrowers can extract micro flash loans for free, dodging the 0.3% protocol fee.

#### Proof of Concept
A borrower requests a flash loan of `300` units of USDC. The computed fee is:
$$\text{fee} = 300 \times 30 / 10000 = 0$$
The borrower pays back exactly `300` USDC, bypassing the protocol fee.

#### Recommendation
Perform ceiling division to round up the fee to the nearest unit:

```diff
-   let fee = amount * 30 / 10000;
+   let fee = (amount * 30 + 9999) / 10000;
```

---

### [M-03] — Underflow Panics Prevent Debt Repayments

* **Severity**: Medium
* **Location**: `repay.rs:30-31`, `repay.rs:59-62`

#### Description
Interest accrued during `borrow` and `repay` updates the borrower's local `borrowed_amount` but never updates `market.total_borrows`. When the borrower attempts to repay the debt, `repay_amount` contains the accrued interest, which gets subtracted from `market.total_borrows`.

#### Impact
If a borrower tries to repay their debt after interest has accrued, the repayment amount will be larger than the recorded market total borrows, triggering an underflow panic that aborts the repayment transaction.

#### Proof of Concept
1. User borrows 100 USDC.
2. Time passes, interest accrues, increasing the user's debt locally to 105 USDC.
3. User executes a `repay` of 105 USDC.
4. The program attempts to subtract 105 USDC from `market.total_borrows` (which is still recorded as 100 USDC).
5. The subtraction underflows, causing the repayment to fail.

#### Recommendation
Update `market.total_borrows` whenever interest increments are calculated:

```diff
         user_deposit.borrowed_amount = user_deposit
             .borrowed_amount
             .saturating_add(interest_increment);
+        market.total_borrows = market.total_borrows
+            .saturating_add(interest_increment);
```

---

### [M-04] — Dead Circuit Breakers Prevent Emergency Pauses

* **Severity**: Medium
* **Location**: `state.rs:8, 35`

#### Description
The `ProtocolState` struct has an `is_paused` flag, and the `Market` state struct has an `is_active` flag. However, none of the lending instructions (supply, borrow, withdraw, liquidate) validate these states.

#### Impact
In the event of an ongoing exploit, the administrator's ability to pause the protocol or deactivate a market will have no effect, allowing the attacker to continue draining funds.

#### Proof of Concept
1. The admin calls `pause_protocol` to stop activity during a hack.
2. The hacker continues executing `borrow` and `withdraw` instructions unaffected, as none of the endpoints verify the pause status.

#### Recommendation
Add validation checks to the instruction execution paths or use custom attributes to assert `!protocol_state.is_paused` and `market.is_active`.

---

### [M-05] — PDA Pre-funding Griefing Blocks Account Creation

* **Severity**: Medium
* **Location**: `user_deposit.rs:15-17`

#### Description
In `initialize_user_deposit`, the code checks if the target `UserDeposit` PDA account has already been created by evaluating:
```rust
if user_deposit_info.lamports() > 0 {
    return Err(LendingError::UserDepositAlreadyExists.into());
}
```

#### Impact
An attacker can easily calculate any user's future `UserDeposit` PDA address and transfer a single lamport to it before the user calls initialization. Since `lamports()` is now `1 > 0`, the transaction will permanently fail, preventing the victim from ever opening a deposit account on the protocol.

#### Proof of Concept
1. Attacker derives the `UserDeposit` PDA for a target user's address.
2. The attacker transfers 1 lamport to this PDA address.
3. When the user attempts to initialize their account, the program sees `lamports() > 0` and throws an error, permanently blocking the user from the protocol.

#### Recommendation
Verify if the account owner matches the program ID, rather than checking the raw lamport balance:

```diff
-   if user_deposit_info.lamports() > 0 {
+   if user_deposit_info.owner == ctx.program_id {
        return Err(LendingError::UserDepositAlreadyExists.into());
    }
```

---

### [M-06] — Fake Protocol State Account Injection Hijacks Market Counters

* **Severity**: Medium
* **Location**: `contexts.rs:20-61`, `market.rs:33`

#### Description
In the `CreateMarket` context struct, the `protocol_state` account is passed without any `seeds` constraint validation to ensure it matches the actual global `protocol_state` initialized by the admin.

#### Impact
An attacker can supply a fake `ProtocolState` account they control. While the new market is successfully initialized, the global counter `protocol_state.total_markets` gets incremented on the attacker's fake account rather than the official protocol state.

#### Proof of Concept
1. Attacker calls `create_market` passing an account they created as `protocol_state`.
2. The market initializes successfully, but the counter increment `protocol_state.total_markets += 1` is written to the attacker's account, leaving the official protocol state out of sync.

#### Recommendation
Add the correct seeds check to the `protocol_state` account inside the `CreateMarket` context:

```diff
     #[account(
-        mut
+        mut,
+        seeds = [b"protocol"],
+        bump = protocol_state.bump
     )]
     pub protocol_state: Account<'info, ProtocolState>,
```

---

### [M-07] — Unbounded Collateral Factors and Liquidation Thresholds

* **Severity**: Medium
* **Location**: `market.rs:23-24`

#### Description
The `create_market` instruction handler sets `collateral_factor` and `liquidation_threshold` parameters directly from user inputs without verifying if these values are sensible.

#### Impact
The creator can set the `collateral_factor` higher than 100% (`> 10000`), allowing users to borrow more than the collateral value. They can also set the `collateral_factor` higher than or equal to the `liquidation_threshold`, resulting in borrowers getting immediately liquidated right after borrowing.

#### Proof of Concept
1. Market creator creates a market with a collateral factor of `12,000` (120%).
2. Users deposit $100 of collateral and borrow $120 of assets, instantly leaving the protocol with bad debt.

#### Recommendation
Add range validations in the initialization phase:

```rust
require!(collateral_factor < liquidation_threshold, LendingError::InvalidParameters);
require!(liquidation_threshold <= 10000, LendingError::InvalidParameters);
```

---

### [M-08] — Liquidation of Bad Debt Blocked by Underflow Panics

* **Severity**: Medium
* **Location**: `liquidate.rs:41-43`, `liquidate.rs:87`

#### Description
In `liquidate.rs`, the seized collateral is calculated as `liquidation_amount * 1100 / 1000`. The handler then immediately subtracts this from the borrower's deposited collateral:
```rust
borrower_deposit.collateral_deposited -= collateral_to_seize as u128;
```

#### Impact
If the borrower's total collateral value falls significantly below their debt (bad debt scenario), the calculated `collateral_to_seize` will exceed `borrower_deposit.collateral_deposited`. The subtraction will underflow and panic, reverting the transaction. Liquidators will be permanently blocked from liquidating highly undercollateralized accounts.

#### Proof of Concept
1. Borrower has 10 USDC of collateral remaining but 20 USDC of debt (due to price crashes).
2. Liquidator attempts to repay 15 USDC of debt to seize the remaining collateral.
3. The program calculates `collateral_to_seize = 15 * 1.1 = 16.5` USDC value.
4. The code tries to execute `10 - 16.5`, resulting in an underflow panic and aborting the transaction.

#### Recommendation
Cap the amount of collateral to seize to the maximum amount actually deposited:

```diff
-   let collateral_to_seize = liquidation_amount * liquidation_bonus / 1000;
+   let collateral_to_seize = std::cmp::min(
+       (liquidation_amount * liquidation_bonus / 1000) as u128,
+       borrower_deposit.collateral_deposited
+   ) as u64;
```

---

## Methodology

### Approach
1. **Manual Code Review** — Performed a line-by-line inspection of all Anchor source files in the `programs/capstone/src/` directory.
2. **Data Flow Analysis** — Traced state transitions across all money-handling entry points (`supply`, `borrow`, `repay`, `withdraw`, `liquidate`, `flash_loan`).
3. **Exploit Integration** — Verified logical flaws (such as cache coherence, missing signatures, and division rounding) using targeted exploit scripts in the test suite.
4. **Fix Verification** — Proposed remediation for each finding with reasoning.

### Files Reviewed

| File | Lines | Reviewed |
|------|-------|----------|
| `lib.rs` | 86 | ✅ |
| `contexts.rs` | 363 | ✅ |
| `state.rs` | 55 | ✅ |
| `utils.rs` | 136 | ✅ |
| `instructions/borrow.rs` | 216 | ✅ |
| `instructions/supply.rs` | 64 | ✅ |
| `instructions/withdraw.rs` | 120 | ✅ |
| `instructions/repay.rs` | 91 | ✅ |
| `instructions/liquidate.rs` | 96 | ✅ |
| `instructions/flash_loan.rs` | 86 | ✅ |
| `instructions/market.rs` | 44 | ✅ |
| `instructions/market_admin.rs` | 19 | ✅ |
| `instructions/oracle.rs` | 42 | ✅ |
| `instructions/protocol.rs` | 21 | ✅ |
| `instructions/user_deposit.rs` | 118 | ✅ |
| `errors.rs` | 45 | ✅ |

---

## Disclaimer

This security review was conducted as part of the Rektoff Bootcamp C5 capstone audit block. While manual verification was thorough, this audit does not guarantee the absolute security of the compiled program on-chain.
