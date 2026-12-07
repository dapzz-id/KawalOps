use serde::Serialize;
use thiserror::Error;

use crate::config::belibayar::BeliBayarFeeMode;

/// Fixed integer percentage denominator (`10_000_000` = 100.00000%).
/// Example: `0.7%` is represented as `70_000`, `2.5%` as `250_000`.
pub const FEE_PERCENT_SCALE: u128 = 10_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeliBayarQuote {
    pub subtotal_amount: i64,
    pub admin_fee_amount: i64,
    pub total_payable_amount: i64,
    pub fee_mode: String,
    pub fee_percent_ppm: i64,
    pub fee_flat_idr: i64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BeliBayarFeeError {
    #[error("Subtotal package price must be positive (got {0})")]
    InvalidSubtotal(i64),
    #[error("Flat fee cannot be negative (got {0})")]
    InvalidFlatFee(i64),
    #[error("Percentage fee must be within [0, {FEE_PERCENT_SCALE}) ppm (got {0})")]
    InvalidPercentFee(i64),
    #[error("Monetary calculation overflowed i64 range")]
    ArithmeticOverflow,
}

/// Pure integer server-side admin fee calculator (`BeliBayarFeeService`).
///
/// Guarantees 0% merchant fee loss (`100%` net package price) and eliminates IEEE-754 float drift:
/// - `pass_through`: `total = subtotal + ceil(subtotal * r) + F`
/// - `gross_up`: `total = ceil((subtotal + F) / (1 - r))`
pub struct BeliBayarFeeService;

impl BeliBayarFeeService {
    pub fn calculate_quote(
        subtotal_idr: i64,
        fee_mode: BeliBayarFeeMode,
        fee_percent_ppm: i64,
        fee_flat_idr: i64,
    ) -> Result<BeliBayarQuote, BeliBayarFeeError> {
        if subtotal_idr <= 0 {
            return Err(BeliBayarFeeError::InvalidSubtotal(subtotal_idr));
        }
        if fee_flat_idr < 0 {
            return Err(BeliBayarFeeError::InvalidFlatFee(fee_flat_idr));
        }
        if !(0..FEE_PERCENT_SCALE as i64).contains(&fee_percent_ppm) {
            return Err(BeliBayarFeeError::InvalidPercentFee(fee_percent_ppm));
        }

        let subtotal = subtotal_idr as u128;
        let rate_ppm = fee_percent_ppm as u128;
        let flat = fee_flat_idr as u128;

        let (admin_fee, total_payable) = match fee_mode {
            BeliBayarFeeMode::PassThrough => {
                let pct_fee = subtotal
                    .checked_mul(rate_ppm)
                    .ok_or(BeliBayarFeeError::ArithmeticOverflow)?
                    .div_ceil(FEE_PERCENT_SCALE);
                let fee = pct_fee
                    .checked_add(flat)
                    .ok_or(BeliBayarFeeError::ArithmeticOverflow)?;
                let total = subtotal
                    .checked_add(fee)
                    .ok_or(BeliBayarFeeError::ArithmeticOverflow)?;
                (fee, total)
            }
            BeliBayarFeeMode::GrossUp => {
                let numerator = subtotal
                    .checked_add(flat)
                    .ok_or(BeliBayarFeeError::ArithmeticOverflow)?
                    .checked_mul(FEE_PERCENT_SCALE)
                    .ok_or(BeliBayarFeeError::ArithmeticOverflow)?;
                let denominator = FEE_PERCENT_SCALE - rate_ppm;
                let total = numerator.div_ceil(denominator);
                let fee = total
                    .checked_sub(subtotal)
                    .ok_or(BeliBayarFeeError::ArithmeticOverflow)?;
                (fee, total)
            }
        };

        let admin_fee_amount =
            i64::try_from(admin_fee).map_err(|_| BeliBayarFeeError::ArithmeticOverflow)?;
        let total_payable_amount =
            i64::try_from(total_payable).map_err(|_| BeliBayarFeeError::ArithmeticOverflow)?;

        Ok(BeliBayarQuote {
            subtotal_amount: subtotal_idr,
            admin_fee_amount,
            total_payable_amount,
            fee_mode: fee_mode.as_str().to_string(),
            fee_percent_ppm,
            fee_flat_idr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass_through_computes_exact_ceil_percentage_and_flat_fee() {
        // QRIS 0.7% (`70_000` / 10_000_000) on Lite monthly Rp 150.000
        let q = BeliBayarFeeService::calculate_quote(
            150_000,
            BeliBayarFeeMode::PassThrough,
            70_000,
            0,
        )
        .unwrap();
        assert_eq!(q.subtotal_amount, 150_000);
        assert_eq!(q.admin_fee_amount, 1_050);
        assert_eq!(q.total_payable_amount, 151_050);

        // Non-divisible fractional check: 144_444 * 0.007 = 1011.108 -> ceil = 1_012
        let q_frac = BeliBayarFeeService::calculate_quote(
            144_444,
            BeliBayarFeeMode::PassThrough,
            70_000,
            500,
        )
        .unwrap();
        assert_eq!(q_frac.admin_fee_amount, 1_512);
        assert_eq!(q_frac.total_payable_amount, 145_956);

        // Pure flat VA fee Rp 4.000 on Standar Rp 300.000
        let q_va = BeliBayarFeeService::calculate_quote(
            300_000,
            BeliBayarFeeMode::PassThrough,
            0,
            4_000,
        )
        .unwrap();
        assert_eq!(q_va.admin_fee_amount, 4_000);
        assert_eq!(q_va.total_payable_amount, 304_000);
    }

    #[test]
    fn gross_up_guarantees_full_merchant_net_receipt_to_1_idr_precision() {
        let plans = [
            150_000, 1_440_000, // Lite
            300_000, 2_880_000, // Standar
            600_000, 5_760_000, // Plus
            1_500_000, 14_400_000, // Pro
            3_000_000, 28_800_000, // Ultra
        ];
        let tariffs = [
            (70_000_i64, 0_i64),   // QRIS 0.7%
            (150_000, 0),          // E-Wallet 1.5%
            (200_000, 0),          // OVO 2.0%
            (290_000, 2_000),      // Card-like 2.9% + Rp 2.000
            (0, 4_000),            // VA flat Rp 4.000
        ];

        for price in plans {
            for (r_ppm, flat) in tariffs {
                let q = BeliBayarFeeService::calculate_quote(
                    price,
                    BeliBayarFeeMode::GrossUp,
                    r_ppm,
                    flat,
                )
                .unwrap();
                assert_eq!(q.subtotal_amount, price);
                assert_eq!(q.total_payable_amount, price + q.admin_fee_amount);

                // Even if gateway deducts ceil(total * r) + F, net merchant receipt >= subtotal
                let total = q.total_payable_amount as u128;
                let worst_case_pct_fee = (total * (r_ppm as u128)).div_ceil(FEE_PERCENT_SCALE);
                let net_received = total - worst_case_pct_fee - (flat as u128);
                assert!(
                    net_received >= (price as u128),
                    "gross_up underpaid merchant on price={price}, r={r_ppm}, flat={flat}: total={total}, net={net_received}"
                );
                // Tightness check: total - 1 would drop below exact gross-up threshold
                let lower_total = total - 1;
                let lower_exact_net_scaled =
                    lower_total * (FEE_PERCENT_SCALE - (r_ppm as u128)) - (flat as u128) * FEE_PERCENT_SCALE;
                assert!(
                    lower_exact_net_scaled < (price as u128) * FEE_PERCENT_SCALE,
                    "gross_up was not minimal ceil for price={price}, r={r_ppm}, flat={flat}"
                );
            }
        }

        // Exact reference value check: 150_000 / (1 - 0.007) = 151_057.4018 -> 151_058
        let q =
            BeliBayarFeeService::calculate_quote(150_000, BeliBayarFeeMode::GrossUp, 70_000, 0)
                .unwrap();
        assert_eq!(q.total_payable_amount, 151_058);
        assert_eq!(q.admin_fee_amount, 1_058);
    }

    #[test]
    fn rejects_invalid_rates_and_amounts() {
        assert_eq!(
            BeliBayarFeeService::calculate_quote(0, BeliBayarFeeMode::GrossUp, 70_000, 0),
            Err(BeliBayarFeeError::InvalidSubtotal(0))
        );
        assert_eq!(
            BeliBayarFeeService::calculate_quote(100_000, BeliBayarFeeMode::GrossUp, 70_000, -1),
            Err(BeliBayarFeeError::InvalidFlatFee(-1))
        );
        assert_eq!(
            BeliBayarFeeService::calculate_quote(
                100_000,
                BeliBayarFeeMode::GrossUp,
                FEE_PERCENT_SCALE as i64,
                0
            ),
            Err(BeliBayarFeeError::InvalidPercentFee(FEE_PERCENT_SCALE as i64))
        );
    }
}
