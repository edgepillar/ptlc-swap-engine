//! The files that the parties write before a swap, Alice's terms and Bob's
//! limits, from what each of them gives and gets.
//!
//! Every time in them follows from how long a step may take ([`Pace`]). Both
//! files come from the same rules. So for the same deal and the same pace,
//! Bob's limits admit Alice's terms for as long as she may still fund.

use ptlc_swap_engine::{
    nom::{QSR, TokenStandard, ZNN, token_standard},
    session::{agreement::BitcoinNetwork, v1b},
};
use serde_json::{Value, json};

use super::{Failure, hex};

/// A momentum comes about every ten seconds.
const MOMENTUM: u64 = 10;
/// How far a party's clock may be from the chain's, in seconds.
const SKEW: u64 = 10;
/// The longest that a step may take: thirty days.
const LONGEST: u64 = 30 * 24 * 60 * 60;

/// What a party gives or gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sum {
    /// Base units of a NoM token.
    Token(TokenStandard, u128),
    /// Satoshis.
    Bitcoin(u64),
}

/// Read `2.5 ZNN`, `0.001 BTC` or `10 zts1...`. `decimals` looks up with how
/// many decimals any other token is written.
pub fn sum(
    text: &str,
    decimals: impl Fn(&TokenStandard) -> Result<u32, Failure>,
) -> Result<Sum, Failure> {
    let usage =
        || format!("{text:?} is no sum such as \"2.5 ZNN\", \"0.001 BTC\" or \"10 zts1...\"");
    let words: Vec<&str> = text.split_whitespace().collect();
    let [amount, unit] = words[..] else {
        return Err(usage());
    };
    let base = |decimals| {
        units(amount, decimals).ok_or_else(|| {
            format!("{amount} is no amount above zero with at most {decimals} decimals")
        })
    };
    match unit {
        "BTC" => {
            let amount = u64::try_from(base(8)?).map_err(|_| usage())?;
            Ok(Sum::Bitcoin(amount))
        }
        "ZNN" => Ok(Sum::Token(ZNN, base(8)?)),
        "QSR" => Ok(Sum::Token(QSR, base(8)?)),
        other => {
            let token = token_standard(other).ok_or_else(usage)?;
            Ok(Sum::Token(token, base(decimals(&token)?)?))
        }
    }
}

/// The decimal number `text` in units of its last of `decimals` places.
/// `None` for zero, for more places, and for anything but digits and a point.
fn units(text: &str, decimals: u32) -> Option<u128> {
    let (whole, places) = match text.split_once('.') {
        Some((whole, places)) if !places.is_empty() => (whole, places),
        Some(_) => return None,
        None => (text, ""),
    };
    let digits = |part: &str| part.bytes().all(|digit| digit.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(places) {
        return None;
    }
    let missing = decimals.checked_sub(u32::try_from(places.len()).ok()?)?;
    let number: u128 = format!("{whole}{places}").parse().ok()?;
    number
        .checked_mul(10u128.checked_pow(missing)?)
        .filter(|units| *units > 0)
}

/// How long each step may take, in seconds.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// From now until Alice funds. Bob has to have accepted by then.
    pub start: u64,
    /// Until a NoM send is confirmed.
    pub confirm: u64,
    /// Until a Bitcoin transaction is confirmed, in v1b.
    pub btc_confirm: u64,
    /// How many momentums confirm a NoM send, and how many blocks a Bitcoin
    /// transaction.
    pub depth: (u64, u32),
}

impl Pace {
    /// Refuse a pace that leaves a window no time beside the clocks, or that
    /// no agreement can hold.
    pub fn check(self) -> Result<Self, Failure> {
        if self.confirm < 2 * SKEW {
            return Err(format!("--confirm needs at least {} seconds", 2 * SKEW));
        }
        let (momentums, _) = self.depth;
        if self.confirm < MOMENTUM.saturating_mul(momentums) {
            return Err(format!(
                "--confirm needs at least {MOMENTUM} seconds for each of the --confirmations"
            ));
        }
        if self.start == 0 || self.btc_confirm == 0 {
            return Err("--start-within and --btc-confirm need at least a second".into());
        }
        if [self.start, self.confirm, self.btc_confirm]
            .iter()
            .any(|seconds| *seconds > LONGEST)
        {
            return Err("no step can take more than thirty days".into());
        }
        Ok(self)
    }

    /// How long Alice has for her Unlock once Bob's funds are confirmed: to
    /// see them and to have it confirmed.
    fn alice_window(self) -> u64 {
        2 * self.confirm + SKEW
    }

    /// How long Bob's claim may take in v1b. Blocks a second apart, as on
    /// regtest, say little about how fast he is himself.
    fn btc_window(self) -> u64 {
        self.btc_confirm.max(60)
    }

    /// From now until Bob's leg expires.
    fn first_expiry(self, bitcoin: bool) -> u64 {
        let alice_funds = if bitcoin {
            self.btc_confirm
        } else {
            self.confirm
        };
        self.start + alice_funds + self.confirm + self.alice_window()
    }

    /// The least time from that expiry until Alice may take her own leg
    /// back: Bob's answer, after an Unlock at the last moment.
    fn answer(self, bitcoin: bool) -> u64 {
        self.confirm
            + if bitcoin {
                self.btc_window()
            } else {
                self.confirm
            }
    }
}

/// The NoM chain of a swap: its identifier and its genesis momentum.
pub type NomChain = (u64, [u8; 32]);
/// The Bitcoin chain of a v1b swap, and its genesis block.
pub type BitcoinChain = (BitcoinNetwork, [u8; 32]);

/// Alice's terms, at `now`, for a swap of what she gives for what she gets.
pub fn terms(
    (give, get): (Sum, Sum),
    pace: Pace,
    fee_sat: u64,
    (chain_id, genesis): NomChain,
    bitcoin: Option<BitcoinChain>,
    now: i64,
) -> Result<Value, Failure> {
    let Sum::Token(token, amount) = get else {
        return Err(
            "Alice writes the terms, and she gives the bitcoin: --get needs a token".into(),
        );
    };
    let on_bitcoin = matches!(give, Sum::Bitcoin(_));
    let expiry = now.saturating_add_unsigned(pace.first_expiry(on_bitcoin));
    // One more step than Bob needs at least.
    let spare = pace.answer(on_bitcoin) + pace.confirm;
    let leg = |token: TokenStandard, amount: u128, expiry: i64| json!({"token": hex(&token), "amount": amount.to_string(), "expiry": expiry});
    let mut terms = json!({
        "chain_id": chain_id,
        "genesis": hex(&genesis),
        "confirmations": pace.depth.0,
        "timing": {
            "confirm": pace.confirm,
            "skew": SKEW,
            "alice_window": pace.alice_window(),
        },
    });
    match give {
        Sum::Token(given, given_amount) => {
            terms["profile"] = "v1a".into();
            let last = expiry.saturating_add_unsigned(spare);
            terms["long"] = leg(given, given_amount, last);
            terms["short"] = leg(token, amount, expiry);
            terms["timing"]["bob_window"] = pace.confirm.into();
        }
        Sum::Bitcoin(amount_sat) => {
            let (network, genesis) = bitcoin
                .ok_or("a swap for bitcoin also needs --bitcoin-rpc and --bitcoin-cookie")?;
            let lead = network.median_time_lead().unsigned_abs();
            terms["profile"] = "v1b".into();
            terms["nom"] = leg(token, amount, expiry);
            terms["bitcoin"] = json!({
                "network": network,
                "genesis": hex(&genesis),
                "amount_sat": amount_sat,
                "locktime": expiry.saturating_add_unsigned(spare + lead),
                "fee_sat": fee_sat,
                "confirmations": pace.depth.1,
            });
            terms["timing"]["btc_confirm"] = pace.btc_confirm.into();
            terms["timing"]["btc_window"] = pace.btc_window().into();
        }
    }
    Ok(terms)
}

/// Bob's limits for a swap of what he gives for what he gets.
pub fn limits((give, get): (Sum, Sum), pace: Pace, fee_sat: u64) -> Result<Value, Failure> {
    let Sum::Token(token, amount) = give else {
        return Err("Bob writes the limits, and he gets the bitcoin: --give needs a token".into());
    };
    let on_bitcoin = matches!(get, Sum::Bitcoin(_));
    let mut limits = json!({
        "pay": {"token": hex(&token), "amount": amount.to_string()},
        "lock_at_most": pace.first_expiry(on_bitcoin) + SKEW,
        "answer_at_least": pace.answer(on_bitcoin),
        "confirmations_at_least": pace.depth.0,
    });
    match get {
        Sum::Token(token, amount) => {
            limits["profile"] = "v1a".into();
            limits["receive"] = json!({"token": hex(&token), "amount": amount.to_string()});
        }
        Sum::Bitcoin(amount_sat) => {
            // His claim's fee comes out of the bitcoin, so he takes none that
            // is higher than what he was told. One sat per vbyte passes every
            // node's default relay floor.
            let receive = amount_sat
                .checked_sub(fee_sat)
                .filter(|sat| *sat > 0)
                .ok_or("the bitcoin does not cover the fee")?;
            limits["profile"] = "v1b".into();
            limits["receive_sat"] = receive.into();
            limits["fee_sat_at_least"] = fee_sat.min(v1b::CLAIM_VSIZE).into();
            limits["fee_sat_at_most"] = fee_sat.into();
            limits["bitcoin_confirmations_at_least"] = pace.depth.1.into();
        }
    }
    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sum_is_an_amount_and_what_it_is_of() {
        let decimals = |_: &TokenStandard| Ok(3);
        let read = |text: &str| sum(text, decimals);
        assert_eq!(read("2.5 ZNN"), Ok(Sum::Token(ZNN, 250_000_000)));
        assert_eq!(read(" 30  QSR "), Ok(Sum::Token(QSR, 3_000_000_000)));
        assert_eq!(read("0.00000001 BTC"), Ok(Sum::Bitcoin(1)));
        assert_eq!(read("0.00150000 BTC"), Ok(Sum::Bitcoin(150_000)));
        // Any other token has as many decimals as its issuer chose.
        assert_eq!(
            read("7.25 zts1znnxxxxxxxxxxxxx9z4ulx"),
            Ok(Sum::Token(ZNN, 7_250))
        );
        for text in [
            "",
            "2",
            "ZNN",
            "2 znn",
            "2 ZNN more",
            "2ZNN",
            "-2 ZNN",
            "+2 ZNN",
            "0 ZNN",
            "0.0 ZNN",
            ".5 ZNN",
            "5. ZNN",
            "1.2.3 ZNN",
            "1e3 ZNN",
            "1,5 ZNN",
            "0.000000001 ZNN",
            "0.000000010 ZNN",
            "340282366920938463463374607431768211456 ZNN",
            "184467440738 BTC",
            "1 zts1znnxxxxxxxxxxxxx9z4uly",
            "1 z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady",
        ] {
            assert!(read(text).is_err(), "{text}");
        }
        let unknown = |_: &TokenStandard| Err("no such token".to_owned());
        assert_eq!(sum("1 QSR", unknown), Ok(Sum::Token(QSR, 100_000_000)));
        assert_eq!(
            sum("1 zts1znnxxxxxxxxxxxxx9z4ulx", unknown),
            Err("no such token".to_owned())
        );
    }

    #[test]
    fn a_pace_leaves_every_window_time() {
        let pace = |start, confirm, btc_confirm| {
            Pace {
                start,
                confirm,
                btc_confirm,
                depth: (2, 2),
            }
            .check()
        };
        assert!(pace(1, 20, 1).is_ok());
        assert!(pace(LONGEST, LONGEST, LONGEST).is_ok());
        for refused in [
            pace(0, 40, 30),
            pace(600, 19, 30),
            pace(600, 40, 0),
            pace(LONGEST + 1, 40, 30),
            pace(600, LONGEST + 1, 30),
            pace(600, 40, u64::MAX),
        ] {
            assert!(refused.is_err());
        }
        // The agreement needs ten seconds for each momentum.
        let deep = |confirm, momentums| {
            Pace {
                start: 1,
                confirm,
                btc_confirm: 1,
                depth: (momentums, 100),
            }
            .check()
        };
        assert!(deep(60, 6).is_ok());
        assert!(deep(59, 6).is_err());
        assert!(deep(60, u64::MAX).is_err());
    }

    #[test]
    fn each_party_writes_its_own_file() {
        let (tokens, coins) = (Sum::Token(QSR, 5), Sum::Bitcoin(100_000));
        let pace = Pace {
            start: 600,
            confirm: 40,
            btc_confirm: 30,
            depth: (1, 2),
        };
        let nom = (69, [7; 32]);
        let btc = Some((BitcoinNetwork::Regtest, [8; 32]));
        assert!(terms((tokens, coins), pace, 1_000, nom, btc, 0).is_err());
        assert!(terms((coins, tokens), pace, 1_000, nom, None, 0).is_err());
        assert!(terms((coins, tokens), pace, 1_000, nom, btc, 0).is_ok());
        assert!(limits((coins, tokens), pace, 1_000).is_err());
        assert!(limits((tokens, coins), pace, 1_000).is_ok());
        assert!(limits((tokens, coins), pace, 100_000).is_err());
        assert!(limits((tokens, coins), pace, 99_999).is_ok());
    }
}
