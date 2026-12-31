//! A swap in words, for the person who has just agreed to it. The agreement
//! itself has base units and seconds, in which a slip is easy to miss.

use ptlc_swap_engine::{
    nom::{QSR, TokenStandard, ZNN, address_text, token_text},
    session::{
        LegId, Role, Session,
        agreement::Terms,
        status::{away, utc},
    },
};

use super::hex;

/// ZNN, QSR and bitcoin all have eight decimals.
const DECIMALS: u8 = 8;

/// `units` of the last of eight places as a decimal number.
fn decimal(units: u128) -> String {
    decimal_of(units, DECIMALS)
}

/// `units` of the last of so many `places` as a decimal number.
fn decimal_of(units: u128, places: u8) -> String {
    let places = usize::from(places);
    let digits = format!("{units:0>width$}", width = places + 1);
    let (whole, places) = digits.split_at(digits.len() - places);
    match places.trim_end_matches('0') {
        "" => whole.to_owned(),
        places => format!("{whole}.{places}"),
    }
}

/// An amount as `terms` and `limits` take it. Only a node knows how many
/// decimals another token has.
pub fn tokens(units: u128, token: &TokenStandard) -> String {
    match *token {
        ZNN => format!("{} ZNN", decimal(units)),
        QSR => format!("{} QSR", decimal(units)),
        _ => format!("{units} base units of {}", token_text(token)),
    }
}

/// The same for an amount of which the node has told the `decimals`.
pub fn tokens_with(units: u128, token: &TokenStandard, decimals: u8) -> String {
    match *token {
        ZNN | QSR => tokens(units, token),
        _ => format!("{} {}", decimal_of(units, decimals), token_text(token)),
    }
}

fn bitcoin(sat: u64) -> String {
    format!("{} BTC", decimal(sat.into()))
}

/// What `role` gives and gets under `terms`, and from when on its own comes
/// back if the peer stops.
fn deal(terms: &Terms, role: Role) -> (String, String, i64) {
    match (terms, role) {
        (Terms::V1a(swap), role) => {
            let leg = |leg| tokens(swap.leg(leg).amount, &swap.leg(leg).token);
            let (own, peers) = match role {
                Role::Alice => (LegId::Long, LegId::Short),
                Role::Bob => (LegId::Short, LegId::Long),
            };
            (leg(own), leg(peers), swap.reclaim_from(own))
        }
        (Terms::V1b(swap), Role::Alice) => (
            format!(
                "{} and the fee of the funding",
                bitcoin(swap.bitcoin.amount_sat)
            ),
            tokens(swap.nom.amount, &swap.nom.token),
            i64::from(swap.bitcoin.locktime),
        ),
        (Terms::V1b(swap), Role::Bob) => (
            tokens(swap.nom.amount, &swap.nom.token),
            format!(
                "{}, which is less the fee of {} sat",
                bitcoin(swap.bitcoin.amount_sat.saturating_sub(swap.bitcoin.fee_sat)),
                swap.bitcoin.fee_sat
            ),
            swap.reclaim_from(),
        ),
    }
}

/// What tells the swap of `terms` from another one, for a person who has only a
/// copy left.
pub fn recalled(terms: &Terms, role: Role) -> String {
    let (give, get, _) = deal(terms, role);
    let number = hex(&terms.digest());
    let account = address_text(&terms.party(role).account);
    format!(
        "This is agreement {number}, of your account {account}. You give {give}. You get {get}."
    )
}

/// The same for terms that come from the files of an offer. They do not have its
/// number: each offer made of them has another one.
pub fn described(terms: &Terms, role: Role) -> String {
    let (give, get, _) = deal(terms, role);
    let account = address_text(&terms.party(role).account);
    format!(
        "This is your account {account}. By these files, you give {give}, and you get {get}. They \
         do not have the number of the agreement."
    )
}

/// What `offer` and `accept` say of the session that they began at `now`.
pub fn begun(session: &Session, now: i64) -> String {
    let (terms, role) = (session.terms(), session.role());
    let (give, get, back) = deal(&terms, role);
    // She gives up then, unless she has his answer, and his `run` sends that.
    let begin = terms.alice_fund_deadline();
    let time = |at| format!("{} ({})", utc(at), away(at, now));
    format!(
        "\
You give {give}. You get {get}.
If the peer stops after you have locked yours, it comes back from {} on, while `run` goes on.
This is agreement {}, of your account {}.

1. Copy this directory to another disk now, with `ptlc-swap backup`, and keep the copy as secret as \
this one. It has the keys. If you lose the directory without such a copy, you can lose what you lock.
2. Then start `run` at once. If it has not started before {}, the swap does not take place.\n",
        time(back),
        hex(&session.digest()),
        address_text(&terms.party(role).account),
        time(begin),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_amount_is_written_as_the_options_take_it() {
        for (units, text) in [
            (1, "0.00000001"),
            (10, "0.0000001"),
            (99_999_999, "0.99999999"),
            (100_000_000, "1"),
            (250_000_000, "2.5"),
            (200_000_000_000, "2000"),
            (u128::MAX, "3402823669209384634633746074317.68211455"),
        ] {
            assert_eq!(decimal(units), text);
        }
        assert_eq!(tokens(200_000_000, &ZNN), "2 ZNN");
        assert_eq!(tokens(3_050_000_000, &QSR), "30.5 QSR");
        assert_eq!(
            tokens(1_050, &[0; 10]),
            format!("1050 base units of {}", token_text(&[0; 10]))
        );
        assert_eq!(bitcoin(199_000), "0.00199 BTC");
        // As many decimals as the node says, and none at all.
        let other = token_text(&[0; 10]);
        for (decimals, text) in [(0, "1050"), (2, "10.5"), (6, "0.00105")] {
            let told = tokens_with(1_050, &[0; 10], decimals);
            assert_eq!(told, format!("{text} {other}"));
        }
        assert_eq!(tokens_with(200_000_000, &ZNN, 2), "2 ZNN");
    }
}
