//! What an account has, for a person who is told to look at it.

use ptlc_swap_engine::{
    nom::{Address, TokenStandard, address_text},
    runtime::{holdings::Holdings, reclaim::Open},
    session::status::utc,
};

use super::words::{tokens, tokens_with};

/// The account, what it has, what waits for it, and what it has `locked`, if
/// its keys are there to tell.
pub fn told(account: &Address, holdings: &Holdings, locked: Option<&[Open]>) -> String {
    let decimals = |token: &TokenStandard| {
        let known = holdings.held.iter().find(|held| held.token == *token);
        known.map(|held| held.decimals)
    };
    let mut lines = vec![address_text(account)];
    for held in holdings.held.iter().filter(|held| held.amount > 0) {
        let sum = tokens_with(held.amount, &held.token, held.decimals);
        lines.push(format!("  has {sum}"));
    }
    if lines.len() == 1 {
        lines.push("  has nothing".to_owned());
    }
    let least = if holdings.more { "at least " } else { "" };
    for (sums, way) in [
        (
            &holdings.paid,
            "from the contract: `run` or `receive` takes it in",
        ),
        (&holdings.others, "from others: a wallet has to receive it"),
    ] {
        for (token, amount) in sums {
            let sum = match decimals(token) {
                Some(decimals) => tokens_with(*amount, token, decimals),
                None => tokens(*amount, token),
            };
            lines.push(format!("  {least}{sum} more on the way {way}"));
        }
    }
    if holdings.more {
        lines.push(
            "  more is sent to it than was counted, and what the contract has paid can be among \
             that: `receive` finds it"
                .to_owned(),
        );
    }
    for entry in locked.unwrap_or_default() {
        let sum = tokens(entry.amount, &entry.token);
        if entry.is_back {
            // It is on the way, and told there, until a block receives it. That one waits
            // for a momentum, and the node lists the payment no more.
            let mut paid = holdings.paid.iter();
            if !paid.any(|(token, paid)| *token == entry.token && *paid >= entry.amount) {
                lines.push(format!("  gets {sum} back, which it had locked"));
            }
            continue;
        }
        let since = match entry.made {
            Some(at) => format!("since {}", utc(at)),
            None => "and waits for a momentum".to_owned(),
        };
        lines.push(format!("  has locked {sum} {since}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use ptlc_swap_engine::nom::{QSR, ZNN, client::Holding, token_text};

    use super::*;

    #[test]
    fn an_account_is_told_in_words() {
        let account = [0; 20];
        let name = address_text(&account);
        let nothing = Holdings {
            held: vec![],
            paid: vec![],
            others: vec![],
            more: false,
        };
        assert_eq!(
            told(&account, &nothing, None),
            format!("{name}\n  has nothing")
        );

        let holding = |token, amount, decimals| Holding {
            token,
            amount,
            decimals,
        };
        let (other, unknown) = ([1; 10], [2; 10]);
        let some = Holdings {
            held: vec![
                holding(ZNN, 250_000_000, 8),
                holding(QSR, 0, 8),
                holding(other, 1_050, 2),
            ],
            paid: vec![(QSR, 3_000_000_000), (other, 7)],
            others: vec![(QSR, 5), (unknown, 7)],
            more: false,
        };
        let entry = |made, is_back| Open {
            id: [3; 32],
            amount: 200_000_000,
            token: ZNN,
            made,
            is_back,
            agreed: false,
        };
        let paid = "more on the way from the contract: `run` or `receive` takes it in";
        let sent = "more on the way from others: a wallet has to receive it";
        let expected = [
            name.clone(),
            "  has 2.5 ZNN".to_owned(),
            format!("  has 10.5 {}", token_text(&other)),
            format!("  30 QSR {paid}"),
            format!("  0.07 {} {paid}", token_text(&other)),
            format!("  0.00000005 QSR {sent}"),
            format!("  7 base units of {} {sent}", token_text(&unknown)),
            "  has locked 2 ZNN since 2026-01-01 00:00:00 UTC".to_owned(),
            "  has locked 2 ZNN and waits for a momentum".to_owned(),
        ];
        // What is back is not told twice.
        let back = |amount| Open {
            amount,
            token: QSR,
            ..entry(Some(1_767_225_600), true)
        };
        let locked = [
            entry(Some(1_767_225_600), false),
            back(3_000_000_000),
            entry(None, false),
        ];
        assert_eq!(told(&account, &some, Some(&locked)), expected.join("\n"));
        // The node does not list it any more once a block of the account receives it.
        assert_eq!(
            told(&account, &nothing, Some(&locked[1..2])),
            format!("{name}\n  has nothing\n  gets 30 QSR back, which it had locked")
        );
        let other = told(&account, &some, Some(&[back(3_000_000_001)]));
        assert!(other.ends_with("gets 30.00000001 QSR back, which it had locked"));
        let many = Holdings { more: true, ..some };
        let many = told(&account, &many, None);
        assert!(
            many.contains("\n  at least 30 QSR more on the way"),
            "{many}"
        );
        assert!(many.ends_with("`receive` finds it"), "{many}");
    }
}
