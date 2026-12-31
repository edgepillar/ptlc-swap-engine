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
    for (token, amount) in &holdings.waiting {
        let sum = match decimals(token) {
            Some(decimals) => tokens_with(*amount, token, decimals),
            None => tokens(*amount, token),
        };
        let least = if holdings.more { "at least " } else { "" };
        lines.push(format!(
            "  {least}{sum} more on the way: `run`, or a wallet with its seed, has to receive it"
        ));
    }
    for entry in locked.unwrap_or_default() {
        let sum = tokens(entry.amount, &entry.token);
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
            waiting: vec![],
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
            waiting: vec![(QSR, 3_000_000_000), (other, 7), (unknown, 7)],
            more: false,
        };
        let entry = |made| Open {
            id: [3; 32],
            amount: 200_000_000,
            token: ZNN,
            made,
            agreed: false,
        };
        let way = "more on the way: `run`, or a wallet with its seed, has to receive it";
        let expected = [
            name.clone(),
            "  has 2.5 ZNN".to_owned(),
            format!("  has 10.5 {}", token_text(&other)),
            format!("  30 QSR {way}"),
            format!("  0.07 {} {way}", token_text(&other)),
            format!("  7 base units of {} {way}", token_text(&unknown)),
            "  has locked 2 ZNN since 2026-01-01 00:00:00 UTC".to_owned(),
            "  has locked 2 ZNN and waits for a momentum".to_owned(),
        ];
        let locked = [entry(Some(1_767_225_600)), entry(None)];
        assert_eq!(told(&account, &some, Some(&locked)), expected.join("\n"));
        let many = Holdings { more: true, ..some };
        assert!(told(&account, &many, None).contains("\n  at least 30 QSR more on the way"));
    }
}
