//! Text from outside, on its way to a screen or a log.

/// How long such a text can get on the screen, in characters.
const MOST: usize = 300;

/// `text` as a part of one line. Whoever wrote it could otherwise add lines
/// that this program never printed, such as one that the swap is over, change
/// what a terminal shows, or fill a disk that the journal needs too. So a
/// character that does not print shows as its escape, and the rest of a long
/// text is left out.
pub fn one_line(text: &str) -> String {
    let (mut line, mut length) = (String::new(), 0);
    for letter in text.chars() {
        let shown = match letter {
            '"' | '\'' | '\\' => letter.to_string(),
            _ => letter.escape_debug().to_string(),
        };
        length += shown.chars().count();
        if length > MOST {
            line.push_str("...");
            break;
        }
        line.push_str(&shown);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{btc::BitcoinRpcError, nom::client::NomError};

    #[test]
    fn text_from_outside_stays_within_one_line() {
        let usual = r#"can't find "C:\wallets\ä", -txindex=1 (code -18)"#;
        assert_eq!(one_line(usual), usual);
        let forged = "no\r\n2026-01-01 00:00:00 alice: done\u{1b}[2J\u{7}\u{9b}\u{0}";
        let shown = r"no\r\n2026-01-01 00:00:00 alice: done\u{1b}[2J\u{7}\u{9b}\0";
        assert_eq!(one_line(forged), shown);
        // Line breaks that are no control characters, and letters that turn
        // the reading direction or do not show.
        let hidden = "\u{2028}\u{2029}\u{202e}\u{2066}\u{200b}\u{feff}";
        let shown = r"\u{2028}\u{2029}\u{202e}\u{2066}\u{200b}\u{feff}";
        assert_eq!(one_line(hidden), shown);
    }

    #[test]
    fn a_long_text_is_cut() {
        assert_eq!(one_line(&"é".repeat(MOST)), "é".repeat(MOST));
        let cut = format!("{}...", "é".repeat(MOST));
        assert_eq!(one_line(&"é".repeat(MOST + 1)), cut);
        assert_eq!(one_line(&"é".repeat(8 << 20)), cut);
        // Six characters for each of these.
        let cut = format!("{}...", r"\u{1b}".repeat(MOST / 6));
        assert_eq!(one_line(&"\u{1b}".repeat(MOST)), cut);
    }

    #[test]
    fn what_a_node_says_is_one_line() {
        let (code, message) = (-1, "no\nyes".to_owned());
        let nom = NomError::Rpc {
            code,
            message: message.clone(),
        };
        assert_eq!(nom.to_string(), r"NoM RPC error -1: no\nyes");
        let bitcoin = BitcoinRpcError::Rpc { code, message };
        assert_eq!(bitcoin.to_string(), r"Bitcoin RPC error -1: no\nyes");
    }
}
