//! Text on somebody's terminal.
//!
//! Names of accounts, applications and organisations are other people's input, and a
//! command prints them. A terminal takes some characters for commands: to go back and
//! write over a line, to change the title, to show a text backwards. Whoever decides by
//! what is on the screen has to see what is there.

/// The same text, with everything that nobody could see written out.
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push(c),
            c if is_unseen(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

fn is_unseen(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::plain;

    #[test]
    fn nothing_on_the_screen_can_be_hidden_or_changed() {
        for (text, shown) in [
            ("ada\u{1b}[1A\u{1b}[2K", r"ada\u{1b}[1A\u{1b}[2K"),
            ("ada\reve", r"ada\u{d}eve"),
            ("ada\u{8}\u{7f}", r"ada\u{8}\u{7f}"),
            ("\u{9b}2J", r"\u{9b}2J"),
            ("\u{202e}ada\u{2066}", r"\u{202e}ada\u{2066}"),
            ("ada\u{200b}", r"ada\u{200b}"),
            ("ada\u{e0041}", r"ada\u{e0041}"),
        ] {
            assert_eq!(plain(text), shown);
        }
    }

    #[test]
    fn everything_else_stays() {
        let text = "account \"Zoë Ngũgĩ\": it's C:\\ 李 किताब\nnext line";
        assert_eq!(plain(text), text);
    }
}
