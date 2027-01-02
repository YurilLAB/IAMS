//! A reader for as much XML as a request needs, and for nothing else.
//!
//! Everything it doesn't know is an error, not something to skip: document types,
//! comments, CDATA, processing instructions, other encodings than UTF-8. Applications
//! have no use for them in a request.

use std::collections::HashSet;

/// Nothing longer is looked at. Requests with a signature and a certificate have a few
/// thousand bytes.
pub const MOST_BYTES: usize = 64 * 1024;
const MOST_ELEMENTS: usize = 500;
const MOST_ATTRIBUTES: usize = 32;
const DEEPEST: usize = 16;
/// Every element has a copy.
const LONGEST_SPACE: usize = 200;

/// Why it isn't what it should be, for whoever has written the application.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NotXml(pub &'static str);

/// `<name attribute="value">children</name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// The namespace, by its full name. Nothing if it has none.
    pub space: String,
    /// The name without a prefix.
    pub name: String,
    /// Without those that declare namespaces.
    pub attributes: Vec<Attribute>,
    /// Elements in it.
    pub children: Vec<Element>,
    /// All text that is directly in it.
    pub text: String,
}

/// An attribute of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// The namespace, if it has a prefix.
    pub space: String,
    /// The name without a prefix.
    pub name: String,
    /// What it says.
    pub value: String,
}

impl Element {
    /// An attribute without a namespace.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        let mut all = self.attributes.iter();
        let found = all.find(|a| a.space.is_empty() && a.name == name)?;
        Some(&found.value)
    }

    /// Whether this is it.
    pub fn is(&self, space: &str, name: &str) -> bool {
        self.space == space && self.name == name
    }

    /// The only child of this name. More than one is an error: whoever reads it could
    /// take another one than somebody else.
    pub fn only(&self, space: &str, name: &str) -> Result<Option<&Self>, NotXml> {
        let mut found = self.children.iter().filter(|c| c.is(space, name));
        let first = found.next();
        match found.next() {
            Some(_) => Err(NotXml("the same element twice")),
            None => Ok(first),
        }
    }
}

/// Read a whole document.
pub fn read(document: &str) -> Result<Element, NotXml> {
    if document.len() > MOST_BYTES {
        return Err(NotXml("too long"));
    }
    if !document.chars().all(is_allowed) {
        return Err(NotXml("a character that XML doesn't have"));
    }
    let mut reader = Reader {
        rest: document.strip_prefix('\u{feff}').unwrap_or(document),
        spaces: vec![("xml".into(), "http://www.w3.org/XML/1998/namespace".into())],
        elements: 0,
    };
    reader.declaration()?;
    reader.skip_space();
    let root = reader.element(0)?;
    reader.skip_space();
    if !reader.rest.is_empty() {
        return Err(NotXml("something after the end"));
    }
    Ok(root)
}

/// What XML 1.0 has.
pub fn is_allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{1_0000}'..)
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// As a name has to, with those characters that are possible here.
fn begins_well(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
}

struct Reader<'a> {
    rest: &'a str,
    /// Prefixes and what they stand for, the innermost last.
    spaces: Vec<(String, String)>,
    elements: usize,
}

impl<'a> Reader<'a> {
    fn skip_space(&mut self) -> bool {
        let before = self.rest.len();
        self.rest = self.rest.trim_start_matches(is_space);
        self.rest.len() < before
    }

    fn take(&mut self, what: &str) -> bool {
        let rest = self.rest.strip_prefix(what);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn expect(&mut self, what: &str) -> Result<(), NotXml> {
        self.take(what)
            .then_some(())
            .ok_or(NotXml("something is missing, or in the wrong place"))
    }

    /// Everything up to `end`, which goes as well.
    fn until(&mut self, end: char) -> Result<&'a str, NotXml> {
        let (before, rest) = self.rest.split_once(end).ok_or(NotXml("it has no end"))?;
        self.rest = rest;
        Ok(before)
    }

    /// `<?xml version="1.0" encoding="UTF-8"?>`, if it is there.
    fn declaration(&mut self) -> Result<(), NotXml> {
        const WRONG: NotXml = NotXml("only XML 1.0 in UTF-8 will do");
        // A line could end there, but some readers want a space. Nobody writes anything else.
        if !self.rest.starts_with("<?xml ") || !self.take("<?xml") {
            return Ok(());
        }
        let mut names = vec!["version", "encoding", "standalone"].into_iter();
        let mut is_first = true;
        loop {
            let space = self.skip_space();
            if self.take("?>") {
                return if is_first { Err(WRONG) } else { Ok(()) };
            }
            let name = self.name()?;
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let value = self.quoted()?;
            let is_known = names.any(|n| n == name);
            let is_fine = match name {
                "version" => value == "1.0",
                "encoding" => value.eq_ignore_ascii_case("utf-8"),
                _ => !is_first && matches!(value, "yes" | "no"),
            };
            if !space || !is_known || !is_fine || (is_first && name != "version") {
                return Err(WRONG);
            }
            is_first = false;
        }
    }

    /// A name, maybe with a prefix.
    fn name(&mut self) -> Result<&'a str, NotXml> {
        // Nobody in SAML has other letters than these.
        let is_part = |c: char| c.is_ascii_alphanumeric() || "_-.:".contains(c);
        let end = self.rest.find(|c| !is_part(c)).unwrap_or(self.rest.len());
        let (name, rest) = self.rest.split_at(end);
        if !begins_well(name) {
            return Err(NotXml("a name that can't be one"));
        }
        self.rest = rest;
        Ok(name)
    }

    fn quoted(&mut self) -> Result<&'a str, NotXml> {
        let quote = ['"', '\''].into_iter().find(|q| self.rest.starts_with(*q));
        let quote = quote.ok_or(NotXml("a value without quotes"))?;
        self.rest = &self.rest[1..];
        self.until(quote)
    }

    fn element(&mut self, depth: usize) -> Result<Element, NotXml> {
        self.expect("<")?;
        if self.rest.starts_with(['!', '?']) {
            return Err(NotXml("nothing but elements, attributes and text"));
        }
        self.elements += 1;
        if depth >= DEEPEST || self.elements > MOST_ELEMENTS {
            return Err(NotXml("too many elements"));
        }
        let full_name = self.name()?;
        let outside = self.spaces.len();
        let mut found = Vec::new();
        let is_empty = loop {
            let space = self.skip_space();
            if self.take("/>") {
                break true;
            }
            if self.take(">") {
                break false;
            }
            if !space || found.len() + (self.spaces.len() - outside) >= MOST_ATTRIBUTES {
                return Err(NotXml("too many attributes, or no space before one"));
            }
            let name = self.name()?;
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let value = self.quoted()?;
            if value.contains('<') {
                return Err(NotXml("a < in a value"));
            }
            // Each of these is one space there, if it isn't written as a number.
            let value = plain(&value.replace("\r\n", " ").replace(['\t', '\n', '\r'], " "))?;
            match name.split_once(':') {
                None if name == "xmlns" => self.declare("", value, outside)?,
                Some(("xmlns", prefix)) if begins_well(prefix) => {
                    self.declare(prefix, value, outside)?;
                }
                Some(("xmlns", _)) => return Err(NotXml("a name that can't be one")),
                _ => found.push((name, value)),
            }
        };
        let (space, name) = self.resolve(full_name, true)?;
        let mut names = HashSet::new();
        let mut attributes = Vec::with_capacity(found.len());
        for (name, value) in found {
            let (space, name) = self.resolve(name, false)?;
            if !names.insert((space.clone(), name.clone())) {
                return Err(NotXml("the same attribute twice"));
            }
            attributes.push(Attribute { space, name, value });
        }
        let mut element = Element {
            space,
            name,
            attributes,
            children: Vec::new(),
            text: String::new(),
        };
        if !is_empty {
            self.content(&mut element, depth)?;
            if self.name()? != full_name {
                return Err(NotXml("the end of another element"));
            }
            self.skip_space();
            self.expect(">")?;
        }
        self.spaces.truncate(outside);
        Ok(element)
    }

    /// Up to `</`.
    fn content(&mut self, element: &mut Element, depth: usize) -> Result<(), NotXml> {
        loop {
            let next = self.rest.find('<').ok_or(NotXml("it has no end"))?;
            let (text, rest) = self.rest.split_at(next);
            if text.contains("]]>") {
                return Err(NotXml("the end of something that didn't begin"));
            }
            let text = text.replace("\r\n", "\n").replace('\r', "\n");
            element.text += &plain(&text)?;
            self.rest = rest;
            if self.take("</") {
                return Ok(());
            }
            let child = self.element(depth + 1)?;
            element.children.push(child);
        }
    }

    /// `xmlns:prefix="space"`.
    fn declare(&mut self, prefix: &str, space: String, outside: usize) -> Result<(), NotXml> {
        let is_twice = self.spaces[outside..].iter().any(|(p, _)| p == prefix);
        let is_taken = ["xml", "xmlns"].contains(&prefix)
            || space.starts_with("http://www.w3.org/XML/1998/")
            || space.starts_with("http://www.w3.org/2000/xmlns");
        let is_nothing = space.is_empty() && !prefix.is_empty();
        let is_long = space.len() > LONGEST_SPACE;
        if is_twice || is_taken || is_nothing || is_long || prefix.contains(':') {
            return Err(NotXml("a namespace that can't be declared like that"));
        }
        self.spaces.push((prefix.into(), space));
        Ok(())
    }

    /// Namespace and name. An attribute without a prefix has no namespace.
    fn resolve(&self, name: &str, is_element: bool) -> Result<(String, String), NotXml> {
        let (prefix, name) = name.split_once(':').unwrap_or(("", name));
        if !begins_well(name) || name.contains(':') {
            return Err(NotXml("a name that can't be one"));
        }
        if prefix.is_empty() && !is_element {
            return Ok((String::new(), name.into()));
        }
        let mut spaces = self.spaces.iter().rev();
        match spaces.find(|(p, _)| p == prefix) {
            Some((_, space)) => Ok((space.clone(), name.into())),
            None if prefix.is_empty() => Ok((String::new(), name.into())),
            None => Err(NotXml("a prefix that stands for nothing")),
        }
    }
}

/// Text with `&amp;` and so on in it. Only what every reader knows.
fn plain(text: &str) -> Result<String, NotXml> {
    const UNKNOWN: NotXml = NotXml("an entity that isn't one of the five");
    let mut parts = text.split('&');
    let mut out = String::with_capacity(text.len());
    out += parts.next().unwrap_or_default();
    for part in parts {
        let (name, after) = part.split_once(';').ok_or(UNKNOWN)?;
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = name.strip_prefix('#').ok_or(UNKNOWN)?;
                let (digits, base) = match number.strip_prefix('x') {
                    Some(hex) => (hex, 16),
                    None => (number, 10),
                };
                let is_number = !digits.is_empty() && digits.chars().all(|c| c.is_digit(base));
                let code = u32::from_str_radix(digits, base).ok().filter(|_| is_number);
                let c = code.and_then(char::from_u32).filter(|c| is_allowed(*c));
                c.ok_or(UNKNOWN)?
            }
        });
        out += after;
    }
    Ok(out)
}

/// `text` in an element, in the canonical form.
pub fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '\r' => out += "&#xD;",
            _ => out.push(c),
        }
    }
    out
}

/// `text` as the value of an attribute in double quotes, in the canonical form.
pub fn escape_value(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '"' => out += "&quot;",
            '\t' => out += "&#x9;",
            '\n' => out += "&#xA;",
            '\r' => out += "&#xD;",
            _ => out.push(c),
        }
    }
    out
}
