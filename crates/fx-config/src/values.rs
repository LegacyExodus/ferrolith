//! OpenSSL values that several server formats pass through: group lists,
//! TLS 1.3 suite lists and configuration commands, as facts.

use crate::common::{Draft, Use};
use crate::tls;
use fx_core::{ExtractError, FactSink, Role, UnresolvedReason};
use std::borrow::Cow;
use std::ops::Range;

/// An OpenSSL configuration command passed through a server directive
/// (nginx `ssl_conf_command`, Apache `SSLOpenSSLConfCmd`): `<command>
/// <value>`. Command names match without case, as OpenSSL matches them in
/// file mode (`ssl/ssl_conf.c`).
pub(crate) fn conf_command(
    sink: &mut FactSink<'_>,
    d: &Draft<'_>,
    directive: &Range<usize>,
    args: &[Token<'_>],
) -> Result<(), ExtractError> {
    let [command, value] = args else {
        return d.listed(sink, directive, UnresolvedReason::UnsupportedSyntax, None);
    };
    let d = d.with_command(&command.text);
    match command.text.to_ascii_lowercase().as_str() {
        "groups" | "curves" | "ecdhparameters" => groups(sink, &d, value),
        "ciphersuites" => suites(sink, &d, value),
        // MinProtocol, MaxProtocol, CipherString (Q-E30), SignatureAlgorithms
        // and the rest: listed until their facts exist.
        _ => d.listed(sink, &command.range, UnresolvedReason::UnsupportedSyntax, None),
    }
}

/// One fact per group of an OpenSSL group list, in its configured place (X20).
pub(crate) fn groups(sink: &mut FactSink<'_>, d: &Draft<'_>, list: &Token<'_>) -> Result<(), ExtractError> {
    if list.text.contains('$') {
        return d.listed(sink, &list.range, UnresolvedReason::ConfigIndirection, None);
    }
    for g in tls::groups(&list.text) {
        let range = list.inner(&g.name);
        let name = list.text.get(g.name.clone()).unwrap_or_default();
        if g.default {
            d.listed(sink, &range, UnresolvedReason::ConfigIndirection, Some(name))?;
            continue;
        }
        match tls::group_id(name) {
            Some(id) => d.used(
                sink,
                &range,
                &Use {
                    id,
                    role: Role::KeyEstablishment,
                    name,
                    position: g.position,
                    tuple: Some(g.tuple),
                    mode: None,
                },
            )?,
            None => d.listed(sink, &range, UnresolvedReason::UnsupportedSyntax, Some(name))?,
        }
    }
    Ok(())
}

/// TLS 1.3 suites: each gives its AEAD and its key-schedule hash, in place.
pub(crate) fn suites(sink: &mut FactSink<'_>, d: &Draft<'_>, list: &Token<'_>) -> Result<(), ExtractError> {
    if list.text.contains('$') {
        return d.listed(sink, &list.range, UnresolvedReason::ConfigIndirection, None);
    }
    let mut position: u64 = 0;
    let mut start = 0;
    for part in list.text.split(':') {
        let name_range = start..start + part.len();
        start = name_range.end + 1;
        if part.is_empty() {
            continue;
        }
        position = position.saturating_add(1);
        let range = list.inner(&name_range);
        match tls::suite(part) {
            Some((aead, mode, hash)) => {
                let at = |id, role, mode| Use {
                    id,
                    role,
                    name: part,
                    position: Some(position),
                    tuple: None,
                    mode,
                };
                d.used(sink, &range, &at(aead, Role::SymmetricEncryption, Some(mode)))?;
                d.used(sink, &range, &at(hash, Role::Hash, None))?;
            }
            None => d.listed(sink, &range, UnresolvedReason::UnsupportedSyntax, Some(part))?,
        }
    }
    Ok(())
}

/// One word of the file: its bytes in the file, and its text with quotes
/// removed and `\"`, `\'` and `\\` unescaped inside them.
#[derive(Debug)]
pub(crate) struct Token<'a> {
    pub(crate) range: Range<usize>,
    pub(crate) text: Cow<'a, str>,
    /// Where `text` starts in the file, when `text` is a plain slice of it.
    pub(crate) plain_at: Option<usize>,
}

impl Token<'_> {
    /// The file range of `part`, a range of `text`; the whole token when the
    /// text was unescaped and no longer lines up with the file.
    pub(crate) fn inner(&self, part: &Range<usize>) -> Range<usize> {
        match self.plain_at {
            Some(at) => at + part.start..at + part.end,
            None => self.range.clone(),
        }
    }
}
