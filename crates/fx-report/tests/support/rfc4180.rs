//! A strict RFC 4180 reader, written from the RFC's grammar (§2) and not
//! from fx-report's writer, so the two check each other.
//!
//! ```text
//! file        = [header CRLF] record *(CRLF record) [CRLF]
//! record      = field *(COMMA field)
//! field       = (escaped / non-escaped)
//! escaped     = DQUOTE *(TEXTDATA / COMMA / CR / LF / 2DQUOTE) DQUOTE
//! non-escaped = *TEXTDATA
//! ```
//!
//! TEXTDATA is every character but `"`, `,`, CR and LF: the RFC lists ASCII
//! only, and UTF-8 widens it. Stricter than the RFC in one way, as fx-report
//! promises: every record, the last included, ends in CRLF.

/// The records, each a list of fields.
pub fn parse(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut records = Vec::new();
    let mut chars = text.chars().peekable();
    while chars.peek().is_some() {
        let mut record = Vec::new();
        loop {
            let mut field = String::new();
            if chars.peek() == Some(&'"') {
                chars.next();
                loop {
                    match chars.next() {
                        None => return Err("a quoted field is not closed".to_owned()),
                        Some('"') if chars.peek() == Some(&'"') => {
                            chars.next();
                            field.push('"');
                        }
                        Some('"') => break,
                        Some(c) => field.push(c),
                    }
                }
            } else {
                while let Some(&c) = chars.peek() {
                    match c {
                        '"' => return Err(format!("a quote inside the unquoted field {field:?}")),
                        ',' | '\r' | '\n' => break,
                        _ => {
                            field.push(c);
                            chars.next();
                        }
                    }
                }
            }
            record.push(field);
            match chars.next() {
                Some(',') => {}
                Some('\r') => {
                    if chars.next() != Some('\n') {
                        return Err("a CR without an LF".to_owned());
                    }
                    break;
                }
                Some(c) => return Err(format!("{c:?} after a field")),
                None => return Err("the last record does not end in CRLF".to_owned()),
            }
        }
        records.push(record);
    }
    Ok(records)
}
