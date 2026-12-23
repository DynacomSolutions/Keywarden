//! Read-only SQL guard executed before any query reaches PostgreSQL.

use crate::error::DbGateError;

/// Maximum permitted SQL text length in bytes.
pub const MAX_SQL_BYTES: usize = 8192;

const ALLOWED_KEYWORDS: &[&str] = &["select", "with", "values", "table"];

/// Validates that `sql` is a single read-only statement within [`MAX_SQL_BYTES`].
///
/// Leading whitespace and SQL comments (`-- ...` and nested `/* ... */`) are
/// skipped before checking the first keyword. Only `SELECT`, `WITH`, `VALUES`,
/// and `TABLE` (ASCII case-insensitive) are accepted. Semicolons outside
/// string literals, dollar-quoted strings, quoted identifiers, and comments
/// are rejected unless it is a single trailing semicolon followed only by
/// whitespace or comments.
pub fn validate_read_only_sql(sql: &str) -> Result<(), DbGateError> {
    let _ = strip_trailing_semicolon(sql)?;
    Ok(())
}

/// Validates `sql` as a single read-only statement and returns the slice
/// without any trailing semicolon (or trailing whitespace/comments after it).
pub(crate) fn strip_trailing_semicolon(sql: &str) -> Result<&str, DbGateError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(DbGateError::SqlRejected(format!(
            "SQL exceeds maximum length of {MAX_SQL_BYTES} bytes"
        )));
    }
    if sql.as_bytes().contains(&0) {
        return Err(DbGateError::SqlRejected(
            "SQL must not contain NUL bytes".to_owned(),
        ));
    }

    let bytes = sql.as_bytes();
    let start = skip_ws_and_comments(bytes, 0)?;
    if start >= bytes.len() {
        return Err(DbGateError::SqlRejected(
            "SQL statement is empty".to_owned(),
        ));
    }

    let kw_end = read_keyword_end(bytes, start);
    if kw_end == start {
        return Err(DbGateError::SqlRejected(
            "SQL statement must start with SELECT, WITH, VALUES, or TABLE".to_owned(),
        ));
    }

    let keyword = sql[start..kw_end].to_ascii_lowercase();
    if !ALLOWED_KEYWORDS.contains(&keyword.as_str()) {
        return Err(DbGateError::SqlRejected(format!(
            "statement keyword '{keyword}' is not allowed; only SELECT, WITH, VALUES, and TABLE are permitted"
        )));
    }

    // Scan the remainder for unclosed constructs and multi-statement semicolons.
    let mut i = kw_end;
    let mut end = bytes.len();
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                let escape_mode = i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                    && (i == 1 || !is_ident_char(bytes[i - 2]));
                i = scan_single_quoted(bytes, i + 1, escape_mode)?;
            }
            b'"' => {
                i = scan_double_quoted(bytes, i + 1)?;
            }
            b'$' => {
                if let Some((tag_end, tag)) = parse_dollar_tag(bytes, i) {
                    i = scan_dollar_quoted(bytes, tag_end, tag)?;
                } else {
                    i += 1;
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                i = skip_line_comment(bytes, i + 2);
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i = skip_block_comment(bytes, i + 2)?;
            }
            b';' => {
                let after = skip_ws_and_comments(bytes, i + 1)?;
                if after < bytes.len() {
                    return Err(DbGateError::SqlRejected(
                        "multi-statement SQL is not allowed".to_owned(),
                    ));
                }
                end = i;
                i = after;
            }
            _ => {
                i += 1;
            }
        }
    }

    Ok(&sql[..end])
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn read_keyword_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    i
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> Result<usize, DbGateError> {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i = skip_line_comment(bytes, i + 2);
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i = skip_block_comment(bytes, i + 2)?;
        } else {
            break;
        }
    }
    Ok(i)
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> Result<usize, DbGateError> {
    let mut depth = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err(DbGateError::SqlRejected(
        "unclosed block comment in SQL".to_owned(),
    ))
}

fn scan_single_quoted(bytes: &[u8], mut i: usize, escape_mode: bool) -> Result<usize, DbGateError> {
    while i < bytes.len() {
        if escape_mode && bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(DbGateError::SqlRejected(
                    "unclosed escaped string literal in SQL".to_owned(),
                ));
            }
            i += 2;
        } else if bytes[i] == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
            } else {
                return Ok(i + 1);
            }
        } else {
            i += 1;
        }
    }
    Err(DbGateError::SqlRejected(
        "unclosed string literal in SQL".to_owned(),
    ))
}

fn scan_double_quoted(bytes: &[u8], mut i: usize) -> Result<usize, DbGateError> {
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                i += 2;
            } else {
                return Ok(i + 1);
            }
        } else {
            i += 1;
        }
    }
    Err(DbGateError::SqlRejected(
        "unclosed quoted identifier in SQL".to_owned(),
    ))
}

/// Parses a PostgreSQL dollar-quote delimiter `$tag$` starting at `start` (where `bytes[start] == b'$'`).
///
/// Returns `(index_after_closing_dollar, delimiter_slice)` when valid.
fn parse_dollar_tag(bytes: &[u8], start: usize) -> Option<(usize, &[u8])> {
    let mut i = start + 1;
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'$' {
        return Some((i + 1, &bytes[start..=i]));
    }
    // Tag must start with an ASCII letter or underscore (not a digit, so `$1` parameters are ignored).
    if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return None;
    }
    i += 1;
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'$' {
        Some((i + 1, &bytes[start..=i]))
    } else {
        None
    }
}

fn scan_dollar_quoted(bytes: &[u8], mut i: usize, tag: &[u8]) -> Result<usize, DbGateError> {
    while i + tag.len() <= bytes.len() {
        if &bytes[i..i + tag.len()] == tag {
            return Ok(i + tag.len());
        }
        i += 1;
    }
    Err(DbGateError::SqlRejected(
        "unclosed dollar-quoted string in SQL".to_owned(),
    ))
}
