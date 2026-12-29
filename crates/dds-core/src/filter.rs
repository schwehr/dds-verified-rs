// Copyright 2026 Kurt Schwehr & Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Pure-Rust DDS 1.4 Annex B SQL `FilterExpression` and `QueryExpression` parser and evaluator.
//!
//! Bounded to `MAX_AST_DEPTH = 32` to prevent stack exhaustion on adversarial inputs,
//! with zero-allocation two-pointer backtracking `O(|pat| * |text|)` SQL `LIKE` matching.

#![forbid(unsafe_code)]

use dds_primitives::{DdsResult, ReturnCode};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Maximum parenthesized/nested expression depth accepted by parser & evaluator.
pub const MAX_AST_DEPTH: usize = 32;
/// Maximum input length in bytes accepted by [`FilterExpression::parse`] / [`QueryExpression::parse`].
pub const MAX_FILTER_LEN: usize = 4096;
/// Maximum lexical tokens accepted per expression.
pub const MAX_TOKENS: usize = 512;
/// Maximum `ORDER BY` fields permitted in [`QueryExpression`].
pub const MAX_ORDER_BY_FIELDS: usize = 16;
/// Maximum string/pattern byte length accepted by `sql_like_match`.
pub const MAX_LIKE_LEN: usize = 512;
/// Maximum positional parameter index (`%0..%99`) per DDS 1.4 Annex B.2.
pub const MAX_PARAM_INDEX: usize = 99;

/// Typed SQL value exposed by [`FieldResolver`] implementations.
#[derive(Clone, Debug, PartialEq)]
pub enum SqlValue {
    Int(i64),
    Float(f64),
    Str(String),
    Char(char),
    Bool(bool),
}

/// Trait implemented by sample types or deserialized field maps for Annex B SQL evaluation.
pub trait FieldResolver {
    fn get_field(&self, path: &str) -> Option<SqlValue>;
}

/// Convenience [`BTreeMap`]-backed [`FieldResolver`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FieldMap(pub BTreeMap<String, SqlValue>);

impl FieldMap {
    #[must_use]
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    pub fn insert(&mut self, key: impl Into<String>, value: SqlValue) {
        self.0.insert(key.into(), value);
    }
}

impl FieldResolver for FieldMap {
    fn get_field(&self, path: &str) -> Option<SqlValue> {
        self.0.get(path).cloned()
    }
}

/// Annex B SQL relational operators (`RelOp`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RelOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Like,
}

#[derive(Clone, Debug, PartialEq)]
enum Atom {
    Field(String),
    Literal(SqlValue),
    Param(usize),
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Cmp {
        lhs: Atom,
        op: RelOp,
        rhs: Atom,
    },
    Between {
        field: String,
        low: Atom,
        high: Atom,
        negated: bool,
    },
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
}

/// Parsed DDS 1.4 Annex B `ContentFilteredTopic` filter expression.
#[derive(Clone, Debug, PartialEq)]
pub struct FilterExpression {
    root: Expr,
    max_param_idx: Option<usize>,
}

/// Parsed DDS 1.4 Annex B `QueryCondition` expression (`[Condition] [ORDER BY fields]`).
#[derive(Clone, Debug, PartialEq)]
pub struct QueryExpression {
    pub filter: Option<FilterExpression>,
    pub order_by: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Param(usize),
    LParen,
    RParen,
    Comma,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

fn tokenize(input: &str) -> DdsResult<Vec<Token>> {
    if input.len() > MAX_FILTER_LEN {
        return Err(ReturnCode::OutOfResources);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if out.len() >= MAX_TOKENS {
            return Err(ReturnCode::OutOfResources);
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b'=' => {
                out.push(Token::Eq);
                i += 1;
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::Ge);
                    i += 2;
                } else {
                    out.push(Token::Gt);
                    i += 1;
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push(Token::Ne);
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::Le);
                    i += 2;
                } else {
                    out.push(Token::Lt);
                    i += 1;
                }
            }
            b'\'' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < input.len() {
                    let ch = input[i..].chars().next().ok_or(ReturnCode::BadParameter)?;
                    i += ch.len_utf8();
                    if ch == '\n' {
                        return Err(ReturnCode::BadParameter);
                    }
                    if ch == '\'' {
                        if i < input.len() && bytes[i] == b'\'' {
                            s.push('\'');
                            i += 1;
                        } else {
                            closed = true;
                            break;
                        }
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err(ReturnCode::BadParameter);
                }
                out.push(Token::Str(s));
            }
            b'%' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i == start {
                    return Err(ReturnCode::BadParameter);
                }
                let idx: usize = input[start..i]
                    .parse()
                    .map_err(|_| ReturnCode::BadParameter)?;
                if idx > MAX_PARAM_INDEX {
                    return Err(ReturnCode::BadParameter);
                }
                out.push(Token::Param(idx));
            }
            b'0'..=b'9' | b'+' | b'-' => {
                let start = i;
                let mut sign = 1i64;
                if b == b'+' || b == b'-' {
                    if b == b'-' {
                        sign = -1;
                    }
                    i += 1;
                    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                        return Err(ReturnCode::BadParameter);
                    }
                }
                if i + 1 < bytes.len()
                    && bytes[i] == b'0'
                    && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
                {
                    i += 2;
                    let hex_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    if i == hex_start {
                        return Err(ReturnCode::BadParameter);
                    }
                    let mag = i64::from_str_radix(&input[hex_start..i], 16)
                        .map_err(|_| ReturnCode::BadParameter)?;
                    let v = mag.checked_mul(sign).ok_or(ReturnCode::BadParameter)?;
                    out.push(Token::Int(v));
                    continue;
                }
                let mut is_float = false;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'.' {
                    is_float = true;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                    is_float = true;
                    i += 1;
                    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                        i += 1;
                    }
                    let exp_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == exp_start {
                        return Err(ReturnCode::BadParameter);
                    }
                }
                let slice = &input[start..i];
                if is_float {
                    let v: f64 = slice.parse().map_err(|_| ReturnCode::BadParameter)?;
                    if !v.is_finite() {
                        return Err(ReturnCode::BadParameter);
                    }
                    out.push(Token::Float(v));
                } else {
                    let v: i64 = slice.parse().map_err(|_| ReturnCode::BadParameter)?;
                    out.push(Token::Int(v));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                let ident = &input[start..i];
                if ident.split('.').any(|seg| {
                    !seg.bytes()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                }) {
                    return Err(ReturnCode::BadParameter);
                }
                out.push(Token::Ident(ident.to_owned()));
            }
            _ => return Err(ReturnCode::BadParameter),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    max_param: Option<usize>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token::Ident(s)) if s.eq_ignore_ascii_case(kw))
    }

    fn note_param(&mut self, p: usize) {
        self.max_param = Some(self.max_param.map_or(p, |m| m.max(p)));
    }

    fn parse_atom(&mut self) -> DdsResult<Atom> {
        let tok = self.bump().ok_or(ReturnCode::BadParameter)?.clone();
        match tok {
            Token::Ident(s) => {
                if s.eq_ignore_ascii_case("TRUE") {
                    Ok(Atom::Literal(SqlValue::Bool(true)))
                } else if s.eq_ignore_ascii_case("FALSE") {
                    Ok(Atom::Literal(SqlValue::Bool(false)))
                } else {
                    Ok(Atom::Field(s))
                }
            }
            Token::Int(v) => Ok(Atom::Literal(SqlValue::Int(v))),
            Token::Float(v) => Ok(Atom::Literal(SqlValue::Float(v))),
            Token::Str(s) => Ok(Atom::Literal(SqlValue::Str(s))),
            Token::Param(p) => {
                self.note_param(p);
                Ok(Atom::Param(p))
            }
            _ => Err(ReturnCode::BadParameter),
        }
    }

    fn parse_param_atom(&mut self) -> DdsResult<Atom> {
        match self.parse_atom()? {
            Atom::Field(_) => Err(ReturnCode::BadParameter),
            other => Ok(other),
        }
    }

    fn parse_relop(&mut self) -> DdsResult<RelOp> {
        let tok = self.bump().ok_or(ReturnCode::BadParameter)?;
        match tok {
            Token::Eq => Ok(RelOp::Eq),
            Token::Ne => Ok(RelOp::Ne),
            Token::Gt => Ok(RelOp::Gt),
            Token::Ge => Ok(RelOp::Ge),
            Token::Lt => Ok(RelOp::Lt),
            Token::Le => Ok(RelOp::Le),
            Token::Ident(s) if s.eq_ignore_ascii_case("LIKE") => Ok(RelOp::Like),
            _ => Err(ReturnCode::BadParameter),
        }
    }

    fn parse_or(&mut self, depth: usize) -> DdsResult<Expr> {
        if depth > MAX_AST_DEPTH {
            return Err(ReturnCode::BadParameter);
        }
        let first = self.parse_and(depth)?;
        if !self.is_kw("OR") {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.is_kw("OR") {
            self.bump();
            items.push(self.parse_and(depth)?);
        }
        Ok(Expr::Or(items))
    }

    fn parse_and(&mut self, depth: usize) -> DdsResult<Expr> {
        if depth > MAX_AST_DEPTH {
            return Err(ReturnCode::BadParameter);
        }
        let first = self.parse_not(depth)?;
        if !self.is_kw("AND") {
            return Ok(first);
        }
        let mut items = vec![first];
        while self.is_kw("AND") {
            self.bump();
            items.push(self.parse_not(depth)?);
        }
        Ok(Expr::And(items))
    }

    fn parse_not(&mut self, depth: usize) -> DdsResult<Expr> {
        if depth > MAX_AST_DEPTH {
            return Err(ReturnCode::BadParameter);
        }
        if self.is_kw("NOT") {
            self.bump();
            let inner = self.parse_not(depth + 1)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> DdsResult<Expr> {
        if depth > MAX_AST_DEPTH {
            return Err(ReturnCode::BadParameter);
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.bump();
            let inner = self.parse_or(depth + 1)?;
            if !matches!(self.bump(), Some(Token::RParen)) {
                return Err(ReturnCode::BadParameter);
            }
            return Ok(inner);
        }

        let lhs = self.parse_atom()?;
        if let Atom::Field(ref field) = lhs {
            if self.is_kw("BETWEEN") {
                self.bump();
                let low = self.parse_param_atom()?;
                if !self.is_kw("AND") {
                    return Err(ReturnCode::BadParameter);
                }
                self.bump();
                let high = self.parse_param_atom()?;
                return Ok(Expr::Between {
                    field: field.clone(),
                    low,
                    high,
                    negated: false,
                });
            }
            if self.is_kw("NOT") {
                self.bump();
                if !self.is_kw("BETWEEN") {
                    return Err(ReturnCode::BadParameter);
                }
                self.bump();
                let low = self.parse_param_atom()?;
                if !self.is_kw("AND") {
                    return Err(ReturnCode::BadParameter);
                }
                self.bump();
                let high = self.parse_param_atom()?;
                return Ok(Expr::Between {
                    field: field.clone(),
                    low,
                    high,
                    negated: true,
                });
            }
        }

        let op = self.parse_relop()?;
        let rhs = self.parse_atom()?;
        if !matches!(lhs, Atom::Field(_)) && !matches!(rhs, Atom::Field(_)) {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Expr::Cmp { lhs, op, rhs })
    }
}

impl FilterExpression {
    /// Parses a DDS 1.4 Annex B `FilterExpression`.
    pub fn parse(expression: &str) -> DdsResult<Self> {
        let tokens = tokenize(expression)?;
        if tokens.is_empty() {
            return Err(ReturnCode::BadParameter);
        }
        let mut p = Parser {
            tokens: &tokens,
            pos: 0,
            max_param: None,
        };
        let root = p.parse_or(0)?;
        if p.pos != tokens.len() {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self {
            root,
            max_param_idx: p.max_param,
        })
    }

    /// Evaluates the filter against `fields` and positional `%0..%N` string `params`.
    pub fn eval(&self, fields: &impl FieldResolver, params: &[&str]) -> DdsResult<bool> {
        if let Some(m) = self.max_param_idx
            && m >= params.len()
        {
            return Err(ReturnCode::BadParameter);
        }
        eval_expr(&self.root, fields, params, 0)
    }
}

impl QueryExpression {
    /// Parses a DDS 1.4 Annex B `QueryExpression`: optional condition + optional `ORDER BY a, b`.
    pub fn parse(expression: &str) -> DdsResult<Self> {
        let tokens = tokenize(expression)?;
        if tokens.is_empty() {
            return Ok(Self {
                filter: None,
                order_by: Vec::new(),
            });
        }
        let mut p = Parser {
            tokens: &tokens,
            pos: 0,
            max_param: None,
        };
        let filter = if p.is_kw("ORDER") {
            None
        } else {
            Some(FilterExpression {
                root: p.parse_or(0)?,
                max_param_idx: p.max_param,
            })
        };

        let mut order_by = Vec::new();
        if p.is_kw("ORDER") {
            p.bump();
            if !p.is_kw("BY") {
                return Err(ReturnCode::BadParameter);
            }
            p.bump();
            loop {
                match p.bump() {
                    Some(Token::Ident(f)) => {
                        if order_by.len() >= MAX_ORDER_BY_FIELDS {
                            return Err(ReturnCode::OutOfResources);
                        }
                        order_by.push(f.clone());
                    }
                    _ => return Err(ReturnCode::BadParameter),
                }
                if matches!(p.peek(), Some(Token::Comma)) {
                    p.bump();
                } else {
                    break;
                }
            }
        }
        if p.pos != tokens.len() {
            return Err(ReturnCode::BadParameter);
        }
        Ok(Self { filter, order_by })
    }
}

fn unquote_sql_param(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].replace("''", "'")
    } else {
        raw.to_owned()
    }
}

fn eval_atom_with_hint(
    atom: &Atom,
    fields: &impl FieldResolver,
    params: &[&str],
    hint: Option<&SqlValue>,
    op: RelOp,
) -> DdsResult<SqlValue> {
    match atom {
        Atom::Field(name) => fields.get_field(name).ok_or(ReturnCode::BadParameter),
        Atom::Literal(v) => Ok(v.clone()),
        Atom::Param(idx) => {
            let raw = params.get(*idx).ok_or(ReturnCode::BadParameter)?;
            if op == RelOp::Like {
                return Ok(SqlValue::Str(unquote_sql_param(raw)));
            }
            match hint {
                Some(SqlValue::Str(_)) => Ok(SqlValue::Str(unquote_sql_param(raw))),
                Some(SqlValue::Char(_)) => {
                    let s = unquote_sql_param(raw);
                    let mut chars = s.chars();
                    if let (Some(c), None) = (chars.next(), chars.next()) {
                        Ok(SqlValue::Char(c))
                    } else {
                        Ok(SqlValue::Str(s))
                    }
                }
                Some(SqlValue::Int(_)) => {
                    if let Ok(i) = parse_int_str(raw) {
                        Ok(SqlValue::Int(i))
                    } else {
                        Ok(parse_param_value(raw))
                    }
                }
                Some(SqlValue::Float(_)) => {
                    if let Ok(f) = raw.parse::<f64>()
                        && f.is_finite()
                    {
                        Ok(SqlValue::Float(f))
                    } else {
                        Ok(parse_param_value(raw))
                    }
                }
                Some(SqlValue::Bool(_)) => {
                    if raw.eq_ignore_ascii_case("TRUE") {
                        Ok(SqlValue::Bool(true))
                    } else if raw.eq_ignore_ascii_case("FALSE") {
                        Ok(SqlValue::Bool(false))
                    } else {
                        Ok(parse_param_value(raw))
                    }
                }
                None => Ok(parse_param_value(raw)),
            }
        }
    }
}

fn parse_int_str(raw: &str) -> Result<i64, ()> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| ())
    } else if let Some(hex) = raw.strip_prefix("-0x").or_else(|| raw.strip_prefix("-0X")) {
        i64::from_str_radix(hex, 16)
            .ok()
            .and_then(|v| v.checked_neg())
            .ok_or(())
    } else {
        raw.parse::<i64>().map_err(|_| ())
    }
}

fn parse_param_value(raw: &str) -> SqlValue {
    if let Ok(i) = parse_int_str(raw) {
        SqlValue::Int(i)
    } else if let Ok(f) = raw.parse::<f64>()
        && f.is_finite()
    {
        SqlValue::Float(f)
    } else if raw.eq_ignore_ascii_case("TRUE") {
        SqlValue::Bool(true)
    } else if raw.eq_ignore_ascii_case("FALSE") {
        SqlValue::Bool(false)
    } else {
        SqlValue::Str(unquote_sql_param(raw))
    }
}

fn compare_int_float(x: i64, y: f64) -> Option<Ordering> {
    if y.is_nan() {
        return None;
    }
    const MIN_I64_F64: f64 = -9223372036854775808.0; // -2^63, exact in f64
    const MAX_P1_I64_F64: f64 = 9223372036854775808.0; // +2^63, exact in f64
    if y < MIN_I64_F64 {
        return Some(Ordering::Greater);
    }
    if y >= MAX_P1_I64_F64 {
        return Some(Ordering::Less);
    }
    let trunc = y.trunc() as i64;
    let fract = y.fract();
    match x.cmp(&trunc) {
        Ordering::Equal => 0.0f64.partial_cmp(&fract),
        ord => Some(ord),
    }
}

pub(crate) fn compare_values(a: &SqlValue, b: &SqlValue) -> Option<Ordering> {
    match (a, b) {
        (SqlValue::Int(x), SqlValue::Int(y)) => Some(x.cmp(y)),
        (SqlValue::Float(x), SqlValue::Float(y)) => x.partial_cmp(y),
        (SqlValue::Int(x), SqlValue::Float(y)) => compare_int_float(*x, *y),
        (SqlValue::Float(x), SqlValue::Int(y)) => compare_int_float(*y, *x).map(Ordering::reverse),
        (SqlValue::Str(x), SqlValue::Str(y)) => Some(x.cmp(y)),
        (SqlValue::Char(x), SqlValue::Char(y)) => Some(x.cmp(y)),
        (SqlValue::Char(c), SqlValue::Str(s)) => {
            let mut buf = [0u8; 4];
            let cs: &str = c.encode_utf8(&mut buf);
            Some(cs.cmp(s.as_str()))
        }
        (SqlValue::Str(s), SqlValue::Char(c)) => {
            let mut buf = [0u8; 4];
            let cs: &str = c.encode_utf8(&mut buf);
            Some(s.as_str().cmp(cs))
        }
        (SqlValue::Bool(x), SqlValue::Bool(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

#[inline]
fn next_char(s: &str, idx: usize) -> Option<(char, usize)> {
    s.get(idx..)
        .and_then(|rest| rest.chars().next().map(|c| (c, idx + c.len_utf8())))
}

/// Zero-allocation two-pointer backtracking SQL `LIKE` matcher (`%` = 0+ chars, `_` = 1 char).
pub(crate) fn sql_like_match(text: &str, pattern: &str) -> bool {
    if text.len() > MAX_LIKE_LEN || pattern.len() > MAX_LIKE_LEN {
        return false;
    }
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut pct_pi: Option<usize> = None;
    let mut pct_ti = 0usize;

    while ti < text.len() {
        if let Some((pc, next_pi)) = next_char(pattern, pi) {
            if pc == '%' {
                pct_pi = Some(next_pi);
                pct_ti = ti;
                pi = next_pi;
                continue;
            }
            if let Some((tc, next_ti)) = next_char(text, ti)
                && (pc == '_' || pc == tc)
            {
                pi = next_pi;
                ti = next_ti;
                continue;
            }
        }
        if let Some(after_pct) = pct_pi
            && let Some((_, next_pct_ti)) = next_char(text, pct_ti)
        {
            pct_ti = next_pct_ti;
            ti = pct_ti;
            pi = after_pct;
        } else {
            return false;
        }
    }
    while let Some(('%', next_pi)) = next_char(pattern, pi) {
        pi = next_pi;
    }
    pi == pattern.len()
}

pub(crate) fn eval_cmp(lhs: &SqlValue, op: RelOp, rhs: &SqlValue) -> DdsResult<bool> {
    match op {
        RelOp::Like => match (lhs, rhs) {
            (SqlValue::Str(t), SqlValue::Str(p)) => Ok(sql_like_match(t, p)),
            _ => Err(ReturnCode::BadParameter),
        },
        _ => {
            let ord = compare_values(lhs, rhs).ok_or(ReturnCode::BadParameter)?;
            Ok(match op {
                RelOp::Eq => ord == Ordering::Equal,
                RelOp::Ne => ord != Ordering::Equal,
                RelOp::Gt => ord == Ordering::Greater,
                RelOp::Ge => ord != Ordering::Less,
                RelOp::Lt => ord == Ordering::Less,
                _ => ord != Ordering::Greater,
            })
        }
    }
}

fn eval_expr(
    expr: &Expr,
    fields: &impl FieldResolver,
    params: &[&str],
    depth: usize,
) -> DdsResult<bool> {
    if depth > MAX_AST_DEPTH {
        return Err(ReturnCode::BadParameter);
    }
    match expr {
        Expr::Cmp { lhs, op, rhs } => {
            let (lval, rval) = match (lhs, rhs) {
                (Atom::Param(_), _) => {
                    let r = eval_atom_with_hint(rhs, fields, params, None, *op)?;
                    let l = eval_atom_with_hint(lhs, fields, params, Some(&r), *op)?;
                    (l, r)
                }
                (_, Atom::Param(_)) => {
                    let l = eval_atom_with_hint(lhs, fields, params, None, *op)?;
                    let r = eval_atom_with_hint(rhs, fields, params, Some(&l), *op)?;
                    (l, r)
                }
                _ => {
                    let l = eval_atom_with_hint(lhs, fields, params, None, *op)?;
                    let r = eval_atom_with_hint(rhs, fields, params, None, *op)?;
                    (l, r)
                }
            };
            eval_cmp(&lval, *op, &rval)
        }
        Expr::Between {
            field,
            low,
            high,
            negated,
        } => {
            let fval = fields.get_field(field).ok_or(ReturnCode::BadParameter)?;
            let lval = eval_atom_with_hint(low, fields, params, Some(&fval), RelOp::Ge)?;
            let hval = eval_atom_with_hint(high, fields, params, Some(&fval), RelOp::Le)?;
            let inside = eval_cmp(&fval, RelOp::Ge, &lval)? && eval_cmp(&fval, RelOp::Le, &hval)?;
            Ok(if *negated { !inside } else { inside })
        }
        Expr::And(items) => {
            for item in items {
                if !eval_expr(item, fields, params, depth)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Expr::Or(items) => {
            for item in items {
                if eval_expr(item, fields, params, depth)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Expr::Not(inner) => Ok(!eval_expr(inner, fields, params, depth + 1)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_eval_all_annex_b_operators() {
        let mut fields = FieldMap::new();
        fields.insert("color", SqlValue::Str("RED_SQUARE".into()));
        fields.insert("shape.x", SqlValue::Int(42));
        fields.insert("shape.y", SqlValue::Float(10.5));
        fields.insert("flag", SqlValue::Bool(true));
        fields.insert("tag", SqlValue::Char('A'));

        let f1 = FilterExpression::parse(
            "(shape.x > %0 AND shape.y <= 11.0e0) AND color LIKE 'RED%' AND NOT (shape.x <> 42)",
        )
        .unwrap();
        assert!(f1.eval(&fields, &["20"]).unwrap());
        assert!(!f1.eval(&fields, &["50"]).unwrap());

        let f2 =
            FilterExpression::parse("shape.x BETWEEN 40 AND %0 OR shape.x NOT BETWEEN 1 AND 5")
                .unwrap();
        assert!(f2.eval(&fields, &["45"]).unwrap());

        let f3 = FilterExpression::parse(
            "flag = TRUE AND tag = 'A' AND 'A' = tag AND shape.x >= 42 AND shape.x < 100",
        )
        .unwrap();
        assert!(f3.eval(&fields, &[]).unwrap());

        let f4 = FilterExpression::parse("color = 'foo''bar'").unwrap();
        fields.insert("color", SqlValue::Str("foo'bar".into()));
        assert!(f4.eval(&fields, &[]).unwrap());

        assert!(sql_like_match("ab_cd", "a%cd"));
        assert!(!sql_like_match("abc", "a%d"));
    }

    #[test]
    fn query_expression_order_by_and_params() {
        let q1 = QueryExpression::parse("x = %0 ORDER BY x, y").unwrap();
        assert!(q1.filter.is_some());
        assert_eq!(q1.order_by, vec!["x", "y"]);

        let q2 = QueryExpression::parse("ORDER BY ts").unwrap();
        assert!(q2.filter.is_none());
        assert_eq!(q2.order_by, vec!["ts"]);

        let q3 = QueryExpression::parse("").unwrap();
        assert!(q3.filter.is_none());
        assert!(q3.order_by.is_empty());

        let mut fields = FieldMap::new();
        fields.insert("b", SqlValue::Bool(false));
        fields.insert("f", SqlValue::Float(1.5));
        fields.insert("n", SqlValue::Int(1));
        assert!(
            FilterExpression::parse("b = %0 AND f > %1")
                .unwrap()
                .eval(&fields, &["FALSE", "0.5"])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("b = %0 AND n = %1")
                .unwrap()
                .eval(&fields, &["TRUE", "1"])
                .is_ok()
        );
        assert!(
            FilterExpression::parse("n < 1.5")
                .unwrap()
                .eval(&fields, &[])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("f > n")
                .unwrap()
                .eval(&fields, &[])
                .unwrap()
        );
    }

    #[test]
    fn rejects_invalid_syntax_and_depth_bomb() {
        let deep = "(".repeat(40) + "x = 1" + &")".repeat(40);
        assert_eq!(
            FilterExpression::parse(&deep),
            Err(ReturnCode::BadParameter)
        );
        for bad in [
            "",
            "'unclosed",
            "%",
            "+abc",
            "1.0e",
            "1e99999",
            ".x = 1",
            "x..y = 1",
            "@",
            "(x = 1",
            "1 = 2",
            "x BETWEEN y AND 2",
            "x BETWEEN 1 2",
            "x NOT 1",
            "x NOT BETWEEN 1 2",
            "x LIKE",
            "x = 1 trailing",
        ] {
            assert_eq!(
                FilterExpression::parse(bad),
                Err(ReturnCode::BadParameter),
                "should fail: {bad}"
            );
        }
        assert_eq!(
            QueryExpression::parse("ORDER x"),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            QueryExpression::parse("ORDER BY 1"),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            QueryExpression::parse("ORDER BY x bad"),
            Err(ReturnCode::BadParameter)
        );

        let f = FilterExpression::parse("x = %0 AND missing = 1").unwrap();
        let fields = FieldMap::new();
        assert_eq!(f.eval(&fields, &[]), Err(ReturnCode::BadParameter));
        assert_eq!(f.eval(&fields, &["1"]), Err(ReturnCode::BadParameter));

        let mut fields = FieldMap::new();
        fields.insert("x", SqlValue::Int(1));
        assert_eq!(
            FilterExpression::parse("x LIKE 'a%'")
                .unwrap()
                .eval(&fields, &[]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FilterExpression::parse("x = 'str'")
                .unwrap()
                .eval(&fields, &[]),
            Err(ReturnCode::BadParameter)
        );

        fields.insert("flag", SqlValue::Bool(false));
        fields.insert("c1", SqlValue::Char('A'));
        fields.insert("c2", SqlValue::Char('B'));
        fields.insert("txt", SqlValue::Str("A".into()));
        assert!(
            FilterExpression::parse("flag = FALSE")
                .unwrap()
                .eval(&fields, &[])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("c1 < c2 AND c1 = txt AND txt = c1")
                .unwrap()
                .eval(&fields, &[])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("txt = %0")
                .unwrap()
                .eval(&fields, &["A"])
                .unwrap()
        );
        assert!(sql_like_match("ab", "a%"));
        assert!(!sql_like_match("xy", "a%"));
        assert_eq!(
            FilterExpression::parse("x = 9999999999999999999999999"),
            Err(ReturnCode::BadParameter)
        );
        let within_max = "(".repeat(5) + "x = 1" + &")".repeat(5);
        assert!(FilterExpression::parse(&within_max).is_ok());

        // Deep eval bound & invalid float literal overflow
        let ok_parse = FilterExpression::parse(&("NOT ".repeat(28) + "x = 1"));
        assert!(ok_parse.is_ok());
        assert_eq!(
            FilterExpression::parse("x = 1e400"),
            Err(ReturnCode::BadParameter)
        );
        assert!(sql_like_match("a", "a%%"));
        assert!(FilterExpression::parse("x = +1 AND y = 1.5e-1").is_ok());
        assert_eq!(
            FilterExpression::parse("c1 = 1")
                .unwrap()
                .eval(&fields, &[]),
            Err(ReturnCode::BadParameter)
        );
        for bad2 in [
            "x =",
            "x = (",
            "x y 1",
            "x = 'a\nb'",
            "a.0 = 1",
            "x = 0x",
            "x = %100",
            &("NOT ".repeat(35) + "x = 1"),
            &("1 = 1 AND ".repeat(35) + "x = 1"),
        ] {
            assert_eq!(
                FilterExpression::parse(bad2),
                Err(ReturnCode::BadParameter),
                "bad2: {bad2}"
            );
        }

        // Hex literals, flat 100-term AND/OR without stack overflow, %0 numeric string coercion,
        // exact i64/f64 precision without 2^53 loss, and DoS caps
        let mut f_extra = FieldMap::new();
        f_extra.insert("zip", SqlValue::Str("90210".into()));
        f_extra.insert("hex_val", SqlValue::Int(255));
        f_extra.insert("big", SqlValue::Int(9_007_199_254_740_993));
        f_extra.insert("flt", SqlValue::Float(9_007_199_254_740_992.0));
        f_extra.insert("flag", SqlValue::Bool(true));
        f_extra.insert("ch", SqlValue::Char('Z'));

        assert!(
            FilterExpression::parse("zip = %0 AND zip LIKE %1")
                .unwrap()
                .eval(&f_extra, &["90210", "902%"])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("hex_val = 0xff AND hex_val > -0x10")
                .unwrap()
                .eval(&f_extra, &[])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("big <> 9007199254740992.0")
                .unwrap()
                .eval(&f_extra, &[])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("%0 = flag AND ch = %1 AND flt = %2")
                .unwrap()
                .eval(&f_extra, &["true", "'Z'", "9007199254740992.0"])
                .unwrap()
        );
        let flat_and = "hex_val = 255 AND ".repeat(100) + "hex_val = 255";
        assert!(
            FilterExpression::parse(&flat_and)
                .unwrap()
                .eval(&f_extra, &[])
                .unwrap()
        );
        let flat_or = "hex_val = 0 OR ".repeat(40) + "hex_val = 255";
        assert!(
            FilterExpression::parse(&flat_or)
                .unwrap()
                .eval(&f_extra, &[])
                .unwrap()
        );
        let parens_12 = "(".repeat(12) + "hex_val = 255" + &")".repeat(12);
        assert!(
            FilterExpression::parse(&parens_12)
                .unwrap()
                .eval(&f_extra, &[])
                .unwrap()
        );
        assert_eq!(
            FilterExpression::parse(&"x = 1 ".repeat(200)),
            Err(ReturnCode::OutOfResources)
        );
        assert_eq!(
            FilterExpression::parse(&" ".repeat(MAX_FILTER_LEN + 1)),
            Err(ReturnCode::OutOfResources)
        );
        let too_many_order = format!(
            "ORDER BY {}",
            (0..=MAX_ORDER_BY_FIELDS)
                .map(|i| format!("f{i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(
            QueryExpression::parse(&too_many_order),
            Err(ReturnCode::OutOfResources)
        );
        assert!(!sql_like_match(&"a".repeat(MAX_LIKE_LEN + 1), "%"));
        assert!(compare_values(&SqlValue::Int(1), &SqlValue::Float(f64::NAN)).is_none());
        assert_eq!(
            compare_values(&SqlValue::Int(1), &SqlValue::Float(1e30)),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_values(&SqlValue::Int(1), &SqlValue::Float(-1e30)),
            Some(Ordering::Greater)
        );

        // Parameter fallback conversions, Char multi-char Param fallback, and hex negation overflow
        assert_eq!(parse_param_value("0x1a"), SqlValue::Int(26));
        assert_eq!(parse_param_value("1.25"), SqlValue::Float(1.25));
        assert_eq!(parse_param_value("true"), SqlValue::Bool(true));
        assert_eq!(parse_param_value("false"), SqlValue::Bool(false));
        assert_eq!(
            parse_param_value("'hello''world'"),
            SqlValue::Str("hello'world".into())
        );
        assert_eq!(parse_int_str("-0x10"), Ok(-16));
        assert!(parse_int_str("-0x8000000000000000").is_err());
        assert!(parse_int_str("0xzzzz").is_err());

        let mut f_cov = FieldMap::new();
        f_cov.insert("ch", SqlValue::Char('A'));
        f_cov.insert("num", SqlValue::Int(1));
        f_cov.insert("flt", SqlValue::Float(1.5));
        f_cov.insert("b", SqlValue::Bool(true));
        assert!(
            FilterExpression::parse("ch < %0")
                .unwrap()
                .eval(&f_cov, &["AB"])
                .unwrap()
        );
        assert!(
            FilterExpression::parse("num < %0")
                .unwrap()
                .eval(&f_cov, &["1.5"])
                .unwrap()
        );
        assert_eq!(
            FilterExpression::parse("flt = %0")
                .unwrap()
                .eval(&f_cov, &["bad"]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FilterExpression::parse("b = %0")
                .unwrap()
                .eval(&f_cov, &["bad"]),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            eval_atom_with_hint(&Atom::Param(0), &f_cov, &["42"], None, RelOp::Eq).unwrap(),
            SqlValue::Int(42)
        );
        assert_eq!(
            FilterExpression::parse("x = -0x80000000000000000"),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FilterExpression::parse("x = -0x"),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FilterExpression::parse(
                &("(".repeat(MAX_AST_DEPTH + 1) + "x = 1" + &")".repeat(MAX_AST_DEPTH + 1))
            ),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            eval_expr(
                &Expr::Not(Box::new(Expr::Not(Box::new(Expr::And(vec![]))))),
                &f_cov,
                &[],
                MAX_AST_DEPTH + 1
            ),
            Err(ReturnCode::BadParameter)
        );
        assert!(!eval_expr(&Expr::Or(vec![]), &f_cov, &[], 0).unwrap());
    }
}
