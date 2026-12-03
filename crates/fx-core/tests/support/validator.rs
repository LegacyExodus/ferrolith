//! A small JSON Schema validator for the keywords our bundle uses, and only
//! those: it refuses a schema with any other keyword, so it can never pass a
//! record by silently ignoring a rule. CI adds an independent validator later
//! (the `schemas` job, CI-CD.md).

use regex::Regex;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;

const KNOWN: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "$defs",
    "$ref",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "propertyNames",
    "items",
    "enum",
    "const",
    "oneOf",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "uniqueItems",
    "minProperties",
    "pattern",
    "dependentRequired",
];

pub struct Validator {
    root: Value,
    regexes: RefCell<BTreeMap<String, Regex>>,
}

impl Validator {
    pub fn new(bundle: &str) -> Result<Self, String> {
        let root: Value = serde_json::from_str(bundle).map_err(|e| e.to_string())?;
        let v = Self {
            root,
            regexes: RefCell::default(),
        };
        v.audit(&v.root, "#")?;
        Ok(v)
    }

    /// Every keyword is supported, every `$ref` resolves, every pattern compiles.
    fn audit(&self, s: &Value, at: &str) -> Result<(), String> {
        let Some(obj) = s.as_object() else {
            return if s.is_boolean() {
                Ok(())
            } else {
                Err(format!("{at}: a schema must be an object"))
            };
        };
        for (k, v) in obj {
            if !KNOWN.contains(&k.as_str()) {
                return Err(format!("{at}: unsupported keyword {k:?}"));
            }
            let here = format!("{at}/{k}");
            match k.as_str() {
                "$defs" | "properties" => {
                    for (name, sub) in v.as_object().ok_or(format!("{here}: not an object"))? {
                        self.audit(sub, &format!("{here}/{name}"))?;
                    }
                }
                "additionalProperties" | "propertyNames" | "items" => self.audit(v, &here)?,
                "oneOf" => {
                    for (i, sub) in v.as_array().ok_or(format!("{here}: not an array"))?.iter().enumerate() {
                        self.audit(sub, &format!("{here}/{i}"))?;
                    }
                }
                "$ref" => {
                    self.resolve(v.as_str().ok_or(format!("{here}: not a string"))?)?;
                }
                "pattern" => {
                    self.regex(v.as_str().ok_or(format!("{here}: not a string"))?)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn resolve(&self, r: &str) -> Result<&Value, String> {
        let pointer = r
            .strip_prefix('#')
            .ok_or(format!("only local refs are supported: {r}"))?;
        self.root.pointer(pointer).ok_or(format!("unresolved $ref {r}"))
    }

    fn regex(&self, p: &str) -> Result<Regex, String> {
        if let Some(r) = self.regexes.borrow().get(p) {
            return Ok(r.clone());
        }
        let r = Regex::new(p).map_err(|e| format!("pattern {p:?}: {e}"))?;
        self.regexes.borrow_mut().insert(p.to_owned(), r.clone());
        Ok(r)
    }

    /// Validates `instance` against a definition such as `#/$defs/Fact`.
    pub fn validate(&self, def: &str, instance: &Value) -> Result<(), String> {
        self.check(self.resolve(def)?, instance, "$")
    }

    fn check(&self, s: &Value, x: &Value, at: &str) -> Result<(), String> {
        if let Some(b) = s.as_bool() {
            return if b {
                Ok(())
            } else {
                Err(format!("{at}: not allowed here"))
            };
        }
        let s = s.as_object().ok_or(format!("{at}: schema is not an object"))?;
        let fail = |m: String| -> Result<(), String> { Err(format!("{at}: {m}")) };

        if let Some(r) = s.get("$ref").and_then(Value::as_str) {
            self.check(self.resolve(r)?, x, at)?;
        }
        if let Some(t) = s.get("type") {
            let types: Vec<&str> = match t {
                Value::String(t) => vec![t.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => vec![],
            };
            if !types.iter().any(|t| type_ok(t, x)) {
                return fail(format!("expected type {types:?}, got {x}"));
            }
        }
        if let Some(c) = s.get("const")
            && c != x
        {
            return fail(format!("expected {c}, got {x}"));
        }
        if let Some(e) = s.get("enum").and_then(Value::as_array)
            && !e.contains(x)
        {
            return fail(format!("{x} is not in the enum"));
        }
        if let Some(branches) = s.get("oneOf").and_then(Value::as_array) {
            let passing = branches.iter().filter(|b| self.check(b, x, at).is_ok()).count();
            if passing != 1 {
                return fail(format!("{passing} oneOf branches match {x}"));
            }
        }
        if let Some(text) = x.as_str() {
            let n = text.chars().count() as u64;
            if s.get("minLength").and_then(Value::as_u64).is_some_and(|m| n < m) {
                return fail(format!("{text:?} is too short"));
            }
            if s.get("maxLength").and_then(Value::as_u64).is_some_and(|m| n > m) {
                return fail(format!("{text:?} is too long"));
            }
            if let Some(p) = s.get("pattern").and_then(Value::as_str)
                && !self.regex(p)?.is_match(text)
            {
                return fail(format!("{text:?} does not match {p}"));
            }
        }
        if x.is_number() {
            let n = int(x).ok_or(format!("{at}: only integers are used in our records, got {x}"))?;
            if let Some(m) = s.get("minimum")
                && n < int(m).ok_or("minimum must be an integer")?
            {
                return fail(format!("{n} is below the minimum {m}"));
            }
            if let Some(m) = s.get("maximum")
                && n > int(m).ok_or("maximum must be an integer")?
            {
                return fail(format!("{n} is above the maximum {m}"));
            }
        }
        if let Some(items) = x.as_array() {
            if s.get("minItems")
                .and_then(Value::as_u64)
                .is_some_and(|m| (items.len() as u64) < m)
            {
                return fail("too few items".into());
            }
            if s.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for (i, a) in items.iter().enumerate() {
                    if items[i + 1..].contains(a) {
                        return fail(format!("duplicate item {a}"));
                    }
                }
            }
            if let Some(sub) = s.get("items") {
                for (i, item) in items.iter().enumerate() {
                    self.check(sub, item, &format!("{at}[{i}]"))?;
                }
            }
        }
        if let Some(obj) = x.as_object() {
            if let Some(req) = s.get("required").and_then(Value::as_array) {
                for k in req.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(k) {
                        return fail(format!("missing {k:?}"));
                    }
                }
            }
            if s.get("minProperties")
                .and_then(Value::as_u64)
                .is_some_and(|m| (obj.len() as u64) < m)
            {
                return fail("too few properties".into());
            }
            if let Some(deps) = s.get("dependentRequired").and_then(Value::as_object) {
                for (k, needs) in deps {
                    if obj.contains_key(k) {
                        for n in needs.as_array().into_iter().flatten().filter_map(Value::as_str) {
                            if !obj.contains_key(n) {
                                return fail(format!("{k:?} needs {n:?}"));
                            }
                        }
                    }
                }
            }
            let props = s.get("properties").and_then(Value::as_object);
            for (k, v) in obj {
                let here = format!("{at}.{k}");
                if let Some(names) = s.get("propertyNames") {
                    self.check(names, &Value::String(k.clone()), &here)?;
                }
                match props.and_then(|p| p.get(k)) {
                    Some(sub) => self.check(sub, v, &here)?,
                    None => {
                        if let Some(extra) = s.get("additionalProperties") {
                            self.check(extra, v, &here)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn int(v: &Value) -> Option<i128> {
    v.as_i64().map(i128::from).or_else(|| v.as_u64().map(i128::from))
}

fn type_ok(t: &str, x: &Value) -> bool {
    match t {
        "object" => x.is_object(),
        "array" => x.is_array(),
        "string" => x.is_string(),
        "boolean" => x.is_boolean(),
        "null" => x.is_null(),
        "integer" => x.is_i64() || x.is_u64(),
        "number" => x.is_number(),
        _ => false,
    }
}
