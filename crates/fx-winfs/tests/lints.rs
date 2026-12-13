//! This crate copies the workspace lints because it cannot inherit them and
//! change one entry (ADR-0011). The copy must match except `unsafe_code`.

use toml::Table;

fn read(path: &str) -> Table {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.parse().unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn table<'a>(t: &'a Table, keys: &[&str]) -> &'a Table {
    keys.iter().fold(t, |t, k| {
        t.get(*k)
            .and_then(toml::Value::as_table)
            .unwrap_or_else(|| panic!("no [{}]", keys.join(".")))
    })
}

#[test]
fn the_lint_copy_matches_the_workspace_but_for_unsafe_code() {
    let workspace = read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"));
    let mine = read(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
    let ws = table(&workspace, &["workspace", "lints"]);
    let own = table(&mine, &["lints"]);
    assert_eq!(table(own, &["clippy"]), table(ws, &["clippy"]), "[lints.clippy]");

    let mut rust_ws = table(ws, &["rust"]).clone();
    let mut rust_own = table(own, &["rust"]).clone();
    assert_eq!(
        rust_ws
            .remove("unsafe_code")
            .and_then(|v| v.as_str().map(str::to_owned))
            .as_deref(),
        Some("forbid")
    );
    assert_eq!(
        rust_own
            .remove("unsafe_code")
            .and_then(|v| v.as_str().map(str::to_owned))
            .as_deref(),
        Some("deny")
    );
    assert_eq!(rust_own, rust_ws, "[lints.rust] besides unsafe_code");
}
