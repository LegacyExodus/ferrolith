//! A-64: an extractor's version changes whenever its facts change
//! (`Extractor::version` in `fx-core`). A manifest names each extractor by id
//! and version, and the planned content cache keys facts by them, so two
//! behaviours under one version would be told apart by nothing.
//!
//! Each extractor reads every file under `probes/`, planned and read as a
//! scan reads them, at the scan's limits. Everything it gives is hashed: for
//! each file it accepts, the path, its facts (partial ones too) and its error.
//! The hash is pinned beside the version.

use fx_cli::{LIMITS, extractors};
use fx_core::{Digest256, FactSink};
use fx_intake::{Config, plan};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// `(extractor id, version, SHA-256 of its probe output)`, oldest first.
///
/// **Append only.** When a test here fails, bump the extractor's `version()`
/// and add the row the failure prints; never edit a row. Counting starts at
/// 2 (A-64): every manifest that says 1 predates this pin, and may hold any
/// earlier behaviour.
const PINS: &[(&str, u32, &str)] = &[
    (
        "config-apache",
        2,
        "97a6f636db1f08a318aa9f331434d7cd06ce0a89be19c4860857b93a9836e459",
    ),
    (
        "config-haproxy",
        2,
        "87476128cf5cb3974698e721b6190088997d42cc34f980fe3a016224bdcc0366",
    ),
    (
        "config-nginx",
        2,
        "ef0ca38ff8e27b982ee260a677af1d5b905e9c4fc6550588330a31b3f25d97b6",
    ),
    (
        "config-openssl",
        2,
        "99aafd6d2206fc46ebc2058f85f6eef56ed7b3addf49f796b0cebd16c16a91f5",
    ),
    (
        "deps-cargo",
        2,
        "3e3a5d3c20f3bed61571a6d4712dbbce048a4eec1b549a9a1d49bd64c2b26f72",
    ),
    (
        "deps-go",
        2,
        "c5b616696036ed3c1fc6c4164f57f301fccaecf7159ac951e31abf34f38e1167",
    ),
    (
        "deps-npm",
        2,
        "f960aa8185540179ecae425fe4f10c8615a3f306c15b27b2aff7c608039cf82f",
    ),
    (
        "deps-pipfile",
        2,
        "cb3ccfa8dfaa02aadccf3c3ffa40a10d8562838ca958dd99559831d6675c6d78",
    ),
    (
        "deps-poetry",
        2,
        "4c3524d16b2c9b511a3dcc6ae9fef12fd99f641d9f5c8f971b7ef8e66fdf37ce",
    ),
    (
        "deps-pylock",
        2,
        "927ec78c51c98ea23089849cc69ad8e84896020ccee52b23661d344b3c7509f4",
    ),
    (
        "deps-requirements",
        2,
        "3a997c284bfff05d41e8bb5af9db09ec1d85df49fe1a93c3a1d9d30f0b79a3c9",
    ),
    (
        "deps-uv",
        2,
        "891f530d42f531cfb6e9478a1d2b0838833bb1fdddc3ba5ddd9bb5430f358344",
    ),
    (
        "x509-cert",
        2,
        "2407495826792c4ac774e17097cfe7f7bcd0c1a7e131d6b7ef1c78bed9c88508",
    ),
    // B-07: schema 1.4 changes every record's `schema_version`.
    (
        "config-apache",
        3,
        "1a55bdcf39d97080061fdb7f2e79ae37dcd9bbf5dcc47254faf2afbbc8364895",
    ),
    (
        "config-haproxy",
        3,
        "fb9d0f576743f0cc270fe07ee875a272b7fbfafd837bf93d66a7e571b3ac2e56",
    ),
    (
        "config-nginx",
        3,
        "d58d0e8f20101569c04815a030d46928eef8494978b69cd1869bcf4cf615e792",
    ),
    (
        "deps-cargo",
        3,
        "8e04904faf430b8184505701e4ea8c7cab8974c0978ab8345026e8c864347b62",
    ),
    (
        "deps-go",
        3,
        "dd0d117b88b42456ae223b86ba090f63dc13ea7094bbe3008d2a3aad031747ba",
    ),
    (
        "deps-npm",
        3,
        "03629f1a030708536ade58ff557de5b39e48a8d7718a81d083b092a7db473be3",
    ),
    (
        "deps-pipfile",
        3,
        "8a6903f65951a55ab894322c9a3c5831c2c07257cc78b1b43f48a89ef00ef4fb",
    ),
    (
        "deps-poetry",
        3,
        "1a711c0b4251915167d78c51b7bc2f59132ab975593237e23f2c08022c6c238b",
    ),
    (
        "deps-pylock",
        3,
        "4ddda452044f53757a1283c23aa2fe5bae3c17373395311ad312b09a580f985a",
    ),
    (
        "deps-requirements",
        3,
        "f6626262d4d1f05a5bbad0ecfa1137e341248b7cf9f75f7c994a3dadd62bbef2",
    ),
    (
        "deps-uv",
        3,
        "866be5e8228c06739d4500162165dde26c085d30d9090ec12bd54505b3d22723",
    ),
    (
        "lang-js",
        2,
        "26f48078fff9c3d1c1a6613f29ba59efd8d26e9767f174616facb3c04f98f539",
    ),
    (
        "lang-js",
        3,
        "6156125fc289b66915a6bc362fc168354e7d7967863303be5c7ae3b8e22f37fe",
    ),
    (
        "x509-cert",
        3,
        "25a84414c5eecddd520b260f8222d610ef5d7cd5061afff8d2f92370e123b3e8",
    ),
    // B-01b: a certification request named `.der` is no longer read as a
    // broken certificate (`probes/keys/pos/csr-rsa-der`). The digest is v3's:
    // the probe that v3 listed `malformed` came with the change.
    (
        "x509-cert",
        4,
        "25a84414c5eecddd520b260f8222d610ef5d7cd5061afff8d2f92370e123b3e8",
    ),
    (
        "x509-key",
        2,
        "bd3940c92093b701b444f31ba8ee9e567229c0e0abbc4d442658855d188e75ec",
    ),
    (
        "x509-key",
        3,
        "4d05cc62b3c14bc55ddd8fe4b6570bfbc4fdc480402da10f3dfd68f927e2c67c",
    ),
    (
        "x509-key",
        4,
        "6f371b557457f9757d57491bb51f28b0ec60ce2d10ccc509ea9c5696f8641dcd",
    ),
    (
        "config-openssl",
        3,
        "bb12b084ee135d48c332e882880cd664e82c31b14834b664c7d95f59a17097ec",
    ),
    // B-01c: certificates inside PKCS #7 and CMS bundles.
    (
        "x509-cert",
        5,
        "2624d100b7e598a15075f7f64f8d474e68b343c87b6f9d5e1deff6b0d3b0c989",
    ),
    (
        "deps-pnpm",
        2,
        "12db65ea69b5d2efc14b684256a55dbda708d92c1e3812807d7a969fc5882bba",
    ),
    (
        "deps-pnpm",
        3,
        "b2ba11a8856d8a3db004cba6dfc3e534cfbb70f35e5f6e685edce90bc57cf6a1",
    ),
    (
        "deps-pnpm",
        4,
        "2e6e2143cbfcff149a3be19e1cbf94160f1a283e42a55549d85b0dec44a1151d",
    ),
    (
        "deps-yarn",
        2,
        "63dad5173793abc2959ab1e3f6c4d6633e39b93f4de84c5262b0401d051049f9",
    ),
    (
        "deps-yarn",
        3,
        "aef49a8110f7076a1164ab76bd7d563f889761c83fc264ad5b0360ddf306fd87",
    ),
    (
        "deps-yarn",
        4,
        "ae6ab537c726e05ae6040ad1173ac3b4b5b766be6d47e75422ac98266e1ee429",
    ),
    (
        "config-ssh",
        3,
        "51c6e6f66d455e791745cee54a150441cb2fa328f7416f0421deea0954889a10",
    ),
    (
        "config-strongswan",
        2,
        "b032009e12e290fd78dff2c02aee8adefcfccdd06a7021ed88e325c1e1c4cf67",
    ),
    (
        "x509-key",
        5,
        "48342ba28088894ed074d9715e619e51e9b938a1aecfba6c6efd2351cf209122",
    ),
    (
        "lang-java",
        2,
        "89b934bbe8612fd2ccd8fd7b8359e1e817c8a32af6ea56236b042711f043cead",
    ),
    // B-07c: Python.
    (
        "lang-python",
        2,
        "09aca65c08af9ac96af525a61d009014834aab99c705279f77275712e9535479",
    ),
    // B-07d: Go.
    (
        "lang-go",
        2,
        "d5a7b3878c5fbace1fd271d6c7df093fe6bcb94ff70343316c0552e44e3c07ac",
    ),
    // B-02f: schema 1.5 (RFC 10042 SSH hybrid algorithm ids) changes every record's `schema_version`.
    (
        "config-apache",
        4,
        "5ce2fb40610a838936b82c589a6ca6e860ed729b4e4ae6512dec2ffe3113e84c",
    ),
    (
        "config-haproxy",
        4,
        "8da68d9ef24d88015d30a15a8f36ed7df7104cf45850a0b70dc1cf16bce92dc1",
    ),
    (
        "config-nginx",
        4,
        "6052d6e8ab0b479dc616cb4d576d7b8aa1ddda3b1372209687a05ae128094e82",
    ),
    (
        "config-openssl",
        4,
        "76b1e4b1fad600c0ab402fb10360b34c1c19cc534ed34d90d531ac2bd703a619",
    ),
    (
        "config-ssh",
        4,
        "d3af64eb78f1a4ef64431dd80afedd0d5634009afc75190d47fcf75861e26038",
    ),
    (
        "config-strongswan",
        3,
        "2e740a0bca144f63294b8bceec77e10aab7fad6065beb5735d4e753eb034a33e",
    ),
    (
        "deps-cargo",
        4,
        "356401a2b2d81fe5e87472aac2bac66e255ba317d97d19975d3072d9d3192c0f",
    ),
    (
        "deps-go",
        4,
        "73353359e5f153e88966df73fd6b79b6c98c86ecdd585af9a3ffc0799a37a008",
    ),
    (
        "deps-npm",
        4,
        "c8e157710bea226dbadaad2a7d72f2aa7a7a5b7af14c3145ac987051990f4113",
    ),
    (
        "deps-pipfile",
        4,
        "1ab24c1fd164a938f0be5692f4d84653492092bf9970adb711136d5c7cfbae19",
    ),
    (
        "deps-pnpm",
        5,
        "c7c074466fc48d6a5183b1c09e1de8e2e250a17c8bc1a958fa08fec037ec4b40",
    ),
    (
        "deps-poetry",
        4,
        "0cc83c583e580624882b9ad566b3c6dd860cf632e5b106339de5c49362491910",
    ),
    (
        "deps-pylock",
        4,
        "e4c3646e14000a549eb3fede906d8a1f7d18b5186996211d1a758dc28ef1c12d",
    ),
    (
        "deps-requirements",
        4,
        "077444a6b11a1cfbcd1200e0988bdd9d0d25da60b0f9841e963302338eac5cd7",
    ),
    (
        "deps-uv",
        4,
        "b5bc586da56718884d4f82777fcaff630d6d6d78bb809f59574eb0c6e0a424db",
    ),
    (
        "deps-yarn",
        5,
        "46005b022f1f920bf37bcaca543663345858e195328d218704cedf84e201a9fe",
    ),
    (
        "lang-go",
        3,
        "c2f5806fd584de3bd264c066bfa2ba04718a3c9b5bd5bcaeb0c6563c57bc3b74",
    ),
    (
        "lang-java",
        3,
        "26a19cab03865c8f96957ae070e3dfe12bf47b0b5a359eec5aadb203ddfe1f68",
    ),
    (
        "lang-js",
        4,
        "7cca4ef2b1aefbf31f40bfc8fb87ea07189b7071c6af6e9cfe5bdd4c916f341d",
    ),
    (
        "lang-python",
        3,
        "a2e4b4b370d8814ccec00d6ab1461ad58c86a58e315ec2b47ccbf7a6c257218c",
    ),
    (
        "x509-cert",
        6,
        "3b4e811c741e61e8df09332fc103a51bf216bac8bf393863bb465c1ee91a9db1",
    ),
    (
        "x509-key",
        6,
        "07731b3a35c88ee3233270fc0fb6fa2dc10ab64457173d56dd41a1e783a225a2",
    ),
];

/// What `extractor` gives over the probes, and how many files it accepted.
fn output(x: &dyn fx_core::Extractor, jobs: &[fx_intake::FileJob]) -> (String, usize) {
    let mut out = String::new();
    let mut accepted = 0;
    for job in jobs {
        let input = job.input();
        if !x.accepts(&input) {
            continue;
        }
        accepted += 1;
        let _ = writeln!(out, "file\t{}", job.path().as_str());
        let mut sink = FactSink::new(&input);
        let result = x.extract(&mut sink, &LIMITS);
        match sink.finish() {
            Ok(facts) => {
                for f in facts {
                    let _ = writeln!(out, "{}", serde_json::to_string(&f).expect("a fact serializes"));
                }
            }
            Err(e) => {
                let _ = writeln!(out, "contract\t{e}");
            }
        }
        if let Err(e) = result {
            let _ = writeln!(out, "error\t{e}");
        }
    }
    (out, accepted)
}

/// Every extractor's `(version, digest)`, by id.
fn current() -> BTreeMap<String, (u32, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probes");
    let p = plan(&root, &Config::default()).expect("probes/ plans");
    assert!(p.skipped().is_empty(), "a probe was skipped: {:?}", p.skipped());
    let jobs: Vec<_> = p
        .jobs()
        .map(|j| j.unwrap_or_else(|s| panic!("a probe could not be read: {s:?}")))
        .collect();
    assert!(jobs.len() >= 100, "only {} probe files", jobs.len());
    extractors()
        .into_iter()
        .map(|x| {
            let (out, accepted) = output(x, &jobs);
            let id = x.id().as_str().to_owned();
            assert!(accepted > 0, "{id} accepts no probe, so its pin would prove nothing");
            (id, (x.version(), Digest256::of(out.as_bytes()).to_hex()))
        })
        .collect()
}

/// The newest row of each id, after checking the history's shape.
fn newest(pins: &[(&str, u32, &str)]) -> Result<BTreeMap<String, (u32, String)>, String> {
    let mut last: BTreeMap<String, (u32, String)> = BTreeMap::new();
    for &(id, version, digest) in pins {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(format!("{id} {version}: {digest:?} is not a lowercase SHA-256"));
        }
        if let Some((before, _)) = last.get(id)
            && version <= *before
        {
            return Err(format!("{id}: version {version} follows {before}; versions only grow"));
        }
        if version < 2 {
            return Err(format!("{id}: counting starts at 2"));
        }
        last.insert(id.to_owned(), (version, digest.to_owned()));
    }
    Ok(last)
}

/// The rows to append, or why the pins disagree with this build.
fn compare(pinned: &BTreeMap<String, (u32, String)>, now: &BTreeMap<String, (u32, String)>) -> Vec<String> {
    let mut problems = Vec::new();
    for (id, (version, digest)) in now {
        match pinned.get(id) {
            None => problems.push(format!("{id} is not pinned; append (\"{id}\", {version}, \"{digest}\")")),
            Some((v, d)) if v == version && d == digest => {}
            Some((v, _)) if v == version => problems.push(format!(
                "{id}'s facts changed under version {v}: bump its version() to {} and append (\"{id}\", {}, \"{digest}\")",
                v + 1,
                v + 1
            )),
            Some((v, _)) if version < v => {
                problems.push(format!("{id}'s version went back from {v} to {version}"));
            }
            Some(_) => problems.push(format!("{id} is at version {version}; append (\"{id}\", {version}, \"{digest}\")")),
        }
    }
    for id in pinned.keys().filter(|id| !now.contains_key(*id)) {
        problems.push(format!("{id} is pinned but this build has no such extractor"));
    }
    problems
}

#[test]
fn a64_each_extractor_version_pins_its_probe_facts() {
    let pinned = newest(PINS).unwrap_or_else(|e| panic!("PINS: {e}"));
    let problems = compare(&pinned, &current());
    assert!(problems.is_empty(), "extractor pins:\n  {}", problems.join("\n  "));
}

#[test]
fn a64_the_pin_refuses_each_kind_of_drift() {
    let row = |v: u32, d: &str| (v, d.to_owned());
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let pinned = BTreeMap::from([("x".to_owned(), row(2, &a))]);
    let now = |v, d: &str| BTreeMap::from([("x".to_owned(), row(v, d))]);
    assert!(compare(&pinned, &now(2, &a)).is_empty());
    assert!(compare(&pinned, &now(2, &b))[0].contains("bump its version() to 3"));
    assert!(compare(&pinned, &now(3, &b))[0].contains("append (\"x\", 3,"));
    assert!(compare(&pinned, &now(3, &a))[0].contains("append (\"x\", 3,"));
    assert!(compare(&pinned, &now(1, &a))[0].contains("went back"));
    assert!(compare(&pinned, &BTreeMap::new())[0].contains("no such extractor"));
    assert!(compare(&BTreeMap::new(), &now(2, &a))[0].contains("is not pinned"));
    assert!(newest(&[("x", 2, &a), ("x", 2, &b)]).is_err(), "a repeated version");
    assert!(newest(&[("x", 3, &a), ("x", 2, &b)]).is_err(), "a version going back");
    assert!(newest(&[("x", 1, &a)]).is_err(), "version 1");
    assert!(newest(&[("x", 2, "A")]).is_err(), "not a digest");
    assert!(newest(&[("x", 2, &a.to_uppercase())]).is_err(), "uppercase");
    let history = newest(&[("x", 2, &a), ("x", 3, &b)]).expect("a valid history");
    assert_eq!(history["x"], row(3, &b), "the newest row decides");
}
