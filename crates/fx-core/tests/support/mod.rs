//! Test data built from a seed, so property tests can shrink and reproduce.
#![expect(dead_code, reason = "each test binary uses a different part of the support code")]

pub mod validator;

use fx_core::*;
use std::collections::BTreeMap;

/// splitmix64: small, fast and fully deterministic.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            usize::try_from(self.next() % n as u64).expect("a remainder below n fits in usize")
        }
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

pub const LINES: &[&str] = &[
    "const s = crypto.createSign('RSA-SHA256');",
    "ssl_ecdh_curve X25519MLKEM768:X25519;",
    "",
    "  # café 名前",
    "KexAlgorithms mlkem768x25519-sha256",
    "\tcurve = \"P-256\"",
    "\r lone CR stays",
];
pub const PATHS: &[&str] = &[
    "src/auth/jwt.ts",
    "deploy/nginx.conf",
    "certs/caf\u{e9}.pem",
    "a/..b/c..",
    "名前/key.pem",
];
pub const ALGS: &[&str] = &["rsa", "ecdsa", "ml-kem-768", "x25519mlkem768", "sha-1"];
pub const PROVIDERS: &[&str] = &["node:crypto", "openssl", "npm:@peculiar/x509", "nginx"];
pub const PARAMS: &[&str] = &["key-bits", "curve", "position"];
pub const PARAM_TEXT: &[&str] = &["p-256", "2031-01-01", "SHA256withRSA"];
pub const SYMBOLS: &[&str] = &["createSign", "ssl_ecdh_curve", "名前"];
pub const PACKAGES: &[&str] = &["@peculiar/x509", "jsonwebtoken", "Django"];
pub const VERSIONS: &[&str] = &["1.4.0-beta.2", "9.0.2", "v0.0.0-20240101"];
pub const STEPS: &[&str] = &["js.import.node-crypto", "config.nginx.directive", "x509.spki"];
pub const RULES: &[&str] = &["cnsa2.kex", "ir8547.sig-dates", "nsa.inventory"];
pub const CLAUSES: &[&str] = &["cnsa-2.0/kex", "ir-8547/sig", "nsa-pp-26-4956/action-1"];
pub const PROFILES: &[&str] = &["cnsa-2.0", "ir-8547"];
pub const DATES: &[&str] = &["2025-01-01", "2030-12-31", "2035-01-01"];
pub const TIMES: &[&str] = &[
    "2024-02-29T00:00:00Z",
    "2030-12-31T23:59:59Z",
    "2049-12-31T23:59:59Z",
    "2016-12-31T23:59:60Z",
];

pub fn text(rng: &mut Rng, lines: usize, crlf: bool) -> Vec<u8> {
    let eol = if crlf { "\r\n" } else { "\n" };
    let mut s = String::new();
    for _ in 0..lines {
        s.push_str(rng.pick(LINES));
        s.push_str(eol);
    }
    s.into_bytes()
}

pub fn known_confidence(rng: &mut Rng) -> Confidence {
    *rng.pick(&[
        Confidence::Proven,
        Confidence::Inferred,
        Confidence::Candidate,
        Confidence::Observed,
    ])
}

pub fn any_confidence(rng: &mut Rng) -> Confidence {
    if rng.chance(5) {
        Confidence::Unresolved {
            reason: *rng.pick(UnresolvedReason::ALL),
        }
    } else {
        known_confidence(rng)
    }
}

pub fn resolved<T>(rng: &mut Rng, make: impl FnOnce(&mut Rng) -> T) -> Resolved<T> {
    if rng.chance(4) {
        Resolved::unknown(*rng.pick(UnresolvedReason::ALL))
    } else {
        let value = make(rng);
        let via = *rng.pick(Via::ALL);
        let confidence = known_confidence(rng);
        Resolved::known(value, via, confidence).expect("a known value with a known confidence")
    }
}

pub fn payload(rng: &mut Rng) -> Payload {
    if rng.chance(5) {
        return Payload::ProtocolSetting(protocol_setting(rng));
    }
    if rng.chance(5) {
        return Payload::Certificate(Certificate {
            sha256: Digest256::of(&rng.next().to_be_bytes()),
            format: *rng.pick(CertFormat::ALL),
            not_before: Timestamp::new(*rng.pick(TIMES)).expect("time"),
            not_after: Timestamp::new(*rng.pick(TIMES)).expect("time"),
            basic_constraints: if rng.chance(3) {
                None
            } else {
                Some(BasicConstraints {
                    ca: rng.chance(2),
                    path_len: rng.chance(2).then(|| u32::try_from(rng.next() % 4).unwrap_or(0)),
                })
            },
            self_issued: rng.chance(2),
            mtc_proof: rng.chance(4),
            mtc_authority: rng.chance(4),
            version: (!rng.chance(4)).then(|| *rng.pick(&[1u8, 2, 3])),
            self_signed: (!rng.chance(4)).then(|| rng.chance(2)),
        });
    }
    if rng.chance(4) {
        return Payload::Dependency(Dependency {
            ecosystem: *rng.pick(Ecosystem::ALL),
            name: PackageName::new(*rng.pick(PACKAGES)).expect("name"),
            version: PackageVersion::new(*rng.pick(VERSIONS)).expect("version"),
        });
    }
    let mut params = BTreeMap::new();
    for _ in 0..rng.below(3) {
        let name = ParamName::new(*rng.pick(PARAMS)).expect("param");
        let value = resolved(rng, |r| {
            if r.chance(2) {
                ParamValue::Int(r.next() % 8193)
            } else {
                ParamValue::Text(ParamText::new(*r.pick(PARAM_TEXT)).expect("text"))
            }
        });
        params.insert(name, value);
    }
    // The role is one the algorithm can play (ADR-0008).
    let algorithm = resolved(rng, |r| AlgorithmId::new(*r.pick(ALGS)).expect("alg"));
    let roles = algorithm.value.as_ref().map_or(Role::ALL, |a| a.info().roles);
    Payload::CryptoUse(CryptoUse {
        algorithm,
        role: resolved(rng, |r| *r.pick(roles)),
        params,
        provider: resolved(rng, |r| ProviderId::new(*r.pick(PROVIDERS)).expect("provider")),
        symbol: if rng.chance(2) {
            Some(Symbol::new(*rng.pick(SYMBOLS)).expect("symbol"))
        } else {
            None
        },
    })
}

pub fn range(rng: &mut Rng, len: usize) -> ByteRange {
    let start = rng.below(len + 1);
    let end = start + rng.below(len - start + 1);
    ByteRange::new(start as u64, end as u64).expect("ordered")
}

pub fn draft(rng: &mut Rng, len: usize) -> FactDraft {
    let steps = rng.below(3);
    let derivation = (0..steps)
        .map(|_| DraftStep {
            step: StepId::new(*rng.pick(STEPS)).expect("step"),
            range: if rng.chance(2) { Some(range(rng, len)) } else { None },
        })
        .collect();
    FactDraft {
        range: range(rng, len),
        payload: payload(rng),
        context: resolved(rng, |r| *r.pick(UsageContext::ALL)),
        confidence: any_confidence(rng),
        derivation,
    }
}

/// A file and drafts over it. The same seed gives the same lines whatever the
/// line ending, and the drafts are built against the LF view.
pub struct Sample {
    pub path: RelPath,
    pub lf: Vec<u8>,
    pub crlf: Vec<u8>,
    pub drafts: Vec<FactDraft>,
}

pub fn sample(seed: u64, lines: usize, drafts: usize) -> Sample {
    let mut rng = Rng::new(seed);
    let path = RelPath::new(rng.pick(PATHS)).expect("path");
    let text_seed = rng.next();
    let lf = text(&mut Rng::new(text_seed), lines, false);
    let crlf = text(&mut Rng::new(text_seed), lines, true);
    let drafts = (0..drafts).map(|_| draft(&mut rng, lf.len())).collect();
    Sample { path, lf, crlf, drafts }
}

/// Runs a sink over `raw` and returns the facts as NDJSON bytes, or the error.
pub fn run(path: &RelPath, raw: &[u8], binary: bool, drafts: Vec<FactDraft>) -> Result<Vec<Fact>, String> {
    let input = if binary {
        FileInput::binary(path, PathClass::Prod, raw)
    } else {
        FileInput::text(path, PathClass::Prod, raw)
    };
    let mut sink = FactSink::new(&input);
    for d in drafts {
        sink.push(d).map_err(|e| e.to_string())?;
    }
    sink.finish().map_err(|e| e.to_string())
}

pub fn ndjson(facts: &[Fact]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in facts {
        out.extend(serde_json::to_vec(f).expect("serializes"));
        out.push(b'\n');
    }
    out
}

pub fn finding(rng: &mut Rng, facts: &[Fact]) -> Finding {
    let primary = rng.pick(facts).clone();
    let picks = 1 + rng.below(3);
    let fact_ids = (0..picks).map(|_| rng.pick(facts).id).collect();
    let reqs = 1 + rng.below(2);
    let requirement = (0..reqs)
        .map(|_| ClauseId::new(*rng.pick(CLAUSES)).expect("clause"))
        .collect();
    let mut severity_by_profile = BTreeMap::new();
    for _ in 0..1 + rng.below(2) {
        severity_by_profile.insert(
            ProfileId::new(*rng.pick(PROFILES)).expect("profile"),
            *rng.pick(Severity::ALL),
        );
    }
    let route = match rng.below(5) {
        0 => Route::NetworkPolicy,
        1 => Route::SourceChange,
        2 => Route::ProviderUpdate,
        3 => Route::HardwareRefresh,
        _ => Route::Unknown {
            reason: *rng.pick(UnresolvedReason::ALL),
        },
    };
    let derivation = vec![
        Step {
            step: StepId::new(*rng.pick(STEPS)).expect("step"),
            file: Some(primary.file.clone()),
            span: Some(primary.span.clone()),
            fact: Some(primary.id),
        },
        Step {
            step: StepId::new("rule.verdict").expect("step"),
            file: None,
            span: None,
            fact: None,
        },
    ];
    Finding::from_draft(FindingDraft {
        rule: RuleId::new(*rng.pick(RULES)).expect("rule"),
        requirement,
        file: primary.file.clone(),
        span: primary.span.clone(),
        path_class: primary.path_class,
        evidence: Evidence {
            facts: fact_ids,
            derivation,
        },
        confidence: any_confidence(rng),
        compliance: *rng.pick(Compliance::ALL),
        route,
        severity_by_profile,
        score_permille: (rng.next() % 1001) as u32,
    })
    .expect("a valid finding")
}

fn sorted_subset<T: Clone + Ord>(rng: &mut Rng, all: &[T], at_least_one: bool) -> Vec<T> {
    let mut v: Vec<T> = all.iter().filter(|_| rng.chance(2)).cloned().collect();
    if v.is_empty() && at_least_one {
        v.push(rng.pick(all).clone());
    }
    v.sort();
    v.dedup();
    v
}

pub fn pack_record(rng: &mut Rng) -> PackRecord {
    let algs: Vec<AlgorithmId> = ALGS.iter().map(|a| AlgorithmId::new(*a).expect("alg")).collect();
    let rules: Vec<RuleId> = RULES.iter().map(|a| RuleId::new(*a).expect("rule")).collect();
    let profiles: Vec<ProfileId> = PROFILES.iter().map(|a| ProfileId::new(*a).expect("profile")).collect();
    let milestones: Vec<Milestone> = DATES
        .iter()
        .flat_map(|d| {
            Effect::ALL.iter().map(move |e| Milestone {
                date: Date::new(*d).expect("date"),
                effect: *e,
            })
        })
        .collect();
    let text = |s: &str| Text::new(s).expect("text");
    let algorithms = sorted_subset(rng, &algs, false);
    // A key-size bound needs algorithms to bound.
    let bound = if algorithms.is_empty() { 0 } else { rng.below(4) };
    PackRecord {
        schema_version: SchemaVersion,
        id: ClauseId::new(*rng.pick(CLAUSES)).expect("clause"),
        source: SourceRef {
            document: text("Example document"),
            version: text("Draft 1"),
            section: text("Table 2"),
        },
        summary: text("An example clause used only by the schema tests."),
        applies_to: AppliesTo {
            algorithms,
            roles: sorted_subset(rng, Role::ALL, false),
            contexts: sorted_subset(rng, UsageContext::ALL, false),
            key_bits: match bound {
                0 => None,
                1 => Some(BitsRange {
                    min: Some(2048),
                    max: None,
                }),
                2 => Some(BitsRange {
                    min: None,
                    max: Some(3071),
                }),
                _ => Some(BitsRange {
                    min: Some(2048),
                    max: Some(4096),
                }),
            },
        },
        dates: sorted_subset(rng, &milestones, false),
        tests: sorted_subset(rng, &rules, false),
        profiles: sorted_subset(rng, &profiles, true),
        reviewed_by: if rng.chance(2) {
            Some(Reviewer {
                name: text("A. Reviewer"),
                date: Date::new("2026-12-03").expect("date"),
            })
        } else {
            None
        },
        pack_version: PackVersion::new("0.1.0").expect("version"),
    }
}

pub const FIXED_TEXT: &[u8] = b"import crypto from 'node:crypto';\nconst s = crypto.createSign('RSA-SHA256');\n";

/// One hand-built fact, for golden ids and strictness tests.
pub fn fixed_fact() -> Fact {
    let path = RelPath::new("src/auth/jwt.ts").expect("path");
    let text = std::str::from_utf8(FIXED_TEXT).expect("utf-8");
    let call = "crypto.createSign('RSA-SHA256')";
    let at = text.find(call).expect("call") as u64;
    let import_end = text.find('\n').expect("line") as u64;
    fn known<T>(value: T, via: Via) -> Resolved<T> {
        Resolved::known(value, via, Confidence::Proven).expect("known")
    }
    let mut params = BTreeMap::new();
    params.insert(
        ParamName::new("key-bits").expect("name"),
        Resolved::known(ParamValue::Int(3072), Via::Constant, Confidence::Inferred).expect("known"),
    );
    params.insert(
        ParamName::new("padding").expect("name"),
        Resolved::known(
            ParamValue::Text(ParamText::new("pkcs1").expect("text")),
            Via::Literal,
            Confidence::Proven,
        )
        .expect("known"),
    );
    let draft = FactDraft {
        range: ByteRange::new(at, at + call.len() as u64).expect("range"),
        payload: Payload::CryptoUse(CryptoUse {
            algorithm: known(AlgorithmId::new("rsa").expect("alg"), Via::Literal),
            role: known(Role::DigitalSignature, Via::Literal),
            params,
            provider: known(ProviderId::new("node:crypto").expect("provider"), Via::Import),
            symbol: Some(Symbol::new("createSign").expect("symbol")),
        }),
        context: Resolved::unknown(UnresolvedReason::NoContextSignal),
        confidence: Confidence::Proven,
        derivation: vec![DraftStep {
            step: StepId::new("js.import.node-crypto").expect("step"),
            range: Some(ByteRange::new(0, import_end).expect("range")),
        }],
    };
    let mut facts = run(&path, FIXED_TEXT, false, vec![draft]).expect("one fact");
    facts.pop().expect("one fact")
}

pub const FIXED_CERT_TEXT: &[u8] = b"# root\n-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n";

/// A valid protocol setting: the versions belong to the protocol, and the
/// setting decides which list is filled (Q-E30).
pub fn protocol_setting(rng: &mut Rng) -> ProtocolSetting {
    let protocol = *rng.pick(&[UsageContext::Tls, UsageContext::Ipsec]);
    let own: Vec<ProtocolVersion> = ProtocolVersion::ALL
        .iter()
        .copied()
        .filter(|v| v.protocol() == protocol)
        .collect();
    let setting = *rng.pick(Setting::ALL);
    let (versions, items) = match setting {
        Setting::Versions | Setting::DisabledVersions => {
            ((0..=rng.below(3)).map(|_| *rng.pick(&own)).collect(), vec![])
        }
        Setting::MinVersion | Setting::MaxVersion => (vec![*rng.pick(&own)], vec![]),
        Setting::CipherSelector => (
            vec![],
            (0..=rng.below(3))
                .map(|_| ParamText::new(*rng.pick(SELECTOR_TOKENS)).expect("token"))
                .collect(),
        ),
    };
    ProtocolSetting {
        protocol,
        setting,
        versions,
        items,
        symbol: Symbol::new(*rng.pick(&["ssl_protocols", "MinProtocol", "SSLCipherSuite", "version"])).expect("symbol"),
    }
}

pub const SELECTOR_TOKENS: &[&str] = &["HIGH", "!aNULL", "!MD5", "DEFAULT@SECLEVEL=2", "ECDHE+AESGCM", "-3DES"];

pub const FIXED_CONF_TEXT: &[u8] = b"server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n";

/// One hand-built protocol-setting fact (Q-E30), for golden ids and strictness tests.
pub fn fixed_protocol_setting_fact() -> Fact {
    let path = RelPath::new("deploy/nginx.conf").expect("path");
    let text = std::str::from_utf8(FIXED_CONF_TEXT).expect("utf-8");
    let directive = "ssl_protocols TLSv1 TLSv1.2;";
    let start = text.find(directive).expect("directive") as u64;
    let range = ByteRange::new(start, start + directive.len() as u64).expect("range");
    let draft = FactDraft {
        range,
        payload: Payload::ProtocolSetting(ProtocolSetting {
            protocol: UsageContext::Tls,
            setting: Setting::Versions,
            versions: vec![ProtocolVersion::Tls10, ProtocolVersion::Tls12],
            items: vec![],
            symbol: Symbol::new("ssl_protocols").expect("symbol"),
        }),
        context: Resolved::known(UsageContext::Tls, Via::Config, Confidence::Proven).expect("known"),
        confidence: Confidence::Proven,
        derivation: vec![DraftStep {
            step: StepId::new("config.nginx.directive").expect("step"),
            range: Some(range),
        }],
    };
    let mut facts = run(&path, FIXED_CONF_TEXT, false, vec![draft]).expect("one fact");
    facts.pop().expect("one fact")
}

/// One hand-built certificate fact (Q-E8), for golden ids and strictness tests.
pub fn fixed_certificate_fact() -> Fact {
    let path = RelPath::new("certs/root.pem").expect("path");
    let text = std::str::from_utf8(FIXED_CERT_TEXT).expect("utf-8");
    let start = text.find("-----BEGIN").expect("begin") as u64;
    let last = "-----END CERTIFICATE-----";
    let end = (text.find(last).expect("end") + last.len()) as u64;
    let draft = FactDraft {
        range: ByteRange::new(start, end).expect("range"),
        payload: Payload::Certificate(Certificate {
            sha256: Digest256::of(b"ferrolith/golden-certificate"),
            format: CertFormat::Pem,
            not_before: Timestamp::new("2024-02-29T00:00:00Z").expect("time"),
            not_after: Timestamp::new("2049-12-31T23:59:59Z").expect("time"),
            basic_constraints: Some(BasicConstraints {
                ca: true,
                path_len: Some(1),
            }),
            self_issued: true,
            // The two MTC flags differ, so a golden id pins which field is
            // which (a swap survived mutation while both were false).
            mtc_proof: false,
            mtc_authority: true,
            // A 1.1 record: the 1.2 fields are absent, so its golden id is
            // the one 1.1 pinned (ADR-0007 §2).
            version: None,
            self_signed: None,
        }),
        context: Resolved::known(UsageContext::X509Pki, Via::Structure, Confidence::Proven).expect("known"),
        confidence: Confidence::Proven,
        derivation: vec![DraftStep {
            step: StepId::new("x509.certificate").expect("step"),
            range: Some(ByteRange::new(start, end).expect("range")),
        }],
    };
    let mut facts = run(&path, FIXED_CERT_TEXT, false, vec![draft]).expect("one fact");
    facts.pop().expect("one fact")
}

/// One hand-built schema 1.2 certificate fact: a version 1 root, which has no
/// extensions, so no basic constraints (audit GA-14). For golden ids.
pub fn fixed_v1_root_fact() -> Fact {
    let mut fact = fixed_certificate_fact();
    let Payload::Certificate(c) = &mut fact.payload else {
        panic!("a certificate")
    };
    c.basic_constraints = None;
    c.mtc_authority = false;
    c.version = Some(1);
    c.self_signed = Some(true);
    fact.id = Fact::compute_id(&fact.file, &fact.span.digest, fact.occurrence, &fact.payload);
    fact
}

/// One hand-built finding over [`fixed_fact`].
pub fn fixed_finding() -> Finding {
    let fact = fixed_fact();
    let mut severity_by_profile = BTreeMap::new();
    severity_by_profile.insert(ProfileId::new("cnsa-2.0").expect("profile"), Severity::High);
    Finding::from_draft(FindingDraft {
        rule: RuleId::new("cnsa2.signature.ml-dsa").expect("rule"),
        requirement: vec![ClauseId::new("cnsa-2.0/signatures").expect("clause")],
        file: fact.file.clone(),
        span: fact.span.clone(),
        path_class: fact.path_class,
        evidence: Evidence {
            facts: vec![fact.id],
            derivation: vec![Step {
                step: StepId::new("rule.algorithm-not-allowed").expect("step"),
                file: Some(fact.file.clone()),
                span: Some(fact.span.clone()),
                fact: Some(fact.id),
            }],
        },
        confidence: Confidence::Proven,
        compliance: Compliance::NonCompliant,
        route: Route::SourceChange,
        severity_by_profile,
        score_permille: 870,
    })
    .expect("valid")
}

/// A `findings.json` holding `fixed_finding` (ADR-0010).
pub fn fixed_document() -> FindingsDocument {
    let finding = fixed_finding();
    let mut counts = DocumentCounts {
        facts: 3,
        rules: BTreeMap::from([(
            finding.rule.clone(),
            RuleCounts {
                judged: 2,
                ..RuleCounts::default()
            },
        )]),
        unsure: Unsure {
            unknown_key_size: 1,
            ..Unsure::default()
        },
        not_judged: NotJudged {
            unresolved_algorithms: 1,
            ..NotJudged::default()
        },
        waiting: BTreeMap::from([(
            RuleId::new("sup-pqc-unknown").expect("rule"),
            Text::new("B-05").expect("text"),
        )]),
    };
    counts.tally(std::slice::from_ref(&finding)).expect("tally");
    let head = DocumentHead {
        as_of: Date::new("2026-12-12").expect("date"),
        packs: vec![PackRef {
            id: PackId::new("nsa-pp-26-4956").expect("pack"),
            version: PackVersion::new("0.2.0").expect("version"),
            sha256: Digest256::of(b"pack"),
            reviewed: false,
        }],
        counts,
    };
    FindingsDocument::new(head, vec![finding]).expect("valid")
}
