# fx-config

The TLS settings of server configurations, read from the file's bytes alone: no server is run, no include is followed (ADR-0004, R11). QUEUE B-02a. Track B.

| Extractor | Files | Reads |
|---|---|---|
| `config-nginx` | `*.conf`, `nginx.conf*` with an nginx TLS directive written as a statement (comments ignored) | `ssl_ecdh_curve`, `ssl_protocols`, `ssl_ciphers`, `ssl_conf_command`, and their `proxy_`, `grpc_`, `uwsgi_` forms |
| `config-apache` | `*.conf`, `*.conf.in`, `.htaccess` with a `mod_ssl` directive (not `key = value`) | `SSLProtocol`, `SSLCipherSuite [TLSv1.3\|SSL]`, `SSLOpenSSLConfCmd`, and the `SSLProxy…` forms |
| `config-haproxy` | `*.cfg`, `haproxy.cfg*` with a TLS keyword or option | `ssl-default-{bind,server}-{curves,ciphersuites,ciphers,options}`; `bind`, `server`, `default-server`, `server-template` options `curves`, `ecdhe`, `ciphersuites`, `ciphers`, `ssl-min-ver`, `ssl-max-ver`, `no-X`, `force-X` |

All three extractors strip a leading UTF-8 BOM without shifting byte offsets. No two extractors accept one file: nginx writes `ssl_…` (and ignores `;` inside `#` comments), `mod_ssl` writes `SSL…` (letters only, refusing `key = value` files such as stunnel `neg/stunnel-conf`), and HAProxy uses `.cfg` files. A PostgreSQL `ssl_ciphers = '…'` line is not an nginx statement and is not read (`neg/postgresql-conf`).

## What each TLS directive becomes

Every TLS directive ends in exactly one of three places, so none is silent (R2):

| Kind | When | Fields |
|---|---|---|
| `crypto-use`, confidence `proven` | a group or curve (`X25519MLKEM768`), a TLS 1.3 suite | registry id, or the generic `ecdh` for an EC group the registry does not name (P-192, P-224, the binary curves: A-50, flagged by `a1-flag-curves`); role key-establishment, or the suite's cipher (symmetric-encryption, `mode` when encrypted; `null-cipher` with no `mode` for RFC 9150 integrity-only suites: A-61) and key-schedule hash (hash); `position` in the list (X20: the first is preferred, the rest only advertised); `tuple` for OpenSSL group tuples; `name` as written; `key-bits` when the name fixes a size the id does not (`ffdhe2048` to `ffdhe8192`, RFC 7919 Appendix A) |
| `crypto-use`, role `key-establishment` known, algorithm unresolved | a member of a group list that cannot be named: `DEFAULT`, nginx's `auto`, a variable (`config-indirection`), a group with no id at all (`curveSM2`, `MLKEM512X25519`, an unknown name: `unsupported-syntax`) | `position` (unresolved from `DEFAULT` on, and for `auto` or a variable); `tuple`; `name`. ADR-0009 §3 reads such a member as making the list open |
| `protocol-setting`, confidence `proven` (Q-E30) | versions, a version bound, a version turned off, a cipher string | `versions`, `disabled-versions` (relative to the build's default), `min-version`, `max-version`, `cipher-selector` with its tokens in order |
| `crypto-use` with an unresolved algorithm and role (Q-E31) | a variable in another directive (`config-indirection`); a suite with no registry id, an unknown directive, keyword or command, DH parameters, signature algorithms, SRP, providers, the security level, a form whose meaning depends on the build, an empty group or suite list, a group list left empty by `-` (`unsupported-syntax`); a list OpenSSL refuses (`parse-error`) | the directive as `symbol`; `name` when there is one |

The rest are named in each module's `NOT_ALGORITHMS`: directives that name files, switches, caches and timeouts.

**Group lists** are read as OpenSSL reads them:
- the grammar: `:` between groups, `/` between tuples, the `*`, `?` and `-` prefixes, and `DEFAULT`, after which positions are unresolved;
- names match without case, and by group: `P-256`, `prime256v1` and `secp256r1` are one group;
- a repeated group adds nothing: its first place counts;
- `-` removes the group under any of its names; named again later, it counts at its later place;
- spaces around names are trimmed;
- OpenSSL refuses a list with an empty name, a bare or repeated prefix, `-` or `?` before `DEFAULT`, or a name over 63 bytes.

**TLS 1.3 suite lists:** names are trimmed and match without case, and a repeat adds nothing. An empty list turns TLS 1.3 suites off. OpenSSL refuses a list of separators only.

**Versions:**
- nginx `ssl_protocols`, and Apache `SSLProtocol` as a plain list, give the enabled set.
- Apache `SSLProtocol -all` clears every version regardless of the OpenSSL build, so `+X`/`-X` edits after the last `-all` give `versions`. `-X` entries alone or after `all`/`+all` give `disabled-versions`, since `all` itself depends on the OpenSSL build. Any other mix (`all +TLSv1.3`, an empty set, or `${…}`) is listed.
- OpenSSL's `Protocol` command (`SSL_CONF_cmd(3)`): after the last `-ALL` (with no later `ALL`/`+ALL`), `+X`, bare `X` and `-X` edits give `versions`; otherwise `-X` alone or after `ALL`/`+ALL` gives `disabled-versions`. Enabling alone has no effect and is listed.
- HAProxy `no-X` gives `disabled-versions`, and `force-X` gives `versions` with X alone.

## Sources (read 2026-12-04; list reading and directives 2026-12-11)

- nginx: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>.
- Apache httpd 2.4: <https://httpd.apache.org/docs/2.4/mod/mod_ssl.html> and <https://httpd.apache.org/docs/2.4/configuring.html> (line continuations join directly; `\\` and `\<quote>` escapes in quoted arguments).
- HAProxy at `4a39848` (corpus `github-haproxy-haproxy`):
  - `doc/configuration.txt` §2.2, §3.1, §5.1, §5.2;
  - `src/tools.c:5925-6009` (`parse_line`): double-quote `\` escapes vs literal single quotes;
  - `src/cfgparse-listen.c:2572-2652, 3085` and `src/server.c:4426-4483`: `bind`, `server`, `default-server`, `server-template` positional arguments, plus `bind_kw_list` (8 `.c` files) and `srv_kw_list` (7 `.c` files) for non-TLS 1-argument option skips.
- OpenSSL at `fc9cc24` (corpus):
  - `providers/common/capabilities.c`: group names, and which groups are `EC` (every one has an id, tested);
  - `ssl/t1_lib.c:749-750` and `ssl/s3_lib.c:4746`: group and suite names matched without case;
  - `ssl/t1_lib.c` (`gid_cb`, `tls1_set_groups_list`): repeats, removal by group and the syntax errors of a group list;
  - `crypto/conf/conf_mod.c` (`CONF_parse_list`): spaces trimmed around each element, and empty elements passed on;
  - `ssl/ssl_ciph.c` (`ciphersuite_cb`, `set_ciphersuites`): suite repeats and the empty list;
  - `ssl/ssl_conf.c:163-191, 281-298, 950`: `cmd_Protocol` (`+`/`-` prefixes and `ALL`), and configuration commands matched without case in file mode;
  - `doc/man3/SSL_CONF_cmd.pod`: `Protocol`, `MinProtocol`, `MaxProtocol`;
  - `doc/man1/openssl-ciphers.pod.in`: cipher-string separators;
  - `doc/man3/SSL_CTX_set1_curves.pod`: the group-list grammar.
- TLS 1.3 suites: RFC 8446 Appendix B.4 (five AEAD suites); RFC 9150 §3 and OpenSSL `ssl/s3_lib.c:137-174` / `include/openssl/tls1.h:646-647, 730-731` at `fc9cc24` (`TLS_SHA256_SHA256`, `TLS_SHA384_SHA384`: `SSL_eNULL` + `SSL_SHA256`/`SSL_SHA384`).

Copies of the nginx and Apache pages are in `ferrolith-workbench/evidence/2026-12-04-b02a/sources/`.

## Budgets and broken input (R12)

`max_bytes` before parsing; `max_depth` nginx blocks and Apache sections (HAProxy is flat); `max_nodes` statements or lines, each costing one node per value it carries (a list, one per element), so a list of 12,000 groups costs 12,000 nodes. A group list is read in n log n time: the test reads 1.2 MiB (180,001 names) in 0.25 s (debug build, local; bound 5 s), and a quadratic reader in its place did not finish in 240 seconds. No reader recurses: 200,000 nested nginx blocks are a depth error, not a stack overflow. An unclosed quote, block or section, or a stray `}`, `;` or `</…>`, is `malformed` at its byte. A name the contract cannot hold (a control character, over 256 characters) is left out of a listed fact rather than failing the file.

## Measurements (2026-12-11, local; they move to `docs/numbers.json` with QUEUE A-27, R6)

**Recall census.** Two readers count the same directives:
- an independent Node reader, written from the three servers' documentation and regex-based: `ferrolith-workbench/tools/census-config-b.mjs`;
- `tests/census.rs`, which lists every fact of this crate by directive line.

| Tree | Files with TLS directives | Directives | With facts | Stating no algorithm | Unaccounted | Facts at no directive |
|---|---|---|---|---|---|---|
| `probes/config` | 26 | 101 | 84 | 17 | 0 | 0 |
| 26-repository corpus | 10 (5 nginx, 5 HAProxy) | 24 | 12 | 12 | 0 | 0 |

The corpus holds no Apache `mod_ssl` configuration, so Apache is measured on probes only. 15 `.conf` files in the corpus mention `ssl_`; 10 of them hold only comments (`server-configs-nginx` ships its TLS lines commented out) or another tool's syntax.

Reproduce:
```bash
FX_CONFIG_ROOT=<tree> FX_CONFIG_OUT=<file> cargo test -p fx-config --release --test census -- --ignored --nocapture
node ferrolith-workbench/tools/census-config-b.mjs <tree> <file>
```

**Mutation run:** 97 of 97 mutants fail the suite, one per rule, 27 of them added with A-51 (`ferrolith-workbench/tools/mutate-config-b.mjs`). A-50: 5 of 5 hand mutants of the generic `ecdh` groups (an alias, a realname, a binary curve, a registry id, SM2) are caught (`mutate-a50.mjs`). A-61: 6 of 6 hand mutants of the RFC 9150 integrity-only TLS 1.3 suites are caught (`mutate-a61.mjs`).

## Not verified

- That nginx hands `ssl_conf_command` to OpenSSL in file mode, where command names match without case, and nginx's `ngx_conf_read_token` source (`)` after a closing quote): nginx's source is not in the corpus.
- Apache httpd source (`ap_cfg_getline_core`, `ap_getword_conf`, `mod_ssl`) and Apache on real files: httpd source and `mod_ssl` configs are not in the corpus, so continuations, quoting and `SSLProtocol` follow the 2.4 documentation.
- List reading on OpenSSL before 3.5, which takes prefixes and `/` as part of a name and refuses an empty group list. The rules here are those of `fc9cc24`; the limit of four `*` key shares is not checked.

## Not read yet

- `openssl.cnf` (B-02b), `sshd_config` (B-02c), strongSwan (B-02d).
- Signature algorithms (`SignatureAlgorithms`, `sigalgs`): listed until they are facts.
- Which settings win: a server block overriding `http`, `ssl_prefer_server_ciphers`, Apache's per-directory `SSLCipherSuite`. Every occurrence is a fact at its place; the linking stage decides.
