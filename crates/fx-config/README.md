# fx-config

The TLS, SSH, IPsec, Java security, Spring Boot, and Kubernetes settings of server, client, and library configurations, read from the file's bytes alone: no server is run, no include is followed, and no environment variable is read (ADR-0004, R11, D6). QUEUE B-02a, B-02b, B-02c, B-02d, B-03a, B-03b, B-03c. Track B.

| Extractor | Files | Reads |
|---|---|---|
| `config-nginx` | `*.conf`, `nginx.conf*` with an nginx TLS directive written as a statement (comments ignored) | `ssl_ecdh_curve`, `ssl_protocols`, `ssl_ciphers`, `ssl_conf_command`, and their `proxy_`, `grpc_`, `uwsgi_` forms |
| `config-apache` | `*.conf`, `*.conf.in`, `.htaccess` with a `mod_ssl` directive (not `key = value`) | `SSLProtocol`, `SSLCipherSuite [TLSv1.3\|SSL]`, `SSLOpenSSLConfCmd`, and the `SSLProxy…` forms |
| `config-haproxy` | `*.cfg`, `haproxy.cfg*` with a TLS keyword or option | `ssl-default-{bind,server}-{curves,ciphersuites,ciphers,options}`; `bind`, `server`, `default-server`, `server-template` options `curves`, `ecdhe`, `ciphersuites`, `ciphers`, `ssl-min-ver`, `ssl-max-ver`, `no-X`, `force-X` |
| `config-openssl` | `*.cnf`, `openssl.cnf*` with OpenSSL init/module/SSL_CONF/provider/`.include`/`.pragma` directives | `openssl_conf`/`nodejs_conf` chains, `ssl_conf` sections, `MinProtocol`, `MaxProtocol`, `Protocol`, `CipherString`, `Ciphersuites`, `Groups`, `Curves`, `ECDHParameters`, `SignatureAlgorithms`, `ClientSignatureAlgorithms`, `DHParameters`, `providers` (`activate`, `identity`), `alg_section` (`default_properties`, `fips_mode`), `.include`, `.pragma`, `$var`/`${section::var}` expansion |
| `config-ssh` | `sshd_config`, `ssh_config` (plus `.in`/`.default`/`.example`/`.dist`/`.sample`/`.conf`, never `.5` manpages), `.ssh/config`, `ssh/config`, `sshd_config.d/*.conf`, `ssh_config.d/*.conf` | `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`/`PubkeyAcceptedKeyTypes`, `CASignatureAlgorithms`, `HostbasedAcceptedAlgorithms`/`HostbasedAcceptedKeyTypes`/`HostbasedKeyTypes` (with `+`, `-`, `^` list edits and wildcards), `FingerprintHash`, `RequiredRSASize`, `Cipher`, `Include` |
| `config-strongswan` | `swanctl.conf*`, `swanctl/conf.d/*.conf`, `ipsec.conf*` (refusing `.5*` manpage templates) | `proposals`, `esp_proposals`, `ah_proposals`, `ike`, `esp`, `ah` (all 153 static transform keywords including `mlkem512`/`mlkem768`/`mlkem1024`, RFC 9370 `ke1_`..`ke7_`, strict `!`, `swanctl.conf` `default`), `include`; constrained `auth`/`leftauth*`/`rightauth*`/`authby` values, unquoted second `=` in `ipsec.conf`, and unknown keywords listed `unsupported-syntax`; plain non-algorithm options in `SWANCTL_NOT_ALGORITHMS` / `IPSEC_NOT_ALGORITHMS` |
| `config-java-security` | `java.security`, `*.java.security`, `java.security.<suffix>`, override `*.properties` (excluding `application*`/`bootstrap*`) with `java.security` keys | `jdk.tls.disabledAlgorithms` (TLS/DTLS versions -> `disabled-versions`; disabled algorithms never emitted as uses), `jdk.certpath.disabledAlgorithms`, `jdk.jar.disabledAlgorithms`, `jdk.tls.legacyAlgorithms`, `jdk.tls.namedGroups`, `jdk.tls.keyLimits`, `jdk.tls.ephemeralDHKeySize`, `jdk.tls.client.protocols`/`server.protocols`, `securerandom.drbg.config`, `securerandom.strongAlgorithms`, `securerandom.source`, `keystore.type`, `include` (`config-indirection`), RHEL `fips.*` prefixes; unknown keys listed `unsupported-syntax`, non-crypto options in `java_security::NOT_ALGORITHMS` |
| `config-spring-ssl` | `application*.{properties,yml,yaml}`, `bootstrap*.{properties,yml,yaml}` containing `ssl` (refusing Kubernetes `apiVersion:`/`kind:` manifests) | `server.ssl.*`, `management.server.ssl.*`, `spring.ssl.bundle.{jks,pem}.<name>.*` (`protocol` -> `max-version` or `config-indirection` for generic `TLS`/`SSL`/`DTLS`; `enabled-protocols` -> `versions`; `ciphers` -> TLS 1.3 `crypto-use` + `cipher-selector`; keystore/truststore `type`/`provider`), with Spring relaxed binding, indexed `[n]` lists, `${...}` `config-indirection`, and multi-document `#---`/`---` profiles; unknown SSL keys listed `unsupported-syntax`, operational keys in `spring_ssl::SERVER_SSL_NOT_ALGORITHMS` / `BUNDLE_STORE_NOT_ALGORITHMS` |
| `config-kubernetes` | Kubernetes `.yaml`/`.yml` manifests with TLS/SSL/Ingress/Gateway/Kubelet/apiserver signals, and Helm templates (refusing `pnpm-lock.yaml`) | `Ingress` `spec.tls` (`config-indirection`) and `nginx.ingress.kubernetes.io/*` annotations (`ssl-protocols`, `ssl-ciphers`, `ssl-ecdh-curve`, `proxy-ssl-*`, snippet TLS), `ConfigMap` `ssl-protocols`/`ssl-ciphers`/`ssl-ecdh-curve`/`ssl-ciphersuites`, Gateway API (`Gateway` `spec.listeners[].tls.options`/`mode`, `BackendTLSPolicy`/`ClientTLSPolicy`), `KubeletConfiguration` `tlsMinVersion`/`tlsCipherSuites`, `kubeadm` `extraArgs` (v1beta3 map + v1beta4 list), and container `--tls-min-version`/`--tls-cipher-suites` flags; Helm templates (`{{ ... }}`) listed as `config-indirection`, never parsed as YAML or guessed |

All nine extractors strip a leading UTF-8 BOM without shifting byte offsets. No two extractors accept one file: nginx writes `ssl_…` (and ignores `;` inside `#` comments), `mod_ssl` writes `SSL…` (letters only, refusing `key = value` files such as stunnel `neg/stunnel-conf`), HAProxy uses `.cfg` files, OpenSSL uses `.cnf` files (refusing MySQL `neg/mysql-cnf` and plain CA/req DN-only configs), OpenSSH uses `sshd_config`/`ssh_config` paths (refusing troff manpages `neg/ssh-manpage`), strongSwan uses `swanctl.conf*`, `swanctl/conf.d/*.conf`, and `ipsec.conf*` (refusing `.5*` manpage templates `neg/strongswan-manpage`), `config-java-security` reads `java.security` files and non-Spring override `.properties` files containing `java.security` keys (refusing plain `.properties` such as `neg/java-security-unrelated-properties`), `config-spring-ssl` reads `application*`/`bootstrap*` `.properties`/`.yml`/`.yaml` files with SSL text (refusing Kubernetes manifests), and `config-kubernetes` reads Kubernetes `apiVersion:`/`kind:` manifests and Helm templates (refusing `pnpm-lock.yaml`). A PostgreSQL `ssl_ciphers = '…'` line is not an nginx statement and is not read (`neg/postgresql-conf`).

## What each TLS directive becomes

Every TLS directive ends in exactly one of three places, so none is silent (R2):

| Kind | When | Fields |
|---|---|---|
| `crypto-use`, confidence `proven` (or `inferred` for TLS 1.2-capable `ECDSA+SHA*` / `ecdsa_secp*`) | a group or curve (`X25519MLKEM768`), a TLS 1.3 suite, or a TLS signature scheme (`SignatureAlgorithms`/`ClientSignatureAlgorithms` in `config-openssl`) | registry id, or the generic `ecdh` for an EC group the registry does not name (P-192, P-224, the binary curves: A-50, flagged by `a1-flag-curves`); role key-establishment, cipher (symmetric-encryption, `mode` when encrypted; `null-cipher` with no `mode` for RFC 9150 integrity-only suites: A-61) + key-schedule hash, or signature (digital-signature) + optional hash; `position` in the list (X20: the first is preferred, the rest only advertised); `tuple` for OpenSSL group tuples; `name` as written; `key-bits` when the name fixes a size the id does not (`ffdhe2048` to `ffdhe8192`, RFC 7919 Appendix A). For `ECDSA+SHA256`/`384`/`512` and `ecdsa_secp*`, RFC 8446 §4.2.3 binds the curve in TLS 1.3 whereas TLS 1.2 (RFC 8422) constrains only `(hash, ECDSA)`, so the curve-specific ECDSA fact is `proven` only when the section excludes TLS 1.2 (`MinProtocol = TLSv1.3` or `Protocol = -ALL,+TLSv1.3`) and `inferred` otherwise (the hash stays `proven`) |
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

- **OpenSSH algorithm lists (`config-ssh`, context `ssh`):** keywords match without case (`=` or whitespace separator, quotes/escapes and inline `#` comments per `misc.c:493-544, 2170-2236`), while algorithm wire names match case-sensitively (`kex-names.c`, `cipher.c`, `mac.c`, `sshkey.c`).
  - Explicit lists emit 1-based `position`s and collapse exact duplicates.
  - `^list` emits prepended algorithms at 1-based positions followed by a trailing `default` (`config-indirection`).
  - `+list` emits a leading `default` (`config-indirection` at position 1) followed by the appended algorithms with unresolved `position`.
  - `-list` emits one `config-indirection` fact for the directive and never emits the removed algorithms as used.
  - Wildcards (`*`, `?`) emit `config-indirection` and leave subsequent positions unresolved; negated entries (`!`) in explicit/`+`/`^` lists emit `unsupported-syntax`.
  - Names with no registry id yet (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` tracked in QUEUE B-02f; `sntrup761*`; `umac-*`; `ssh-mldsa44-ed25519*`) are listed `unsupported-syntax` with their role and position.

## Sources (read 2026-12-04; list reading and directives 2026-12-11; OpenSSH 2026-12-19)

- nginx: <https://nginx.org/en/docs/http/ngx_http_ssl_module.html>.
- Apache httpd 2.4: <https://httpd.apache.org/docs/2.4/mod/mod_ssl.html> and <https://httpd.apache.org/docs/2.4/configuring.html> (line continuations join directly; `\\` and `\<quote>` escapes in quoted arguments).
- HAProxy at `4a39848` (corpus `github-haproxy-haproxy`):
  - `doc/configuration.txt` §2.2, §3.1, §5.1, §5.2;
  - `src/tools.c:5925-6009` (`parse_line`): double-quote `\` escapes vs literal single quotes;
  - `src/cfgparse-listen.c:2572-2652, 3085` and `src/server.c:4426-4483`: `bind`, `server`, `default-server`, `server-template` positional arguments, plus `bind_kw_list` (8 `.c` files) and `srv_kw_list` (7 `.c` files) for non-TLS 1-argument option skips.
- OpenSSL at `fc9cc24` (corpus):
  - `providers/common/capabilities.c`: group names, which groups are `EC` (every one has an id, tested), and OpenSSL 3.5+ ML-DSA / SLH-DSA TLS signature names (`param_sigalg_list`, lines 342-365);
  - `ssl/t1_lib.c:749-750, 2141-2283, 3902-4024` and `ssl/s3_lib.c:4746`: group, suite, and signature-algorithm names matched without case (`gid_cb`, `tls1_set_groups_list`, `sigalg_lookup_tbl`, `get_sigorhash`, `sig_cb`);
  - `crypto/conf/conf_def.c:43, 332-556, 602-791`, `crypto/conf/keysets.pl:33-47`, `crypto/conf/conf_api.c:56-101`: `.cnf` syntax, continuations, comments, `[ section ]`, `.pragma`, `.include`, quoting/escapes/`$var` expansion, `MAX_CONF_VALUE_LENGTH` (65,536), section overwrite and lookup;
  - `crypto/conf/conf_ssl.c:90-145`, `crypto/provider_conf.c:59-66, 276-402`, `crypto/conf/conf_mod.c:362-379, 732-757`: `ssl_conf` chains, `skip_dot`, dotted module names (`module_find`), provider `activate`/`identity`, `CONF_parse_list`, `ossl_conf_parse_bool`;
  - `ssl/ssl_ciph.c` (`ciphersuite_cb`, `set_ciphersuites`): suite repeats and the empty list;
  - `ssl/ssl_conf.c:163-191, 240-376, 763-846, 950`: `cmd_Protocol`, `cmd_ECDHParameters` (`Automatic`/`+Automatic` and single-group rule), `MinProtocol`/`MaxProtocol`, `ssl_conf_cmds` file-mode table;
  - `doc/man5/config.pod`, `doc/man3/SSL_CONF_cmd.pod`, `doc/man1/openssl-ciphers.pod.in`, `doc/man3/SSL_CTX_set1_curves.pod`.
- TLS 1.3 suites: RFC 8446 Appendix B.4 (five AEAD suites); RFC 9150 §3 and OpenSSL `ssl/s3_lib.c:137-174` / `include/openssl/tls1.h:646-647, 730-731` at `fc9cc24` (`TLS_SHA256_SHA256`, `TLS_SHA384_SHA384`: `SSL_eNULL` + `SSL_SHA256`/`SSL_SHA384`).
- OpenSSH at `7eb0ba1cbe` (corpus `github-openssh-openssh-portable`): `servconf.h:150-335`, `servconf.c:533-542, 1164-1188, 1396-1432, 1779-1817, 2542-2579`, `readconf.c:175-325, 1230-1260, 1648-1725, 2418-2449`, `misc.c:493-544, 2170-2236`, `kex.h:46-61`, `kex-names.c:53-88, 201-334`, `cipher.c:85-110`, `mac.c:58-80`, `sshkey.c:90-152`, `myproposal.h:43-64`, `digest-openssl.c:58-65`, `sshd_config.5`; plus RFCs 4253, 4344, 4345, 4419, 5647, 5656, 6668, 8268, 8332, 8709, 8731, and 10042.
- strongSwan at `e75735550104` (corpus `github-strongswan-strongswan`, read 2026-12-19):
  - `swanctl.conf` lexer/parser and documented options: `src/libstrongswan/settings/settings_lexer.l:68-233`, `src/libstrongswan/settings/settings_parser.y:120-205`, `src/swanctl/swanctl.opt:1-1505`;
  - `ipsec.conf` lexer/parser and keyword table: `src/starter/parser/lexer.l:64-157`, `src/starter/parser/parser.y:103-207`, `src/starter/keywords.txt:27-168`;
  - Proposals, strict `!`, `default`, static transforms (153 entries) and RFC 9370 `ke<1-7>_<method>`: `src/libcharon/plugins/vici/vici_config.c:590-611`, `src/libcharon/plugins/stroke/stroke_config.c:140-193`, `src/libstrongswan/crypto/proposal/proposal.c:1330-1370`, `src/libstrongswan/crypto/proposal/proposal_keywords_static.txt:33-185`, `src/libstrongswan/crypto/key_exchange.c:498-534`;
  - Authentication methods and public-key/signature constraints (`auth`, `leftauth*`, `rightauth*`, `authby`): `src/libcharon/plugins/vici/vici_config.c:1166-1222`, `src/libcharon/plugins/stroke/stroke_config.c:524-603`, `src/libstrongswan/credentials/auth_cfg.c:612-665`, `src/starter/args.c:96-108`, `src/starter/starterstroke.c:238-279`.
- OpenJDK `java.security` and `java.util.Properties` (read 2026-12-20):
  - Java SE `java.util.Properties.load(Reader)` / `load(InputStream)` specification (`LineReader`, `load0`, `loadConvert`: `#`/`!` comments without continuation, odd trailing `\` line continuations, `=`/`:`/whitespace separators, `\t`/`\r`/`\n`/`\f`/`\uXXXX` escapes, ISO-8859-1 fallback).
  - OpenJDK `conf/security/java.security`, `sun.security.ssl.SupportedGroupsExtension` (`jdk.tls.namedGroups`), `sun.security.ssl.KeyUpdate` (`jdk.tls.keyLimits`), `sun.security.util.DisabledAlgorithmConstraints` (`jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`, `jdk.jar.disabledAlgorithms`, `include jdk.disabled.namedCurves`), NIST SP 800-90Ar1 / `DrbgParameters` (`securerandom.drbg.config`), and JDK-8319332 (`include`).
- Spring Boot at `95d5c2990298404e74842a485a9062541c86a712` (corpus `github-spring-projects-spring-boot`, read 2026-12-20):
  - `server.ssl.*` / `management.server.ssl.*`: `module/spring-boot-web-server/src/main/java/org/springframework/boot/web/server/Ssl.java:25-462`.
  - `spring.ssl.bundle.*`: `core/spring-boot-autoconfigure/src/main/java/org/springframework/boot/autoconfigure/ssl/SslProperties.java:20-96`, `SslBundleProperties.java:21-127`, `JksSslBundleProperties.java:19-98`, `PemSslBundleProperties.java:20-112`, `PropertiesSslBundle.java:37-181`.
  - Relaxed binding: `core/spring-boot/src/main/java/org/springframework/boot/context/properties/source/ConfigurationPropertyName.java:22-45`.
- Kubernetes at `f0132307ee038b6e54997192c237e006512948ea` (corpus `github-kubernetes-kubernetes`, read 2026-12-20):
  - `staging/src/k8s.io/component-base/cli/flag/ciphersuites_flag.go:26-147` (`VersionTLS10`..`VersionTLS13`, `DefaultTLSVersion`, Go `crypto/tls` cipher names).
  - `Ingress` (`staging/src/k8s.io/api/testdata/HEAD/networking.k8s.io.v1.Ingress.yaml`), `Gateway` (`staging/src/k8s.io/apiextensions-apiserver/test/integration/ratcheting_test_cases/`), `KubeletConfiguration` / `ClusterConfiguration` (`cmd/kubeadm/app/util/config/strict/testdata/`), plus `ingress-nginx` controller docs and Kubernetes Gateway API specification.

Copies of the nginx and Apache pages are in `ferrolith-workbench/evidence/2026-12-04-b02a/sources/`.

## Budgets and broken input (R12)

`max_bytes` before parsing (and for `config-openssl`, across all decoded/expanded values in the file, in addition to OpenSSL's 65,536-byte `MAX_CONF_VALUE_LENGTH` per value); `max_depth` nginx blocks and Apache sections (HAProxy is flat); `max_nodes` statements or lines, each costing one node per value it carries (a list, one per element), so a list of 12,000 groups costs 12,000 nodes. A group list is read in n log n time: the test reads 1.2 MiB (180,001 names) in 0.25 s (debug build, local; bound 5 s), and a quadratic reader in its place did not finish in 240 seconds. OpenSSL `.cnf` section overwrites use an index (48,663 keys in one section parse in < 0.2 s) and read raw bytes so Latin-1 comments do not skip the file; an unclosed quote in `.cnf` reads to end of line (`conf_def.c:651-664`). No reader recurses: 200,000 nested nginx blocks are a depth error, not a stack overflow. An unclosed quote (in nginx/Apache/HAProxy), block or section, or a stray `}`, `;` or `</…>`, is `malformed` at its byte. A name the contract cannot hold (a control character, over 256 characters) is left out of a listed fact rather than failing the file.

## Measurements (2026-12-20, local; they move to `docs/numbers.json` with QUEUE A-27, R6)

**Recall census.** Independent Node readers (`ferrolith-workbench/tools/census-config-b.mjs` for nginx/Apache/HAProxy, `census-config-b02b.mjs` for OpenSSL `.cnf`, `census-config-b02c.mjs` for OpenSSH, `census-config-b02d.mjs` for strongSwan, and `oracle-java-security-b03a.mjs` for `java.security`) compare every directive line against `tests/census.rs` or `fx scan`:

| Tree | Files with directives | Directives | With facts | Stating no algorithm | Unaccounted | Facts at no directive |
|---|---|---|---|---|---|---|
| `probes/config` (nginx/Apache/HAProxy) | 26 | 101 | 84 | 17 | 0 | 0 |
| `probes/config` (OpenSSL `.cnf`, 7 files) | 6 | 29 | 24 | 5 | 0 | 0 |
| `probes/config` (OpenSSH, 5 config files; 1 `.5` manpage refused) | 5 | 25 | 15 | 10 | 0 | 0 |
| `probes/config` (strongSwan, 7 config files; 1 `.5.in` manpage refused) | 6 | 21 | 21 | — | 0 | 0 |
| `probes/config` (`java.security`, 5 accepted; 1 unrelated `.properties` refused) | 4 | 20 | 15 | 5 | 0 | 0 |
| `probes/config` (Spring Boot SSL, 5 accepted: 3 `.properties`, 2 `.yml`) | 3 | 17 | 17 | — | 0 | 0 |
| `probes/config` (Kubernetes TLS, 6 accepted; 1 non-TLS Deployment refused) | 5 | 23 | 23 | — | 0 | 0 |
| 26-repo corpus (nginx/HAProxy) | 10 (5 nginx, 5 HAProxy) | 24 | 12 | 12 | 0 | 0 |
| 26-repo corpus (OpenSSL `.cnf`, 151 files; 142 in `openssl`/`oqs-provider`/`node`) | 80 (71 openssl, 6 node, 3 oqs-provider) | 10,639 | 5,283 | 5,356 | 0 | 0 |
| 26-repo corpus (OpenSSH, 5 config files in `openssh-portable` and `strongswan`) | 4 | 30 | 2 | 28 | 0 | 0 |
| 26-repo corpus (strongSwan, 1,162 files: 874 `swanctl.conf*`, 288 `ipsec.conf*`) | 795 | 1,703 | 1,703 | — | 0 | 0 |
| 26-repo corpus (`java.security`, 2 files in `keycloak`: `kc.java.security`, `kc.keystore-create.java.security`) | 1 | 1 | 1 | 0 | 0 | 0 |
| 26-repo corpus (Spring Boot SSL: 7 files in `spring-boot`, 1 in `keycloak`) | 1 | 1 | 1 | — | 0 | 0 |
| 26-repo corpus (Kubernetes TLS: `kubernetes` + `grafana`) | 27 (24 k8s, 3 Grafana Helm templates) | 27 | 27 | — | 0 | 0 |

The corpus holds no Apache `mod_ssl` configuration, so Apache is measured on probes only. Across `openssl`, `oqs-provider`, and `node`, `fx scan` emits 5,444 `config-openssl` facts (5,344 proven, 100 unresolved) with 0 `.cnf` files skipped or malformed; `--threads 1` and `--threads 8` on `github-openssl-openssl` and `github-strongswan-strongswan` produce byte-identical `facts.ndjson` and `findings.ndjson`. Four OpenSSL group names in the corpus have no registry id yet and are listed as `unsupported-syntax` (never dropped): `MLKEM512X25519`, `SecP256r1MLKEM512`, `curveSM2`, and `curveSM2MLKEM768`.

**Oracles:**
- OpenSSL 3.5.9 / Node 24 (`ferrolith-workbench/tools/oracle-openssl-b02b.mjs`, 2026-12-13): 10 of 10 checks pass.
- OpenSSH 10.6p1 (`ferrolith-workbench/tools/oracle-ssh-b02c.mjs`, 2026-12-19): 7 of 7 checks pass — every algorithm from `ssh -Q kex` (16), `cipher` (10), `mac` (16), and `key-sig` (22) resolves or is explicitly listed `unsupported-syntax`, `ssh -G -F` agrees on explicit lists and `+`/`-`/`^` edits, and all 5 corpus OpenSSH configs match (0 skips).
- strongSwan static transform & grammar oracle (`ferrolith-workbench/tools/oracle-strongswan-b02d.mjs`, 2026-12-19): 6 of 6 checks pass (all 153 static transform keywords from `proposal_keywords_static.txt`, RFC 9370 `ke1_`..`ke7_`, Latin-1 bytes, Flex/Bison quoting forms, unknown keywords listed, and 2x proposal list scaling).
- Java `java.security` oracle (`ferrolith-workbench/tools/oracle-java-security-b03a.mjs`, 2026-12-20): independent JS `java.util.Properties` parser agrees on `probes/config` (5 files, 15 directives, 5 non-algorithm, 24 facts, 0 missing, 0 extra) and `github-keycloak-keycloak` (2 files, 1 directive, 1 fact, 0 missing, 0 extra); 4k vs 8k `jdk.tls.namedGroups` scales 2.12x (3.01 s vs 6.38 s in debug build).
- Spring Boot SSL oracle (`ferrolith-workbench/tools/oracle-spring-ssl-b03b.mjs`, 2026-12-20): agrees on `probes/config` (3 `.properties`, 2 `.yml`, 21 facts, 0 skipped, 0 missing, 0 extra), `github-spring-projects-spring-boot` (4 `.properties`, 3 `.yml`, 1 fact `spring.ssl.bundle.jks.ssldemo.keystore.type=JKS`, 0 skipped, 0 missing, 0 extra), and `github-keycloak-keycloak` (1 `.properties`, 0 facts, 0 skipped); 2k vs 4k YAML `ciphers` scales linearly (433.5 ms vs 263.4 ms warm).
- Kubernetes TLS oracle (`ferrolith-workbench/tools/oracle-k8s-tls-b03c.mjs`, 2026-12-20): `probes/config` 23 facts / 0 skipped; `github-kubernetes-kubernetes` (`f0132307ee03`) 24 directive lines (`spec.tls`: 15 across `Ingress.yaml` versions, `spec.listeners.tls`: 9 across Gateway fixtures) and 2 deliberate duplicate-field negative fixtures (`invalid_duplicate_field_{clustercfg,kubeletcfg}.yaml`) rejected as malformed; `github-grafana-grafana` (`87cf33914aa7`) 3 Helm templates listed (`helm-template`, 0 stopped); 2k vs 4k `tlsCipherSuites` scales 1.19x (174.1 ms vs 206.8 ms).

Reproduce:
```bash
FX_CONFIG_ROOT=<tree> FX_CONFIG_OUT=<file> cargo test -p fx-config --release --test census -- --ignored --nocapture
node ferrolith-workbench/tools/census-config-b.mjs <tree> <file>
node ferrolith-workbench/tools/census-config-b02b.mjs <tree> <file> --target-repos
node ferrolith-workbench/tools/census-config-b02c.mjs <tree> <file>
node ferrolith-workbench/tools/census-config-b02d.mjs <tree> <file>
```

**Mutation runs:** 97 of 97 mutants caught for nginx/Apache/HAProxy (`mutate-config-b.mjs`); 5 of 5 caught for generic `ecdh` groups (`mutate-a50.mjs`); 6 of 6 caught for RFC 9150 integrity-only TLS 1.3 suites (`mutate-a61.mjs`); 30 of 30 caught for `config-openssl` and `sigalgs` (`mutate-config-b02b.mjs`); 25 of 25 caught for `config-ssh` (`mutate-config-b02c.mjs`); 28 of 28 caught for `config-strongswan` (`mutate-config-b02d.mjs`); 22 of 22 caught for `config-java-security` (`mutate-config-b03a.mjs`); 19 of 20 caught for `config-spring-ssl` (`mutate-config-b03b.mjs`, 1 equivalent defense-in-depth mutant on `Event::Alias` where `saphyr-parser` rejects undefined aliases and anchor rejection blocks all defined anchors); 20 of 20 caught for `config-kubernetes` (`mutate-config-b03c.mjs`).

## Not verified

- That nginx hands `ssl_conf_command` to OpenSSL in file mode, where command names match without case, and nginx's `ngx_conf_read_token` source (`)` after a closing quote): nginx's source is not in the corpus.
- Apache httpd source (`ap_cfg_getline_core`, `ap_getword_conf`, `mod_ssl`) and Apache on real files: httpd source and `mod_ssl` configs are not in the corpus, so continuations, quoting and `SSLProtocol` follow the 2.4 documentation.
- List reading on OpenSSL before 3.5, which takes prefixes and `/` as part of a name and refuses an empty group list. The rules here are those of `fc9cc24`; the limit of four `*` key shares is not checked.
- Loading external provider modules (`oqsprovider.dll`, `fips.dll`, `legacy.dll` under the local Git Bash OpenSSL 3.5.9 build) and `.include` resolution across files: `.include` and `$ENV::*` are never dereferenced (ADR-0004, R11, D6), and Perl `.cnf.in` templates under `test/ssl-tests/` are out of scope.
- `sshd -T` live server oracle: `sshd` is not installed on this Windows host (only `ssh` 10.6p1 is installed, used for `ssh -Q` and `ssh -G -F`); server-only parsing follows OpenSSH `servconf.c` at `7eb0ba1cbe`. First-match-wins semantics across overlapping `Host`/`Match` blocks and `Include` expansion are not evaluated across directives/files (ADR-0004, R11).
- Live `swanctl --load-conns` / `charon` binary execution: strongSwan is Linux/POSIX-only and not installed on this Windows host; parsing and transform semantics were verified directly against strongSwan's Flex/Bison grammar (`settings_lexer.l`, `settings_parser.y`, `src/starter/parser/lexer.l`, `parser.y`) and C proposal parser (`proposal.c`, `proposal_keywords_static.txt`, `key_exchange.c`) at `e75735550104`. Cross-file `include` expansion, section inheritance (`: ref` / `also=`), and template suffixes such as `.j2`/`.erb` are not evaluated across files (ADR-0004, R11).
- Assessment of IKEv2 RFC 9370 hybrid proposals (`x25519-ke1_mlkem768`): `config-strongswan` emits `x25519` and `ml-kem-768` as two separate `crypto-use` facts, so `alg-transition` currently judges `x25519` alone (tracked in QUEUE A-80).
- Live OpenJDK `java.util.Properties.load` / `java.security.Security` execution: no JDK is installed on this Windows host; parsing and key semantics were verified against the Java SE `Properties.load` specification, OpenJDK documentation, and an independent JS parser oracle. In stock OpenJDK, `jdk.tls.namedGroups`, `jdk.tls.ephemeralDHKeySize`, and `jdk.tls.client.protocols`/`server.protocols` are primarily read as JVM system properties (`-D...`), though custom JDK distributions and security override files also place them in `java.security`. Cross-file `include` expansion (JDK-8319332) and `include <property>` resolution are never followed (ADR-0004, R11).
- Live Spring Boot binder (`Binder.bind`) execution: no JDK is installed on this Windows host; property schemas and relaxed binding were verified directly against Spring Boot `95d5c2990298` (`Ssl.java`, `SslProperties.java`, `SslBundleProperties.java`, `ConfigurationPropertyName.java`). Profile precedence/merging across multiple files (`application.yml` + `application-prod.yml`) and `spring.config.import` are not evaluated across files (ADR-0004, R11).
- Live Kubernetes cluster / `ingress-nginx` / Gateway controller / `helm template` rendering: no Kubernetes cluster or `helm` binary is run (ADR-0004, R11); TLS flag names and version spellings follow Kubernetes `f0132307ee03` (`ciphersuites_flag.go`), `ingress-nginx` controller docs, and the Gateway API specification. Helm templates are never rendered or guessed — they are listed once as `config-indirection`.

## Not read yet

- RFC 10042 SSH hybrid registry ids (B-02f).
- Template variants of OpenSSH config files such as `sshd_config.j2` and `sshd_config.erb`.
- Non-upstream vendor SSH keywords such as `GSSAPIKexAlgorithms` (Debian/Ubuntu `debian/patches/gssapi.patch`, RFC 4462; listed as `unsupported-syntax`).
- strongSwan `auth` / `leftauth*` / `rightauth*` / `authby` signature-scheme constraints (`rsa-sha384`, `rsa/pss-sha512`, `pubkey-sha384`, `eap-tls:ecdsa-384-sha384` are listed as `unsupported-syntax`, never ignored in silence; parsing their algorithms into proven facts is not yet implemented).
- `SignatureAlgorithms` in nginx `ssl_conf_command` / Apache `SSLOpenSSLConfCmd` (currently listed under `config-nginx`/`config-apache`; parsed into facts in `config-openssl`).
- Which settings win: a server block overriding `http`, `ssl_prefer_server_ciphers`, Apache's per-directory `SSLCipherSuite`. Every occurrence is a fact at its place; the linking stage decides.
