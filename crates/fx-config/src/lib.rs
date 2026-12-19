//! Configuration extractors (ARCHITECTURE §3, QUEUE B-02a): the TLS settings
//! of server configurations, read from the file's bytes alone (ADR-0004).
//!
//! | Extractor | Files | Reads |
//! |---|---|---|
//! | [`NginxConf`] (`config-nginx`) | `*.conf`, `nginx.conf*` with an nginx TLS directive | `ssl_ecdh_curve`, `ssl_conf_command` `Groups`, `Curves`, `ECDHParameters`, `Ciphersuites`; every other TLS directive is listed or named in [`nginx::NOT_ALGORITHMS`] |
//! | [`ApacheConf`] (`config-apache`) | `*.conf`, `*.conf.in`, `.htaccess` with a `mod_ssl` directive | `SSLOpenSSLConfCmd` (as above), `SSLCipherSuite TLSv1.3 …`; the rest listed or in [`apache::NOT_ALGORITHMS`] |
//! | [`HaproxyCfg`] (`config-haproxy`) | `*.cfg`, `haproxy.cfg*` with a TLS keyword or option | `ssl-default-{bind,server}-curves` and `-ciphersuites`; `bind`/`server` `curves`, `ecdhe`, `ciphersuites`; the rest listed or in [`haproxy::NOT_ALGORITHMS`] |
//! | [`OpensslConf`] (`config-openssl`) | `*.cnf`, `openssl.cnf*` with OpenSSL TLS/provider/include directives | `openssl_conf`/`nodejs_conf` chains, `ssl_conf`, `MinProtocol`/`MaxProtocol`/`Protocol`, `CipherString`/`Ciphersuites`, `Groups`/`Curves`/`ECDHParameters`, `SignatureAlgorithms`/`ClientSignatureAlgorithms`, `providers`, `alg_section`, `.include`; the rest listed or in [`openssl::NOT_ALGORITHMS`] |
//! | [`SshConf`] (`config-ssh`) | `sshd_config*`, `ssh_config*`, `.ssh/config`, `ssh/config`, `sshd_config.d/*.conf`, `ssh_config.d/*.conf` | `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`/`PubkeyAcceptedKeyTypes`, `CASignatureAlgorithms`, `HostbasedAcceptedAlgorithms`/`HostbasedAcceptedKeyTypes`/`HostbasedKeyTypes` (with `+`, `-`, `^` list edits and wildcards), `FingerprintHash`, `RequiredRSASize`, `Include`; the rest in [`ssh::NOT_ALGORITHMS`] |
//! | [`StrongswanConf`] (`config-strongswan`) | `swanctl.conf*`, `swanctl/conf.d/*.conf`, `ipsec.conf*` | `proposals`, `esp_proposals`, `ah_proposals`, `ike`, `esp`, `ah` (including `mlkem512`/`mlkem768`/`mlkem1024`, RFC 9370 `ke1_`..`ke7_`, strict `!`, `swanctl.conf` `default`), `include`; constrained `auth`/`leftauth*`/`rightauth*`/`authby`, unquoted second `=` in `ipsec.conf`, and unknown keywords listed, the rest in [`strongswan::SWANCTL_NOT_ALGORITHMS`] / [`strongswan::IPSEC_NOT_ALGORITHMS`] |
//! | [`JavaSecurityConf`] (`config-java-security`) | `java.security`, `*.java.security`, `java.security.<suffix>`, override `*.properties` with `java.security` keys | `jdk.tls.disabledAlgorithms` (disabled TLS/DTLS versions only, never disabled algorithms as uses), `jdk.certpath.disabledAlgorithms`, `jdk.jar.disabledAlgorithms`, `jdk.tls.legacyAlgorithms`, `jdk.tls.namedGroups`, `jdk.tls.keyLimits`, `securerandom.*`, `keystore.type`, `include`; unknown keys listed, the rest in [`java_security::NOT_ALGORITHMS`] |
//! | [`SpringBootSslConf`] (`config-spring-ssl`) | `application*.{properties,yml,yaml}`, `bootstrap*.{properties,yml,yaml}` with SSL settings | `server.ssl.*`, `management.server.ssl.*`, `spring.ssl.bundle.{jks,pem}.<name>.*` (`protocol`, `enabled-protocols`, `ciphers`, keystore/truststore `type`/`provider`), with Spring relaxed binding, `${...}` indirection, and multi-document profiles (`#---` / `---`); unknown SSL keys listed, operational keys in [`spring_ssl::SERVER_SSL_NOT_ALGORITHMS`] / [`spring_ssl::BUNDLE_STORE_NOT_ALGORITHMS`] |
//! | [`KubernetesTlsConf`] (`config-kubernetes`) | Kubernetes `.yaml`/`.yml` manifests with TLS/SSL/Ingress/Gateway/Kubelet/apiserver signals, and Helm templates | `Ingress` `spec.tls` and `nginx.ingress.kubernetes.io/*` annotations, `ConfigMap` `ssl-protocols`/`ssl-ciphers`/`ssl-ecdh-curve`, Gateway API `Gateway`/`BackendTLSPolicy`/`ClientTLSPolicy` TLS options, `KubeletConfiguration` `tlsMinVersion`/`tlsCipherSuites`, `kubeadm` `extraArgs`, and container `--tls-min-version`/`--tls-cipher-suites` flags; Helm templates (`{{ ... }}`) listed as `config-indirection`, never parsed as YAML |
//!
//! No two extractors accept one file: nginx's directives are `ssl_…`,
//! `mod_ssl`'s `SSL…` (letters only), HAProxy reads `.cfg` files, OpenSSL
//! reads `.cnf` files, OpenSSH reads `sshd_config`/`ssh_config` paths,
//! strongSwan reads `swanctl.conf`/`ipsec.conf`, Java security reads
//! `java.security` and non-Spring override `.properties` files, Spring
//! Boot reads `application*`/`bootstrap*` `.properties`/`.yml`/`.yaml` files
//! (refusing Kubernetes `apiVersion:`/`kind:` manifests), and Kubernetes reads
//! `apiVersion:`/`kind:` manifests and Helm templates (refusing `pnpm-lock.yaml`).
//!
//! **Facts.** A group, curve or TLS 1.3 suite is a `crypto-use` fact with its
//! registry id, its `position` in the list (X20: the first is preferred, the
//! rest only advertised) and the `name` as written; confidence `proven`. A
//! TLS directive whose value is not one registry algorithm yet (protocol
//! versions and cipher strings until their kind lands, Q-E30; `auto`; a
//! variable; an unknown name) is a `crypto-use` with an unresolved algorithm
//! and the directive as `symbol` (Q-E31), so nothing is silent (R2).
//!
//! **Budgets** (R12): `max_bytes` before parsing, `max_depth` block or
//! section nesting, `max_nodes` statements or lines (one node per value they
//! carry, a list element included). No reader recurses, and
//! includes are never followed (R11).

pub mod apache;
mod common;
pub mod haproxy;
pub mod java_security;
pub mod k8s_tls;
pub mod nginx;
pub mod openssl;
mod properties;
pub mod spring_ssl;
pub mod ssh;
pub mod strongswan;
mod tls;
mod values;
mod yaml;

pub use apache::ApacheConf;
pub use haproxy::HaproxyCfg;
pub use java_security::JavaSecurityConf;
pub use k8s_tls::KubernetesTlsConf;
pub use nginx::NginxConf;
pub use openssl::OpensslConf;
pub use spring_ssl::SpringBootSslConf;
pub use ssh::SshConf;
pub use strongswan::StrongswanConf;

use fx_core::Extractor;

/// Every extractor in this crate, in a fixed order.
pub static EXTRACTORS: &[&dyn Extractor] = &[
    &NginxConf,
    &ApacheConf,
    &HaproxyCfg,
    &OpensslConf,
    &SshConf,
    &StrongswanConf,
    &JavaSecurityConf,
    &SpringBootSslConf,
    &KubernetesTlsConf,
];
