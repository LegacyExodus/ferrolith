class Properties {
    void f(String v) {
        System.setProperty("https.protocols", "TLSv1, TLSv1.2");
        System.setProperty("jdk.tls.client.protocols", "TLSv1.3");
        System.setProperty("jdk.tls.server.protocols", v);
        System.setProperty("https.cipherSuites", "TLS_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA");
        System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1");
        System.setProperty("javax.net.debug", "TLSv1");
    }
}
