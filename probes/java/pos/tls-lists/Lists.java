import java.util.Arrays;
import java.util.List;
import javax.net.ssl.*;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

class Lists {
    private static final String[] OLD = {"TLSv1", "TLSv1.1"};
    private static final String[] CHANGED = {"TLSv1.3"};

    void typed(SSLSocket socket, SSLEngine engine, SSLServerSocket server, String more) {
        socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
        server.setEnabledProtocols(new String[] {"SSLv2Hello", "TLSv1.2"});
        engine.setEnabledProtocols(OLD);
        engine.setEnabledProtocols(new String[] {"TLSv1.2", more});
        engine.setEnabledProtocols(new String[] {"GMSSLv1.1"});
        engine.setEnabledProtocols(new String[] {null, "TLSv1.2", "TLSv1.2"});
        socket.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256", "SSL_RSA_WITH_RC4_128_MD5"});
        CHANGED[0] = more;
        engine.setEnabledProtocols(CHANGED);
        engine.setEnabledProtocols(engine.getSupportedProtocols());
    }

    void parameters(Object o, String[] given) {
        SSLParameters p = new SSLParameters(new String[] {"TLS_AES_256_GCM_SHA384"}, new String[] {"TLSv1.3"});
        p.setProtocols(List.of("TLSv1.1", "TLSv1.2").toArray(new String[0]));
        p.setCipherSuites(Arrays.asList("TLS_RSA_WITH_AES_128_CBC_SHA").toArray(String[]::new));
        p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519", "secp384r1", "ffdhe3072", "sect283r1", "kyber"});
        ((SSLSocket) o).setEnabledProtocols(new String[] {"SSLv3"});
        var q = new SSLParameters();
        q.setProtocols(new String[] {"DTLSv1.2"});
        p.setProtocols(null);
        p.setProtocols(given);
    }

    // The type of the object is not known here: known by what the list holds.
    void untyped(com.acme.Ssl ssl, com.acme.Holder h) {
        ssl.setEnabledProtocols(new String[] {"TLSv1"});
        ssl.setProtocols(List.of("TLSv1.2"));
        ssl.setCipherSuites(new String[] {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"});
        h.socket().setEnabledProtocols(h.protocols());
        ssl.setEnabledCipherSuites(h.suites());
    }
}
