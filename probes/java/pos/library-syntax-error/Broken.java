import com.auth0.jwt.algorithms.Algorithm;
import javax.net.ssl.SSLEngine;
import org.bouncycastle.crypto.digests.MD5Digest;

class Broken {
    void f(SSLEngine engine, byte[] secret) {
        new MD5Digest();
        Algorithm.HMAC256(secret);
        engine.setEnabledProtocols(new String[] {"TLSv1"});
    }

    void g( {
}
