import com.acme.AESEngine;
import com.acme.Algorithm;
import com.acme.JWSAlgorithm;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.signers.StandardDSAEncoding;

// Not the classes of jsonwebtoken, jose or auth0, which these words bring in.
class Lookalikes {
    static class MD5Digest {}

    enum SignatureAlgorithm { RS256 }

    Object[] f(com.acme.Api api, String[] names) {
        // Nothing here is JSSE's.
        api.setEnabledProtocols(names);
        return new Object[] {
            new AESEngine(),
            new MD5Digest(),
            new StandardDSAEncoding(),
            new KeyUsage(1),
            JWSAlgorithm.RS256,
            Algorithm.HMAC256(names),
            SignatureAlgorithm.RS256,
            "new org.bouncycastle.crypto.digests.MD5Digest()",
        };
    }
}
