import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.digests.MD5Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.engines.ChaCha7539Engine;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.util.DigestFactory;
import org.bouncycastle.operator.bc.BcRSAContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

class Castle {
    void f(int bits, byte[] p, byte[] s, String alg) throws Exception {
        new MD5Digest();
        new SHA1Digest();
        new SHA3Digest();
        new SHA3Digest(512);
        new SHA3Digest(bits);
        new WhirlpoolDigest();
        new org.bouncycastle.crypto.digests.SHA256Digest();
        DigestFactory.createSHA384();
        new ChaCha7539Engine();
        SCrypt.generate(p, s, 16384, 8, 1, 32);
        OpenBSDBCrypt.generate(p, s, 10);
        new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id);
        new Argon2Parameters.Builder();
        new X25519Agreement();
        new Ed25519Signer();
        new JcaContentSignerBuilder("SHA256WithRSAEncryption").build(null);
        new JcaContentSignerBuilder("ML-DSA-65");
        new JcaContentSignerBuilder(alg);
        new BcRSAContentSignerBuilder(null, null);
    }
}
