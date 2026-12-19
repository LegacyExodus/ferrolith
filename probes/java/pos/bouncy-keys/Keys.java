import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.*;

class Keys {
    void f(java.security.SecureRandom r, java.math.BigInteger e, Object key) {
        RSAKeyPairGenerator rsa = new RSAKeyPairGenerator();
        rsa.init(new RSAKeyGenerationParameters(e, r, 1024, 80));
        MLKEMKeyPairGenerator kem = new MLKEMKeyPairGenerator();
        kem.init(new MLKEMKeyGenerationParameters(r, MLKEMParameters.ml_kem_768));
        SLHDSAKeyPairGenerator slh = new SLHDSAKeyPairGenerator();
        slh.init(new SLHDSAKeyGenerationParameters(r, SLHDSAParameters.sha2_128s));
        new ECKeyPairGenerator();
        new Ed448KeyPairGenerator();
        new MLKEMExtractor(key);
    }
}
