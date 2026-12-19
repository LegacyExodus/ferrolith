import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.MD5Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.encodings.PKCS1Encoding;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.SICBlockCipher;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.PSSSigner;
import org.bouncycastle.crypto.signers.RSADigestSigner;

class Wrappers {
    void f(BlockCipher given, Digest d) {
        GCMBlockCipher.newInstance(AESEngine.newInstance());
        new PaddedBufferedBlockCipher(new CBCBlockCipher(new DESedeEngine()));
        new PaddedBufferedBlockCipher(new AESEngine());
        new AESEngine();
        BlockCipher held = new AESEngine();
        new SICBlockCipher(held);
        new GCMBlockCipher(given);
        new RFC3394WrapEngine(new AESEngine());
        new HMac(new SHA256Digest());
        new HMac(d);
        new CMac(new AESEngine());
        new HKDFBytesGenerator(new SHA256Digest());
        new PKCS5S2ParametersGenerator();
        new OAEPEncoding(new RSAEngine());
        new OAEPEncoding(new RSAEngine(), new SHA256Digest());
        new PKCS1Encoding(new RSAEngine());
        new PSSSigner(new RSAEngine(), new SHA256Digest(), 32);
        new RSADigestSigner(new MD5Digest());
        new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
    }
}
