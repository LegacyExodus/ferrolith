import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.AESWrapPadEngine;
import org.bouncycastle.crypto.engines.TwofishEngine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CFBBlockCipher;
import org.bouncycastle.crypto.modes.OFBBlockCipher;
import org.bouncycastle.crypto.modes.SICBlockCipher;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

class Parts {
    private static final BlockCipher CIPHER = new AESEngine();

    void f(int bits) {
        new CFBBlockCipher(new AESEngine(), 8);
        new CFBBlockCipher(new AESEngine(), 128);
        new CFBBlockCipher(new AESEngine(), bits);
        new OFBBlockCipher(new AESEngine(), 8);
        new AESWrapPadEngine();
        new PaddedBufferedBlockCipher(new TwofishEngine());
        new JcaContentSignerBuilder("GOST3411withGOST3410");
        // It does not compile: a cipher is no digest.
        new HMac(new AESEngine());
    }

    static class Derived extends com.acme.Base {
        void f() {
            // `Base` may have a CIPHER of its own.
            new SICBlockCipher(CIPHER);
        }
    }
}
