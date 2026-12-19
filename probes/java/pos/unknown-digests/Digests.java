import java.security.Signature;
import javax.crypto.Cipher;

class Digests {
    void all() throws Exception {
        Signature.getInstance("MD2withRSA");
        Signature.getInstance("MD5andSHA1withRSA");
        Signature.getInstance("GOST3411withECDSA");
        Signature.getInstance("NONEwithRSA");
        Signature.getInstance("SHA256withRSA");
        Cipher.getInstance("RSA/ECB/OAEPWithMD2AndMGF1Padding");
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Cipher.getInstance("PBEWithMD2AndDES");
    }
}
