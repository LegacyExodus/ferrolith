import static java.security.MessageDigest.getInstance;
import javax.crypto.*;

class OnDemand {
  void run() throws Exception {
    Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
    getInstance("MD5");
    Signature.getInstance("SHA1withDSA"); // its package is not imported
  }
}
