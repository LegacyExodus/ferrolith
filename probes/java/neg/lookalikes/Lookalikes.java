// Not java.security.Signature, nor javax.crypto.Mac.
import com.acme.Signature;
import java.security.KeyStore;
import java.util.Calendar;
import javax.crypto.Mac;

class Lookalikes<Mac> {
  static class Cipher {
    static Cipher getInstance(String name) {
      return null;
    }
  }

  void run() throws Exception {
    Cipher.getInstance("DES");
    Signature.getInstance("MD5withRSA");
    Mac.getInstance("HmacMD5");
    Calendar.getInstance("RSA");
    KeyStore.getInstance("PKCS12");
    com.acme.Cipher.getInstance("DES");
    other().getInstance("DES");
    getInstance("DES");
  }
}
