import java.security.MessageDigest;
import javax.crypto.Cipher;

class Unresolved {
  private String written = "MD5";
  String open = "MD5";
  private final String later;

  Unresolved(String later) {
    this.later = later;
    this.written = later;
  }

  void run(String name, Object any) throws Exception {
    MessageDigest.getInstance(name);
    MessageDigest.getInstance(pick());
    MessageDigest.getInstance(written);
    MessageDigest.getInstance(open);
    MessageDigest.getInstance(this.later);
    MessageDigest.getInstance(Elsewhere.DIGEST);
    MessageDigest.getInstance("SHA" + name);
    MessageDigest.getInstance("\u004dD5");
    MessageDigest.getInstance(DIGEST);
    for (String each : new String[] {"MD5"}) MessageDigest.getInstance(each);
    if (any instanceof String text) MessageDigest.getInstance(text);
    Cipher.getInstance("Camellia/CBC/PKCS5Padding");
  }
}
