import java.security.MessageDigest;

interface Algs {
  String STRONG = "SHA-512";
}

class Constants {
  public static final String WEAK = "MD5";
  private String quiet = "SHA-224";
  static final String FAMILY = "SHA";

  void run() throws Exception {
    MessageDigest.getInstance("MD2");
    MessageDigest.getInstance(this.quiet);
    MessageDigest.getInstance(Algs.STRONG);
    MessageDigest.getInstance(FAMILY + "-" + "256");
    MessageDigest.getInstance(Constants.FAMILY /* SHA-1 */);
    String local = "SHA-384";
    MessageDigest.getInstance((String) local);
    String quiet = "SHA-512/256";
    MessageDigest.getInstance(this.quiet /* not the local */);
  }

  void hides() throws Exception {
    MessageDigest.getInstance(WEAK); // the field
    String WEAK = "SHA3-256";
    MessageDigest.getInstance(WEAK); // the local
  }

  class Inner extends Thread {
    void go() throws Exception {
      MessageDigest.getInstance(WEAK); // perhaps Thread's
    }
  }
}
