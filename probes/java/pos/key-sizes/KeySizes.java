import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.KeyGenerator;

class KeySizes {
  private static final int BITS = 3_072;
  private KeyPairGenerator field;

  void rsa() throws Exception {
    KeyPairGenerator a = KeyPairGenerator.getInstance("RSA"); // plain
    a.initialize(1024, new java.security.SecureRandom());
    KeyPairGenerator b = KeyPairGenerator.getInstance("RSA"); // constant
    b.initialize(BITS);
    KeyPairGenerator c = KeyPairGenerator.getInstance("RSA"); // spec
    c.initialize(new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4));
    KeyPairGenerator d = KeyPairGenerator.getInstance("RSA"); // never sized
    d.generateKeyPair();
    KeyPairGenerator e = KeyPairGenerator.getInstance("RSA"); // sized twice
    e.initialize(1024);
    e.initialize(2048);
    this.field = KeyPairGenerator.getInstance("DSA"); // field
    field.initialize(2048);
  }

  void two(boolean x, int n) throws Exception {
    KeyPairGenerator g = null;
    if (x) {
      g = KeyPairGenerator.getInstance("RSA"); // one of two
    } else {
      g = KeyPairGenerator.getInstance("DSA"); // two of two
    }
    g.initialize(2048);
    KeyPairGenerator h = KeyPairGenerator.getInstance("RSA"); // parameter
    h.initialize(n);
    KeyPairGenerator i = null;
    i = KeyPairGenerator.getInstance("RSA"); // null first
    i.initialize(2048);
    int bits = 1024;
    bits++;
    KeyPairGenerator j = KeyPairGenerator.getInstance("RSA"); // counted up
    j.initialize(bits);
    KeyPairGenerator k = KeyPairGenerator.getInstance("XDH"); // a signature's set
    k.initialize(NamedParameterSpec.ED25519);
  }

  void curves() throws Exception {
    KeyPairGenerator a = KeyPairGenerator.getInstance("EC"); // named
    ECGenParameterSpec spec = new ECGenParameterSpec("secp384r1");
    a.initialize(spec);
    KeyPairGenerator b = KeyPairGenerator.getInstance("EC"); // by size
    b.initialize(256);
    KeyPairGenerator c = KeyPairGenerator.getInstance("EC"); // no id
    c.initialize(new ECGenParameterSpec("sect283k1"));
    KeyPairGenerator d = KeyPairGenerator.getInstance("EC"); // not set
    KeyPairGenerator e = KeyPairGenerator.getInstance("XDH"); // x25519
    e.initialize(NamedParameterSpec.X25519);
    KeyPairGenerator f = KeyPairGenerator.getInstance("EdDSA"); // unset
    KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM"); // set
    g.initialize(NamedParameterSpec.ML_KEM_768);
    KeyPairGenerator h = KeyPairGenerator.getInstance("ML-DSA"); // wrong set
    h.initialize(new NamedParameterSpec("X25519"));
    KeyPairGenerator i = KeyPairGenerator.getInstance("ML-DSA-65"); // fixed
  }

  void secret() throws Exception {
    KeyGenerator a = KeyGenerator.getInstance("AES"); // aes
    a.init(256);
    KeyGenerator b = KeyGenerator.getInstance("AES"); // odd size
    b.init(512);
    KeyGenerator c = KeyGenerator.getInstance("HmacSHA256"); // hmac
    c.init(128);
    KeyGenerator d = KeyGenerator.getInstance("AES"); // other method
    d.initialize(128);
  }

  void otherFamily() throws Exception {
    KeyPairGenerator a = KeyPairGenerator.getInstance("ML-KEM"); // not X25519
    a.initialize(NamedParameterSpec.X25519);
  }
}
