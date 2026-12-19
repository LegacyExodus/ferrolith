import java.security.AlgorithmParameterGenerator;
import java.security.KeyFactory;
import java.security.Signature;
import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKeyFactory;

class Engines {
  void run() throws Exception {
    KeyAgreement.getInstance("ECDH");
    KeyAgreement.getInstance("X25519");
    KEM.getInstance("ML-KEM-1024");
    KDF.getInstance("HKDF-SHA256");
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
    SecretKeyFactory.getInstance("PBEWithMD5AndDES");
    SecretKeyFactory.getInstance("DES");
    KeyFactory.getInstance("RSA");
    KeyFactory.getInstance("EC");
    Signature.getInstance("SHA384withECDSA");
    Signature.getInstance("RSASSA-PSS");
    Signature.getInstance("Ed25519");
    AlgorithmParameterGenerator g = AlgorithmParameterGenerator.getInstance("DH");
    g.init(2048);
  }
}
