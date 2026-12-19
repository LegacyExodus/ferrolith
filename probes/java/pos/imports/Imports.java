package demo;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.Mac;

class Imports {
  void run() throws Exception {
    MessageDigest.getInstance("MD5");
    Cipher.getInstance("DESede/CBC/PKCS5Padding");
    Mac.getInstance("HmacSHA256", "SunJCE");
    java.security.MessageDigest.getInstance("sha-1");
    java.security . /* spaced */ Signature.getInstance("SHA256withRSA");
    Cipher.getInstance("AES");
    Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    (Cipher.getInstance(("AES/GCM/NoPadding"))).toString();
    Cipher.getInstance(/* why not */ "AES_256/CTR/NoPadding");
  }
}
