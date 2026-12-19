import java.security.KeyStore;

class Stores {
    void f(String type) throws Exception {
        KeyStore.getInstance("JKS");
        KeyStore.getInstance("jceks");
        KeyStore.getInstance("BKS", "BC");
        KeyStore.getInstance(type);
        // These name no algorithm: the store or the JDK's settings decide.
        KeyStore.getInstance("PKCS12");
        KeyStore.getInstance("Windows-MY");
        KeyStore.getInstance(KeyStore.getDefaultType());
    }
}
