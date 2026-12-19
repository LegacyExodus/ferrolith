import javax.net.ssl.SSLContext;

class Contexts {
    static final String OLD = "TLSv1.1";

    void f(String name) throws Exception {
        SSLContext.getInstance("TLSv1.2");
        SSLContext.getInstance(OLD, "SunJSSE");
        SSLContext.getInstance("sslv3");
        SSLContext.getInstance("DTLSv1.2");
        SSLContext.getInstance("TLSv1.3");
        SSLContext.getInstance(name);
        SSLContext.getInstance("GMTLS");
        // These name no version: the provider's defaults.
        SSLContext.getInstance("TLS");
        SSLContext.getInstance("SSL");
        SSLContext.getInstance("Default");
        SSLContext.getDefault();
    }
}
