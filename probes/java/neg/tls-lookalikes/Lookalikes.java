import com.acme.SSLContext;
import javax.net.ssl.SSLSocket;

class Lookalikes {
    static class System {
        static void setProperty(String k, String v) {}
    }

    void f(com.acme.Api api, SSLSocket socket) throws Exception {
        // Another package's class.
        SSLContext.getInstance("TLSv1");
        // The file's own class.
        System.setProperty("https.protocols", "TLSv1");
        // Not names of TLS versions or suites.
        api.setProtocols(new String[] {"http", "ws"});
        api.setCipherSuites(new String[] {"first"});
        // Read, not set.
        socket.getEnabledProtocols();
        String s = "socket.setEnabledProtocols(new String[] {\"TLSv1\"})";
    }
}
