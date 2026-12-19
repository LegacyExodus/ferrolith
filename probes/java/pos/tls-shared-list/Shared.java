import javax.net.ssl.SSLParameters;

class Shared {
    private static final String[] GROUPS = {"x25519", "x25519", given(), com.acme.Groups.FIRST, "kyber"};

    void client(SSLParameters p) {
        p.setNamedGroups(GROUPS);
    }

    void server(SSLParameters p) {
        p.setNamedGroups(GROUPS);
    }
}
