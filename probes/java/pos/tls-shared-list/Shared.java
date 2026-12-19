import javax.net.ssl.SSLParameters;

class Shared {
    private static final String[] GROUPS = {"x25519", Shared.SAME, given(), com.acme.Groups.FIRST, "kyber"};

    private static final String SAME = "x25519";

    void client(SSLParameters p) {
        p.setNamedGroups(GROUPS);
    }

    void server(SSLParameters p) {
        p.setNamedGroups(GROUPS);
    }
}
