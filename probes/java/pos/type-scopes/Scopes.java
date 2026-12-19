import com.acme.Algs;
import com.acme.Suites;
import java.security.MessageDigest;

class Scopes {
    static class Holder {
        // Not in scope in Scopes: there, Algs is com.acme's.
        static class Algs {
            static final String ALG = "MD5";
        }

        Object inside() throws Exception {
            return MessageDigest.getInstance(Algs.ALG);
        }
    }

    Object imported() throws Exception {
        return MessageDigest.getInstance(Algs.ALG);
    }

    void local() throws Exception {
        MessageDigest.getInstance(Suites.ALG);
        class Suites {
            static final String ALG = "SHA-1";
        }
        MessageDigest.getInstance(Suites.ALG);
    }

    Object afterLocal() throws Exception {
        return MessageDigest.getInstance(Suites.ALG);
    }

    static class Own {
        static final String ALG = "SHA-256";
    }

    // A class that extends another may inherit its own `Own`.
    static class Child extends com.acme.Base {
        Object call() throws Exception {
            return MessageDigest.getInstance(Own.ALG);
        }
    }

    static final String NAME = "SHA-384";

    record Part(String NAME) {}

    Object besideRecord() throws Exception {
        return MessageDigest.getInstance(NAME);
    }
}
