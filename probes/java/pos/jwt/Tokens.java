import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

class Tokens {
    Object[] all(byte[] secret) {
        return new Object[] {
            SignatureAlgorithm.RS256,
            SignatureAlgorithm.HS512,
            SignatureAlgorithm.NONE,
            Jwts.SIG.ES384,
            Jwts.ENC.A256GCM,
            JWSAlgorithm.PS256,
            JWSAlgorithm.EdDSA,
            JWSAlgorithm.ES256K,
            JWSAlgorithm.Family.RSA,
            JWEAlgorithm.RSA1_5,
            JWEAlgorithm.RSA_OAEP,
            JWEAlgorithm.ECDH_ES_A128KW,
            JWEAlgorithm.PBES2_HS256_A128KW,
            JWEAlgorithm.DIR,
            EncryptionMethod.A128CBC_HS256,
            EncryptionMethod.XC20P,
            Algorithm.HMAC256(secret),
            Algorithm.RSA512(null, null),
            org.springframework.security.oauth2.jose.jws.MacAlgorithm.HS384,
        };
    }
}
