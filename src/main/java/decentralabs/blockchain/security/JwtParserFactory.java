package decentralabs.blockchain.security;

import io.jsonwebtoken.JwtParserBuilder;
import io.jsonwebtoken.Jwts;

/**
 * Creates JWT parsers with compression disabled. The backend consumes signed
 * claims and does not need compressed JWTs.
 */
public final class JwtParserFactory {

    private JwtParserFactory() {}

    public static JwtParserBuilder withoutCompression() {
        return Jwts.parser().zip().clear().and();
    }
}
