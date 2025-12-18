package com.github.advancedsecurity.storageservice;

import java.util.Date;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import io.jsonwebtoken.Jwts;

import static org.hamcrest.Matchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

public class JwtTest {
	// Test-only secret - NOT FOR PRODUCTION USE
	private static final String TEST_JWT_SECRET = "NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc0ODE5OTMyNzQ4MTk5MzI3NDgxOTkzMjc=";
	
    @Test
	public void testJWT() {
		String token = generateJwtToken();
		assertThat(token != null, is(true));
		System.out.println(token);
	}

	private String generateJwtToken() {
		SecretKeySpec secretKey = new SecretKeySpec(TEST_JWT_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
		String token = Jwts.builder()
				.subject("githubMona")
				.expiration(new Date(2929, 11, 25))
				.issuer("ghasuser@githubtest.com")
				.claim("groups", new String[] { "user", "admin" })
                .signWith(secretKey)
                .compact();
		return token;
	}
}
