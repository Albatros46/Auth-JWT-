package com.servet.authtests.support;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** The hand-written JWT helper, checked against a token from jwt.io (HS256, secret "your-256-bit-secret"). */
@Tag("unit")
class JwtTest {

    private static final String JWT_IO_EXAMPLE = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
            + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    @Test
    void decodes_header_and_payload() {
        assertThat(Jwt.header(JWT_IO_EXAMPLE)).containsEntry("alg", "HS256");
        assertThat(Jwt.payload(JWT_IO_EXAMPLE)).containsEntry("name", "John Doe");
    }

    /** Same header + payload + secret as jwt.io must give exactly jwt.io's signature. */
    @Test
    void signs_exactly_like_the_reference_implementation() {
        String[] parts = JWT_IO_EXAMPLE.split("\\.");

        assertThat(Jwt.signature(parts[0] + "." + parts[1], "your-256-bit-secret")).isEqualTo(parts[2]);
        assertThat(Jwt.signature(parts[0] + "." + parts[1], "another-secret")).isNotEqualTo(parts[2]);
    }

    @Test
    void unsigned_token_has_alg_none_and_an_empty_signature() {
        String token = Jwt.unsigned(Map.of("sub", "x"));

        assertThat(Jwt.header(token)).containsEntry("alg", "none");
        assertThat(token).endsWith(".");
    }
}
