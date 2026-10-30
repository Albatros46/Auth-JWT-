package com.servet.authtests.tests;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Test;

import com.servet.authtests.model.Session;
import com.servet.authtests.support.Jwt;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;

/** What is inside the tokens: a JWT payload is only base64, anyone can read it. */
@Epic("Spotify Clone API security")
@Feature("Token structure")
class TokenStructureTest extends SecurityTest {

    private final Session user = auth.newUser();

    @Test
    void tokens_are_signed_with_an_hmac_algorithm_never_none() {
        assertThat(Jwt.header(user.accessToken()).get("alg")).isIn("HS256", "HS384", "HS512");
        assertThat(Jwt.header(user.refreshToken()).get("alg")).isIn("HS256", "HS384", "HS512");
    }

    @Test
    void payload_contains_only_the_expected_claims_and_nothing_secret() {
        Map<String, Object> payload = Jwt.payload(user.accessToken());

        assertThat(payload).containsOnlyKeys("jti", "sub", "type", "role", "iat", "exp");
        assertThat(payload).containsEntry("sub", user.email()).containsEntry("role", "USER");
        assertThat(payload.toString()).doesNotContain(user.password());
    }

    @Test
    void access_token_lives_30_minutes_and_refresh_token_7_days() {
        Map<String, Object> access = Jwt.payload(user.accessToken());
        Map<String, Object> refresh = Jwt.payload(user.refreshToken());

        assertThat(access).containsEntry("type", "access");
        assertThat(refresh).containsEntry("type", "refresh");
        assertThat(lifetime(access)).isEqualTo(30 * 60);
        assertThat(lifetime(refresh)).isEqualTo(7 * 24 * 60 * 60);
    }

    @Test
    void every_token_has_its_own_id() {
        assertThat(Jwt.payload(user.accessToken()).get("jti"))
                .isNotEqualTo(Jwt.payload(user.refreshToken()).get("jti"));
    }

    private static long lifetime(Map<String, Object> claims) {
        return ((Number) claims.get("exp")).longValue() - ((Number) claims.get("iat")).longValue();
    }
}
