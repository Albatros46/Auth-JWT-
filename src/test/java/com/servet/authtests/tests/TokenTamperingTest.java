package com.servet.authtests.tests;

import static org.assertj.core.api.Assumptions.assumeThat;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.servet.authtests.config.ApiConfig;
import com.servet.authtests.model.Session;
import com.servet.authtests.support.Jwt;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;

/**
 * Attacks on the token itself. The first group needs no secret (what any attacker can do). The second
 * group signs tokens with the API's secret — only possible in CI, where the workflow sets JWT_SECRET —
 * and starts with a POSITIVE control: a correctly forged token must work, otherwise a 401 in the other
 * tests would prove nothing.
 */
@Epic("Spotify Clone API security")
@Feature("Token tampering")
class TokenTamperingTest extends SecurityTest {

    private final Session user = auth.newUser();

    @Test
    void the_original_token_works() {
        auth.meWithToken(user.accessToken()).then().statusCode(200);
    }

    @Test
    void payload_changed_to_admin_with_the_old_signature_is_rejected() {
        Map<String, Object> payload = new HashMap<>(Jwt.payload(user.accessToken()));
        payload.put("role", "ADMIN");

        auth.meWithToken(Jwt.withPayload(user.accessToken(), payload)).then().statusCode(401);
    }

    @Test
    void longer_lifetime_with_the_old_signature_is_rejected() {
        Map<String, Object> payload = new HashMap<>(Jwt.payload(user.accessToken()));
        payload.put("exp", ((Number) payload.get("exp")).longValue() + 365L * 24 * 3600);

        auth.meWithToken(Jwt.withPayload(user.accessToken(), payload)).then().statusCode(401);
    }

    @Test
    void unsigned_alg_none_token_is_rejected() {
        auth.meWithToken(Jwt.unsigned(Jwt.payload(user.accessToken()))).then().statusCode(401);
    }

    @Test
    void token_signed_with_another_secret_is_rejected() {
        String forged = Jwt.sign(Jwt.accessClaims(user.email(), "USER", 600),
                "an-attackers-guess-at-the-secret-0123456789");

        auth.meWithToken(forged).then().statusCode(401);
    }

    @Test
    void refresh_token_is_not_accepted_as_access_token() {
        auth.meWithToken(user.refreshToken()).then().statusCode(401);
    }

    @ParameterizedTest(name = "Authorization: \"{0}\" -> 401")
    @ValueSource(strings = { "Bearer", "Bearer ", "bearer TOKEN", "TOKEN", "Basic TOKEN", "Bearer TOKEN extra",
            "Bearer not.a.jwt" })
    void malformed_authorization_headers_are_rejected(String header) {
        auth.me(header.replace("TOKEN", user.accessToken())).then().statusCode(401);
    }

    // ----------------------------------------------- with the API's secret (CI only)

    @Test
    void control_a_correctly_forged_token_is_accepted() {
        String secret = secret();

        auth.meWithToken(Jwt.sign(Jwt.accessClaims(user.email(), "USER", 600), secret)).then().statusCode(200);
    }

    @Test
    void validly_signed_but_expired_token_is_rejected() {
        String secret = secret();

        auth.meWithToken(Jwt.sign(Jwt.accessClaims(user.email(), "USER", -10), secret)).then().statusCode(401);
    }

    @Test
    void validly_signed_token_for_an_unknown_user_is_rejected() {
        String secret = secret();

        auth.meWithToken(Jwt.sign(Jwt.accessClaims("ghost@example.com", "USER", 600), secret)).then().statusCode(401);
    }

    @Test
    void validly_signed_token_without_type_claim_is_rejected() {
        Map<String, Object> claims = new HashMap<>(Jwt.accessClaims(user.email(), "USER", 600));
        claims.remove("type");

        auth.meWithToken(Jwt.sign(claims, secret())).then().statusCode(401);
    }

    /** The role in the token is NOT trusted: the API loads the role from the database. */
    @Test
    void validly_signed_role_admin_claim_does_not_make_a_user_admin() {
        Session owner = auth.newUser();
        long songId = resources.uploadSong(owner.accessToken(), "Owned song");
        String fakeAdmin = Jwt.sign(Jwt.accessClaims(user.email(), "ADMIN", 600), secret());

        resources.deleteSong(fakeAdmin, songId).then().statusCode(403);
    }

    private static String secret() {
        assumeThat(ApiConfig.jwtSecret()).as("JWT_SECRET not set: forging tests run in CI").isPresent();
        return ApiConfig.jwtSecret().orElseThrow();
    }
}
