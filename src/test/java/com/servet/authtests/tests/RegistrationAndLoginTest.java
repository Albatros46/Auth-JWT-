package com.servet.authtests.tests;

import static io.restassured.module.jsv.JsonSchemaValidator.matchesJsonSchemaInClasspath;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItems;

import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import com.servet.authtests.api.AuthApi;
import com.servet.authtests.model.Session;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;

@Epic("Spotify Clone API security")
@Feature("Registration and login")
class RegistrationAndLoginTest extends SecurityTest {

    private static String email() {
        return "authtest-" + UUID.randomUUID().toString().substring(0, 12) + "@example.com";
    }

    @Test
    @Tag("smoke")
    void registration_returns_tokens_matching_the_schema_and_no_password() {
        String body = auth.register(Map.of("name", "Anna", "email", email(), "password", AuthApi.PASSWORD))
                .then().statusCode(201)
                .body(matchesJsonSchemaInClasspath("schemas/auth-response.json"))
                .extract().asString();

        assertThat(body).doesNotContain(AuthApi.PASSWORD).doesNotContainIgnoringCase("\"password\"");
    }

    @Test
    @DisplayName("privilege escalation: role ADMIN in the sign-up body is ignored")
    void client_cannot_choose_its_role() {
        auth.register(Map.of("name", "Mallory", "email", email(), "password", AuthApi.PASSWORD, "role", "ADMIN"))
                .then().statusCode(201).body("role", equalTo("USER"));
    }

    @Test
    void the_same_email_cannot_register_twice_in_any_letter_case() {
        Session first = auth.newUser();

        auth.register(Map.of("name", "Again", "email", first.email().toUpperCase(), "password", AuthApi.PASSWORD))
                .then().statusCode(409);
    }

    @Test
    void weak_and_invalid_input_is_rejected_with_every_field_error() {
        auth.register(Map.of("name", "Al", "email", "not-an-email", "password", "short"))
                .then().statusCode(400)
                .body(matchesJsonSchemaInClasspath("schemas/error.json"))
                .body("errors", hasItems("email: Email should be valid.",
                        "password: Password must be between 8 and 72 characters."));
    }

    @Test
    @Tag("smoke")
    void login_returns_a_new_token_pair() {
        Session user = auth.newUser();

        String access = auth.login(user.email(), user.password())
                .then().statusCode(200)
                .body(matchesJsonSchemaInClasspath("schemas/auth-response.json"))
                .extract().path("accessToken");

        assertThat(access).isNotEqualTo(user.accessToken());
    }

    @Test
    void login_ignores_the_letter_case_of_the_email() {
        Session user = auth.newUser();

        auth.login(user.email().toUpperCase(), user.password()).then().statusCode(200);
    }

    /** User enumeration: an attacker must not learn which e-mails are registered. */
    @Test
    void wrong_password_and_unknown_user_get_exactly_the_same_answer() {
        Session user = auth.newUser();

        var wrongPassword = auth.login(user.email(), "Wrong-Password-1").then().statusCode(401).extract();
        var unknownUser = auth.login(email(), "Wrong-Password-1").then().statusCode(401).extract();

        assertThat(wrongPassword.path("message").toString())
                .isEqualTo(unknownUser.path("message").toString())
                .isEqualTo("Invalid email or password");
    }

    @Test
    @Tag("known-issue")
    @DisplayName("[KNOWN ISSUE SC-04] no brute-force protection: 10 wrong passwords, then the right one still works")
    void repeated_failed_logins_are_throttled() {
        Session user = auth.newUser();

        for (int i = 0; i < 10; i++) {
            auth.login(user.email(), "guess-" + i).then().statusCode(401); // expected: 429 or a lockout at some point
        }
        auth.login(user.email(), user.password()).then().statusCode(200);
    }
}
