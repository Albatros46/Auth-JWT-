package com.servet.authtests.tests;

import static io.restassured.module.jsv.JsonSchemaValidator.matchesJsonSchemaInClasspath;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import com.servet.authtests.model.Session;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;

@Epic("Spotify Clone API security")
@Feature("Error answers and security headers")
class ErrorResponseTest extends SecurityTest {

    @Test
    @Tag("smoke")
    void unauthenticated_request_gets_a_json_401_without_internals() {
        auth.me(null)
                .then().statusCode(401)
                .body(matchesJsonSchemaInClasspath("schemas/error.json")) // additionalProperties: false -> no "trace"
                .body("path", equalTo("/api/users/me"));
    }

    @Test
    @Tag("known-issue")
    @DisplayName("[KNOWN ISSUE SC-01] a 401 does not say which scheme to use (no WWW-Authenticate: Bearer)")
    void unauthorized_answer_names_the_bearer_scheme() {
        auth.me(null).then().statusCode(401).header("WWW-Authenticate", nullValue()); // RFC 6750: Bearer
    }

    @Test
    void responses_carry_the_basic_security_headers() {
        auth.me(null).then()
                .header("X-Content-Type-Options", "nosniff")
                .header("X-Frame-Options", "DENY");
    }

    @Test
    void token_answers_must_not_be_cached() {
        Session user = auth.newUser();

        auth.login(user.email(), user.password()).then().statusCode(200)
                .header("Cache-Control", org.hamcrest.Matchers.containsString("no-store"));
    }
}
