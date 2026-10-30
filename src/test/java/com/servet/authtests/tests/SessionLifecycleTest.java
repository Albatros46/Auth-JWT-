package com.servet.authtests.tests;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import com.servet.authtests.model.Session;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;

@Epic("Spotify Clone API security")
@Feature("Session lifecycle")
class SessionLifecycleTest extends SecurityTest {

    private final Session user = auth.newUser();

    @Test
    @Tag("smoke")
    void refresh_rotates_both_tokens() {
        var answer = auth.refresh(user.refreshToken()).then().statusCode(200).extract();

        assertThat(answer.path("refreshToken").toString()).isNotEqualTo(user.refreshToken());
        auth.meWithToken(answer.path("accessToken")).then().statusCode(200);
    }

    @Test
    @DisplayName("replay: a used refresh token is rejected (stolen-token detection)")
    void a_refresh_token_works_only_once() {
        auth.refresh(user.refreshToken()).then().statusCode(200);

        auth.refresh(user.refreshToken())
                .then().statusCode(401)
                .body("message", equalTo("Refresh token was already used or revoked"));
    }

    @Test
    void access_token_cannot_be_used_to_refresh() {
        auth.refresh(user.accessToken()).then().statusCode(401);
    }

    @Test
    void logout_revokes_the_refresh_token() {
        auth.logout(user.accessToken()).then().statusCode(200);

        auth.refresh(user.refreshToken()).then().statusCode(401);
    }

    @Test
    @Tag("known-issue")
    @DisplayName("[KNOWN ISSUE SC-02] the access token still works after logout (up to 30 minutes)")
    void logout_ends_the_access_token_too() {
        auth.logout(user.accessToken()).then().statusCode(200);

        auth.meWithToken(user.accessToken()).then().statusCode(200); // expected: 401
    }

    @Test
    void password_change_revokes_refresh_and_the_old_password() {
        auth.changePassword(user.accessToken(), user.password(), "Brand-New-Pass-9").then().statusCode(200);

        auth.refresh(user.refreshToken()).then().statusCode(401);
        auth.login(user.email(), user.password()).then().statusCode(401);
        auth.login(user.email(), "Brand-New-Pass-9").then().statusCode(200);
    }

    @Test
    @Tag("known-issue")
    @DisplayName("[KNOWN ISSUE SC-03] after a password change the old access token still works (up to 30 minutes)")
    void password_change_ends_existing_access_tokens() {
        auth.changePassword(user.accessToken(), user.password(), "Brand-New-Pass-9").then().statusCode(200);

        auth.meWithToken(user.accessToken()).then().statusCode(200); // expected: 401 — a thief keeps access
    }

    @Test
    void wrong_old_password_is_400_not_401() {
        auth.changePassword(user.accessToken(), "not-my-password", "Brand-New-Pass-9")
                .then().statusCode(400).body("message", equalTo("Old password is wrong"));
    }

    @Test
    void changing_the_email_ends_the_old_tokens() {
        auth.changeProfile(user.accessToken(), "Auth Tester", "moved-" + user.email()).then().statusCode(200);

        auth.meWithToken(user.accessToken()).then().statusCode(401);
        auth.refresh(user.refreshToken()).then().statusCode(401);
    }
}
