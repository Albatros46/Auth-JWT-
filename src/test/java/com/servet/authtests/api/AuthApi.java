package com.servet.authtests.api;

import static io.restassured.RestAssured.given;

import java.util.Map;
import java.util.UUID;

import com.servet.authtests.model.Session;
import com.servet.authtests.spec.Specs;

import io.restassured.response.Response;

/** The auth-related endpoints of the Spotify Clone API. Returns raw responses for status-code tests. */
public class AuthApi {

    public static final String PASSWORD = "Auth-Test-2026!";

    public Response register(Object body) {
        return given().spec(Specs.json()).body(body).post("/api/auth/register");
    }

    public Response login(String email, String password) {
        return given().spec(Specs.json()).body(Map.of("email", email, "password", password)).post("/api/auth/login");
    }

    public Response refresh(String refreshToken) {
        return given().spec(Specs.json()).body(Map.of("refreshToken", refreshToken)).post("/api/auth/refresh");
    }

    public Response logout(String accessToken) {
        return given().spec(Specs.noBody()).header("Authorization", "Bearer " + accessToken).post("/api/auth/logout");
    }

    public Response me(String authorizationHeader) {
        var request = given().spec(Specs.noBody());
        if (authorizationHeader != null) {
            request.header("Authorization", authorizationHeader);
        }
        return request.get("/api/users/me");
    }

    public Response meWithToken(String accessToken) {
        return me("Bearer " + accessToken);
    }

    public Response changePassword(String accessToken, String oldPassword, String newPassword) {
        return given().spec(Specs.json()).header("Authorization", "Bearer " + accessToken)
                .body(Map.of("oldPassword", oldPassword, "newPassword", newPassword))
                .put("/api/users/me/password");
    }

    public Response changeProfile(String accessToken, String name, String email) {
        return given().spec(Specs.json()).header("Authorization", "Bearer " + accessToken)
                .body(Map.of("name", name, "email", email)).put("/api/users/me");
    }

    /** Registers a fresh user. Users cannot be deleted through the API, hence the recognisable prefix. */
    public Session newUser() {
        String email = "authtest-" + UUID.randomUUID().toString().substring(0, 12) + "@example.com";
        Response response = register(Map.of("name", "Auth Tester", "email", email, "password", PASSWORD));
        if (response.statusCode() != 201) {
            throw new IllegalStateException("Could not register a test user: " + response.statusCode());
        }
        return new Session(response.jsonPath().getLong("id"), email, PASSWORD,
                response.path("accessToken"), response.path("refreshToken"));
    }
}
