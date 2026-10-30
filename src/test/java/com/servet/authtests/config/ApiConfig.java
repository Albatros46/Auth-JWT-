package com.servet.authtests.config;

import java.util.Optional;

/**
 * The API under test runs separately (locally: mvn spring-boot:run in Spotify_Clone; in CI: started
 * by the workflow). JWT_SECRET is only needed for the tests that forge tokens; without it they are
 * skipped, never failed.
 */
public final class ApiConfig {

    public static final String BASE_URI = System.getProperty("baseUri", "http://localhost:8042");

    private ApiConfig() {
    }

    public static Optional<String> jwtSecret() {
        String secret = System.getenv("JWT_SECRET");
        return secret == null || secret.isBlank() ? Optional.empty() : Optional.of(secret);
    }
}
