package com.servet.authtests.support;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Reads and builds JWTs by hand (header.payload.signature, base64url, HMAC) — no JWT library, so the
 * tests do not share the API's assumptions. Forging is only possible with the API's secret (CI).
 */
public final class Jwt {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder D64 = Base64.getUrlDecoder();

    private Jwt() {
    }

    public static Map<String, Object> header(String token) {
        return decode(token.split("\\.")[0]);
    }

    public static Map<String, Object> payload(String token) {
        return decode(token.split("\\.")[1]);
    }

    /** Same signature, different payload: what an attacker can do without the secret. */
    public static String withPayload(String token, Map<String, Object> payload) {
        String[] parts = token.split("\\.");
        return parts[0] + "." + encode(payload) + "." + parts[2];
    }

    /** The classic "alg: none" attack: unsigned token. */
    public static String unsigned(Map<String, Object> payload) {
        return encode(Map.of("alg", "none", "typ", "JWT")) + "." + encode(payload) + ".";
    }

    /** A correctly signed HS256 token (needs the API's secret). */
    public static String sign(Map<String, Object> payload, String secret) {
        String unsigned = encode(Map.of("alg", "HS256")) + "." + encode(payload);
        return unsigned + "." + signature(unsigned, secret);
    }

    /** base64url(HMAC-SHA256(header.payload)) — the third part of an HS256 token. */
    static String signature(String headerDotPayload, String secret) {
        return B64.encodeToString(hmacSha256(headerDotPayload, secret));
    }

    /** Claims like the API's own access token for this user, valid for the given seconds. */
    public static Map<String, Object> accessClaims(String email, String role, long validSeconds) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("sub", email);
        claims.put("type", "access");
        claims.put("role", role);
        claims.put("iat", now - 60);
        claims.put("exp", now + validSeconds);
        return claims;
    }

    private static Map<String, Object> decode(String part) {
        try {
            return JSON.readValue(D64.decode(part), new TypeReference<>() { });
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("Not a JWT part", e);
        }
    }

    private static String encode(Map<String, Object> json) {
        try {
            return B64.encodeToString(JSON.writeValueAsBytes(json));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] hmacSha256(String data, String secret) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
