package com.servet.authtests.support;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class SecretMaskingAllureFilterTest {

    private static final String JWT = "eyJhbGciOiJIUzUxMiJ9.eyJzdWIiOiJhQGIuY29tIn0.c2lnbmF0dXJlLXZhbHVlLTEyMzQ1";

    @Test
    void secret_fields_are_masked() {
        String masked = SecretMaskingAllureFilter.mask("{\"email\":\"a@b.com\",\"password\":\"p1\","
                + "\"oldPassword\":\"p2\",\"newPassword\":\"p3\",\"accessToken\":\"" + JWT
                + "\",\"refreshToken\":\"" + JWT + "\"}");

        assertThat(masked).contains("\"email\":\"a@b.com\"").doesNotContain("p1").doesNotContain("p2")
                .doesNotContain("p3").doesNotContain(JWT);
    }

    @Test
    void a_jwt_outside_a_known_field_is_masked_too() {
        assertThat(SecretMaskingAllureFilter.mask("token was " + JWT + " here")).isEqualTo("token was ****** here");
    }

    @Test
    void authorization_header_is_masked() {
        assertThat(SecretMaskingAllureFilter.maskHeader("Authorization", "Bearer " + JWT)).isEqualTo("******");
        assertThat(SecretMaskingAllureFilter.maskHeader("Accept", "application/json")).isEqualTo("application/json");
    }
}
