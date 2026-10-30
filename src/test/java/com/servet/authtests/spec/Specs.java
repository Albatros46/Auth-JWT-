package com.servet.authtests.spec;

import com.servet.authtests.config.ApiConfig;
import com.servet.authtests.support.SecretMaskingAllureFilter;

import io.restassured.builder.RequestSpecBuilder;
import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;

/** No REST Assured console logging on purpose: it would print passwords and tokens into CI logs. */
public final class Specs {

    private Specs() {
    }

    public static RequestSpecification json() {
        return new RequestSpecBuilder()
                .setBaseUri(ApiConfig.BASE_URI)
                .setContentType(ContentType.JSON)
                .setAccept("application/json")
                .addFilter(new SecretMaskingAllureFilter())
                .build();
    }

    public static RequestSpecification noBody() {
        return new RequestSpecBuilder()
                .setBaseUri(ApiConfig.BASE_URI)
                .setAccept("application/json")
                .addFilter(new SecretMaskingAllureFilter())
                .build();
    }
}
