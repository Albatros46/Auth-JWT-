package com.servet.authtests.support;

import java.util.regex.Pattern;
import java.util.stream.Collectors;

import io.qameta.allure.Allure;
import io.restassured.filter.Filter;
import io.restassured.filter.FilterContext;
import io.restassured.response.Response;
import io.restassured.specification.FilterableRequestSpecification;
import io.restassured.specification.FilterableResponseSpecification;

/**
 * Every request / response goes into the Allure report with passwords and tokens replaced by ******.
 * In an auth test suite almost every body contains a secret, so this is not optional.
 */
public class SecretMaskingAllureFilter implements Filter {

    static final String MASK = "******";
    private static final Pattern SECRET_FIELDS = Pattern.compile(
            "(\"(?:password|oldPassword|newPassword|accessToken|refreshToken|token)\"\\s*:\\s*\")[^\"]*(\")");
    private static final Pattern JWT = Pattern.compile("[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]*");

    @Override
    public Response filter(FilterableRequestSpecification request, FilterableResponseSpecification response,
            FilterContext context) {
        Response result = context.next(request, response);
        String requestText = request.getMethod() + " " + request.getURI() + "\n"
                + request.getHeaders().asList().stream()
                        .map(h -> h.getName() + ": " + maskHeader(h.getName(), h.getValue()))
                        .collect(Collectors.joining("\n"))
                + (request.getBody() == null ? "" : "\n\n" + mask(String.valueOf((Object) request.getBody())));
        Allure.addAttachment("Request " + request.getMethod() + " " + request.getDerivedPath(), "text/plain", requestText);
        Allure.addAttachment("Response " + result.getStatusCode(), "text/plain",
                result.getStatusLine() + "\n\n" + mask(result.getBody().asString()));
        return result;
    }

    /** Masks secret JSON fields first, then anything that still looks like a JWT. */
    static String mask(String text) {
        if (text == null) {
            return "";
        }
        String fields = SECRET_FIELDS.matcher(text).replaceAll("$1" + MASK + "$2");
        return JWT.matcher(fields).replaceAll(MASK);
    }

    static String maskHeader(String name, String value) {
        return name.equalsIgnoreCase("Authorization") || name.equalsIgnoreCase("Cookie") ? MASK : value;
    }
}
