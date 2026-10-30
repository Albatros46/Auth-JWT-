package com.servet.authtests.model;

/** A registered user with their tokens. toString hides password and tokens (logs, assertion messages). */
public record Session(long id, String email, String password, String accessToken, String refreshToken) {

    @Override
    public String toString() {
        return "Session[id=" + id + ", email=" + email + ", password=******, tokens=******]";
    }
}
