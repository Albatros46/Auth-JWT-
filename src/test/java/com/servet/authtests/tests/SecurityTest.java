package com.servet.authtests.tests;

import com.servet.authtests.api.AuthApi;
import com.servet.authtests.api.ResourceApi;

abstract class SecurityTest {

    protected static final AuthApi auth = new AuthApi();
    protected static final ResourceApi resources = new ResourceApi();
}
