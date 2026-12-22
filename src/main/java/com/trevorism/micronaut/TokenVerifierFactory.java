package com.trevorism.micronaut;

import com.trevorism.PropertiesProvider;
import com.trevorism.TokenVerifier;
import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Factory;

@Factory
public class TokenVerifierFactory {

    @Context
    public TokenVerifier tokenVerifier(PropertiesProvider propertiesProvider) {
        return TokenVerifier.create(propertiesProvider);
    }
}
