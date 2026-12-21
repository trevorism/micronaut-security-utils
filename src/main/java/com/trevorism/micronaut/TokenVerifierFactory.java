package com.trevorism.micronaut;

import com.trevorism.PropertiesProvider;
import com.trevorism.TokenVerifier;
import io.micronaut.context.annotation.Factory;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Factory
public class TokenVerifierFactory {

    private static final Logger log = LoggerFactory.getLogger(TokenVerifierFactory.class.getName());

    @Singleton
    public TokenVerifier tokenVerifier(PropertiesProvider propertiesProvider) {
        TokenVerifier tokenVerifier = TokenVerifier.create(propertiesProvider);
        if (!tokenVerifier.acceptsLegacyTokens()) {
            log.warn(SecurityConstants.Messages.LEGACY_TOKENS_REFUSED);
        }
        return tokenVerifier;
    }
}
