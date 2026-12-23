package com.trevorism.micronaut;

import com.trevorism.TokenVerifier;
import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

public class TokenVerifierWiringTest {

    @Test
    void testTheFetcherIsGivenTheFactoryVerifier() throws Exception {
        try (ApplicationContext context = ApplicationContext.run()) {
            TrevorismAuthenticationFetcher fetcher = context.getBean(TrevorismAuthenticationFetcher.class);
            Field field = TrevorismAuthenticationFetcher.class.getDeclaredField("tokenVerifier");
            field.setAccessible(true);
            assertSame(context.getBean(TokenVerifier.class), field.get(fetcher));
        }
    }

    @Test
    void testTheVerifierIsCreatedAtStartupSoItsKeysLoadBeforeTheFirstRequest() {
        try (ApplicationContext context = ApplicationContext.run()) {
            assertFalse(context.getActiveBeanRegistrations(TokenVerifier.class).isEmpty());
        }
    }
}
