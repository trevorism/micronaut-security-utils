package com.trevorism.micronaut;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.trevorism.TokenVerifier;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class TokenVerifierFactoryTest {

    private static final String SIGNING_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg==";

    @Test
    void testWarnsOnceWhenLegacyTokensAreRefused() {
        ListAppender<ILoggingEvent> events = new ListAppender<>();
        TokenVerifier tokenVerifier = captureLogs(events, () -> new TokenVerifierFactory().tokenVerifier(name -> null));

        assertFalse(tokenVerifier.acceptsLegacyTokens());
        assertEquals(1, events.list.size());
        assertEquals(Level.WARN, events.list.get(0).getLevel());
        assertEquals(SecurityConstants.Messages.LEGACY_TOKENS_REFUSED, events.list.get(0).getFormattedMessage());
    }

    @Test
    void testStaysQuietWhenLegacyTokensAreAccepted() {
        ListAppender<ILoggingEvent> events = new ListAppender<>();
        TokenVerifier tokenVerifier = captureLogs(events, () -> new TokenVerifierFactory().tokenVerifier(name -> SecurityConstants.Config.SIGNING_KEY.equals(name) ? SIGNING_KEY : null));

        assertTrue(tokenVerifier.acceptsLegacyTokens());
        assertEquals(List.of(), events.list);
    }

    private static TokenVerifier captureLogs(ListAppender<ILoggingEvent> appender, Supplier<TokenVerifier> action) {
        Logger logger = (Logger) LoggerFactory.getLogger(TokenVerifierFactory.class.getName());
        appender.start();
        logger.addAppender(appender);
        try {
            return action.get();
        } finally {
            logger.detachAppender(appender);
        }
    }
}
