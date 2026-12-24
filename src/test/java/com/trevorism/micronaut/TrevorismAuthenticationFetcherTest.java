package com.trevorism.micronaut;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.trevorism.JwksKeyCache;
import com.trevorism.JwksSource;
import com.trevorism.TokenVerifier;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import io.micronaut.http.HttpMethod;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.simple.SimpleHttpRequest;
import io.micronaut.security.authentication.Authentication;
import org.junit.jupiter.api.Test;
import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.io.IOException;
import java.lang.reflect.Field;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class TrevorismAuthenticationFetcherTest {

    private static final KeyPair PUBLISHED = Jwts.SIG.RS256.keyPair().build();
    private static final KeyPair UNPUBLISHED = Jwts.SIG.RS256.keyPair().build();
    private static final RsaPublicJwk PUBLISHED_JWK = Jwks.builder().key((RSAPublicKey) PUBLISHED.getPublic()).idFromThumbprint().algorithm("RS256").publicKeyUse("sig").build();
    private static final String KEY_SET = "{\"keys\":[" + Jwks.json(PUBLISHED_JWK) + "]}";

    @Test
    void testFetchAuthentication() throws Exception {
        TrevorismAuthenticationFetcher trevorismAuthenticationFetcher = createFetcher();
        SimpleHttpRequest<String> simpleHttpRequest = new SimpleHttpRequest<>(HttpMethod.GET, "/", "");
        String token = "ey...";
        simpleHttpRequest.header("Authorization", "bearer " + token);

        Publisher<Authentication> publisher = trevorismAuthenticationFetcher.fetchAuthentication(simpleHttpRequest);
        StepVerifier.create(publisher).expectComplete().verify();
    }

    @Test
    void testFetchAuthenticationWithRoleClaim() throws Exception {
        Publisher<Authentication> publisher = fetchWithClaims(Map.of("role", "user", "dbId", "123", "entityType", "user"));

        StepVerifier.create(publisher)
                .assertNext(authentication -> {
                    assertEquals("me@trevorism.com", authentication.getName());
                    assertEquals(1, authentication.getRoles().size());
                    assertTrue(authentication.getRoles().contains("user"));
                    assertEquals("user", authentication.getAttributes().get("type"));
                })
                .expectComplete()
                .verify();
    }

    @Test
    void testTokenWithoutARoleIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        String token = createRs256Token(PUBLISHED, Map.of("dbId", "123", "entityType", "refresh"), Instant.now().plusSeconds(300));
        assertRejectedQuietly(withAuthorizationHeader("bearer " + token));
    }

    @Test
    void testMalformedBearerTokenIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        assertRejectedQuietly(withAuthorizationHeader("bearer garbage"));
    }

    @Test
    void testMalformedSessionCookieIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        SimpleHttpRequest<String> request = new SimpleHttpRequest<>(HttpMethod.GET, "/", "");
        request.cookie(Cookie.of("session", "garbage"));
        assertRejectedQuietly(request);
    }

    @Test
    void testEmptyBearerTokenIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        assertRejectedQuietly(withAuthorizationHeader("bearer "));
    }

    @Test
    void testExpiredTokenIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        String expiredToken = createRs256Token(PUBLISHED, Map.of("role", "admin"), Instant.now().minusSeconds(3600));
        assertRejectedQuietly(withAuthorizationHeader("bearer " + expiredToken));
    }

    @Test
    void testRs256TokenSignedByAPublishedKeyIsAuthenticated() throws Exception {
        String token = createRs256Token(PUBLISHED, Map.of("role", "user", "dbId", "123"), Instant.now().plusSeconds(300));
        Publisher<Authentication> publisher = createFetcher().fetchAuthentication(withAuthorizationHeader("bearer " + token));

        StepVerifier.create(publisher)
                .assertNext(authentication -> {
                    assertEquals("me@trevorism.com", authentication.getName());
                    assertEquals(List.of("user"), List.copyOf(authentication.getRoles()));
                    assertEquals("123", authentication.getAttributes().get("id"));
                    assertEquals("https://trevorism.com", authentication.getAttributes().get("issuer"));
                })
                .expectComplete()
                .verify();
    }

    @Test
    void testRs256SessionCookieIsAuthenticated() throws Exception {
        SimpleHttpRequest<String> request = new SimpleHttpRequest<>(HttpMethod.GET, "/", "");
        request.cookie(Cookie.of("session", createRs256Token(PUBLISHED, Map.of("role", "admin"), Instant.now().plusSeconds(300))));

        StepVerifier.create(createFetcher().fetchAuthentication(request))
                .assertNext(authentication -> assertTrue(authentication.getRoles().contains("admin")))
                .expectComplete()
                .verify();
    }

    @Test
    void testRs256TokenSignedByAnUnpublishedKeyIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        String forgedToken = createRs256Token(UNPUBLISHED, Map.of("role", "admin"), Instant.now().plusSeconds(300));
        assertRejectedQuietly(withAuthorizationHeader("bearer " + forgedToken));
    }

    @Test
    void testHs512TokenIsAnonymousAndLoggedAtDebugWithoutStackTrace() throws Exception {
        String legacyToken = createHs512Token(Map.of("role", "admin"), Instant.now().plusSeconds(300));
        assertRejectedQuietly(withAuthorizationHeader("bearer " + legacyToken));
    }

    @Test
    void testATokenArrivingWhileTheKeySetLoadsWaitsForItInsteadOfBeingRejected() throws Exception {
        CountDownLatch keySetServed = new CountDownLatch(1);
        TrevorismAuthenticationFetcher fetcher = createFetcher(() -> {
            awaitQuietly(keySetServed);
            return KEY_SET;
        });
        String token = createRs256Token(PUBLISHED, Map.of("role", "user"), Instant.now().plusSeconds(300));

        CompletableFuture<Authentication> authentication = Mono.from(fetcher.fetchAuthentication(withAuthorizationHeader("bearer " + token))).toFuture();

        assertFalse(authentication.isDone());
        Thread.sleep(JwksKeyCache.UNUSABLE_WAIT.toMillis() + 500);
        keySetServed.countDown();
        assertEquals("me@trevorism.com", authentication.get(5, TimeUnit.SECONDS).getName());
    }

    @Test
    void testATokenIsRejectedWithAWarningWhenTheKeySetNeverLoads() throws Exception {
        TrevorismAuthenticationFetcher fetcher = createFetcher(() -> {
            throw new IOException("auth is unreachable");
        });
        fetcher.keySetWait = Duration.ofMillis(300);
        String token = createRs256Token(PUBLISHED, Map.of("role", "user"), Instant.now().plusSeconds(300));

        List<ILoggingEvent> events = captureLogs(() ->
                StepVerifier.create(fetcher.fetchAuthentication(withAuthorizationHeader("bearer " + token))).expectComplete().verify(Duration.ofSeconds(10)));

        assertEquals(1, events.size());
        assertEquals(Level.WARN, events.get(0).getLevel());
        assertTrue(events.get(0).getFormattedMessage().contains("published key set is not loaded"));
        assertNull(events.get(0).getThrowableProxy());
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void assertRejectedQuietly(SimpleHttpRequest<String> request) throws Exception {
        assertRejectedQuietly(createFetcher(), request);
    }

    private void assertRejectedQuietly(TrevorismAuthenticationFetcher fetcher, SimpleHttpRequest<String> request) {
        List<ILoggingEvent> events = captureLogs(() ->
                StepVerifier.create(fetcher.fetchAuthentication(request)).expectComplete().verify());

        assertEquals(1, events.size());
        assertEquals(Level.DEBUG, events.get(0).getLevel());
        assertNull(events.get(0).getThrowableProxy());
    }

    private static List<ILoggingEvent> captureLogs(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(TrevorismAuthenticationFetcher.class.getName());
        Level originalLevel = logger.getLevel();
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.DEBUG);
        try {
            action.run();
            return List.copyOf(appender.list);
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(originalLevel);
        }
    }

    private static SimpleHttpRequest<String> withAuthorizationHeader(String value) {
        SimpleHttpRequest<String> request = new SimpleHttpRequest<>(HttpMethod.GET, "/", "");
        request.header("Authorization", value);
        return request;
    }

    private Publisher<Authentication> fetchWithClaims(Map<String, ?> claims) throws Exception {
        String token = createRs256Token(PUBLISHED, claims, Instant.now().plusSeconds(300));
        return createFetcher().fetchAuthentication(withAuthorizationHeader("bearer " + token));
    }

    private static TrevorismAuthenticationFetcher createFetcher() throws Exception {
        return createFetcher(() -> KEY_SET);
    }

    private static TrevorismAuthenticationFetcher createFetcher(JwksSource keySetSource) throws Exception {
        TrevorismAuthenticationFetcher fetcher = new TrevorismAuthenticationFetcher();
        JwksKeyCache keyCache = new JwksKeyCache(keySetSource, Clock.systemUTC());
        keyCache.preload();
        Field field = TrevorismAuthenticationFetcher.class.getDeclaredField("tokenVerifier");
        field.setAccessible(true);
        field.set(fetcher, new TokenVerifier(keyCache, Clock.systemUTC()));
        return fetcher;
    }

    private static String createRs256Token(KeyPair keyPair, Map<String, ?> claims, Instant expiration) {
        return Jwts.builder()
                .header().keyId(PUBLISHED_JWK.getId()).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .subject("me@trevorism.com")
                .issuer("https://trevorism.com")
                .audience().add("trevorism.com").and()
                .issuedAt(Date.from(expiration.minusSeconds(300)))
                .expiration(Date.from(expiration))
                .claims(claims)
                .signWith(keyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    private static String createHs512Token(Map<String, ?> claims, Instant expiration) {
        return Jwts.builder()
                .subject("me@trevorism.com")
                .issuer("https://trevorism.com")
                .issuedAt(Date.from(expiration.minusSeconds(600)))
                .expiration(Date.from(expiration))
                .claims(claims)
                .signWith(Jwts.SIG.HS512.key().build(), Jwts.SIG.HS512)
                .compact();
    }
}
