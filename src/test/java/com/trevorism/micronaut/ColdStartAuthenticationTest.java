package com.trevorism.micronaut;

import com.trevorism.JwksKeyCache;
import com.trevorism.TokenVerifier;
import com.trevorism.secure.Roles;
import com.trevorism.secure.Secure;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

public class ColdStartAuthenticationTest {

    private static final String SPEC = "ColdStartAuthenticationTest";
    private static final KeyPair SIGNING_KEYS = Jwts.SIG.RS256.keyPair().build();
    private static final RsaPublicJwk PUBLISHED_JWK = Jwks.builder().key((RSAPublicKey) SIGNING_KEYS.getPublic()).idFromThumbprint().algorithm("RS256").publicKeyUse("sig").build();
    private static final String KEY_SET = "{\"keys\":[" + Jwks.json(PUBLISHED_JWK) + "]}";
    private static final CountDownLatch KEY_SET_SERVED = new CountDownLatch(1);

    @Test
    void testASecureRouteCalledBeforeTheKeySetLoadsIsServedOnceItLoads() throws Exception {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", SPEC));
             HttpClient client = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {

            CompletableFuture<String> response = Mono.from(client.retrieve(HttpRequest.GET("/cold").bearerAuth(userToken()))).toFuture();

            Thread.sleep(JwksKeyCache.UNUSABLE_WAIT.toMillis() + 500);
            assertFalse(response.isDone());
            KEY_SET_SERVED.countDown();
            assertEquals("served", response.get(10, TimeUnit.SECONDS));
        }
    }

    private static String userToken() {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(PUBLISHED_JWK.getId()).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .subject("me@trevorism.com")
                .issuer("https://trevorism.com")
                .audience().add("trevorism.com").and()
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(300)))
                .claims(Map.of("role", Roles.USER))
                .signWith(SIGNING_KEYS.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    @Factory
    @Requires(property = "spec.name", value = SPEC)
    static class SlowKeySetFactory {

        @Context
        @Replaces(value = TokenVerifier.class, factory = TokenVerifierFactory.class)
        TokenVerifier tokenVerifier() {
            JwksKeyCache keyCache = new JwksKeyCache(() -> {
                try {
                    KEY_SET_SERVED.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return KEY_SET;
            }, Clock.systemUTC());
            keyCache.preload();
            return new TokenVerifier(keyCache, Clock.systemUTC());
        }
    }

    @Controller("/cold")
    @Requires(property = "spec.name", value = SPEC)
    static class SecureController {

        @Get(produces = MediaType.TEXT_PLAIN)
        @Secure(Roles.USER)
        String get() {
            return "served";
        }
    }
}
