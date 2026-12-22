package com.trevorism.micronaut;

import com.sun.net.httpserver.HttpServer;
import com.trevorism.TokenVerifier;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class TokenVerifierFactoryTest {

    @Test
    void testPreloadsTheConfiguredKeySetBeforeAnyTokenArrives() throws Exception {
        KeyPair keyPair = Jwts.SIG.RS256.keyPair().build();
        RsaPublicJwk jwk = Jwks.builder().key((RSAPublicKey) keyPair.getPublic()).idFromThumbprint().algorithm("RS256").publicKeyUse("sig").build();
        byte[] body = ("{\"keys\":[" + Jwks.json(jwk) + "]}").getBytes(StandardCharsets.UTF_8);
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/.well-known/jwks.json", exchange -> {
            requests.incrementAndGet();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String jwksUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/.well-known/jwks.json";
            TokenVerifier tokenVerifier = new TokenVerifierFactory().tokenVerifier(name -> TokenVerifier.JWKS_URL_PROPERTY.equals(name) ? jwksUrl : null);
            Instant deadline = Instant.now().plusSeconds(5);
            while (!tokenVerifier.hasUsableKeys() && Instant.now().isBefore(deadline)) {
                Thread.sleep(10);
            }
            assertTrue(tokenVerifier.hasUsableKeys());
            assertEquals(1, requests.get());
        } finally {
            server.stop(0);
        }
    }
}
