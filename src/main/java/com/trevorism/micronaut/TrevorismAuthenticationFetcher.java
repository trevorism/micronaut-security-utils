package com.trevorism.micronaut;

import com.trevorism.*;
import io.jsonwebtoken.JwtException;
import io.micronaut.http.HttpRequest;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.filters.AuthenticationFetcher;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

@Singleton
public class TrevorismAuthenticationFetcher implements AuthenticationFetcher<HttpRequest<?>> {

    private static final Logger log = LoggerFactory.getLogger(TrevorismAuthenticationFetcher.class.getName());
    private static final Duration KEY_SET_POLL_INTERVAL = Duration.ofMillis(100);

    @Inject
    private TokenVerifier tokenVerifier;

    Duration keySetWait = Duration.ofSeconds(5);

    @Override
    public Publisher<Authentication> fetchAuthentication(HttpRequest<?> request) {
        String sessionToken = getTokenFromSessionCookie(request);
        String bearerToken = getTokenFromBearerToken(request);
        if (bearerToken == null && sessionToken == null) {
            return Mono.empty();
        }
        String token = Objects.requireNonNullElse(bearerToken, sessionToken);
        if (tokenVerifier.hasUsableKeys()) {
            return authenticate(token);
        }
        return Flux.interval(Duration.ZERO, KEY_SET_POLL_INTERVAL)
                .filter(tick -> tokenVerifier.hasUsableKeys())
                .next()
                .timeout(keySetWait, Mono.empty())
                .then(Mono.defer(() -> authenticate(token)).subscribeOn(Schedulers.boundedElastic()));
    }

    private Mono<Authentication> authenticate(String token) {
        try {
            return Mono.just(publishToken(token));
        } catch (Exception e) {
            logRejection(e);
            return Mono.empty();
        }
    }

    private void logRejection(Exception e) {
        if (!tokenVerifier.hasUsableKeys()) {
            log.warn(SecurityConstants.Messages.TOKEN_REJECTED_BEFORE_KEY_SET_LOADED, describeFailure(e));
        } else if (e instanceof JwtException || e instanceof IllegalArgumentException) {
            log.debug(SecurityConstants.Messages.TOKEN_REJECTED, describeFailure(e));
        } else {
            log.warn(SecurityConstants.Messages.TOKEN_REJECTED, describeFailure(e));
            log.debug(SecurityConstants.Messages.TOKEN_REJECTION_DETAILS, e);
        }
    }

    private Authentication publishToken(String bearerToken) {
        ClaimProperties claimProperties = tokenVerifier.verify(bearerToken);
        Map<String, Object> claimMap = convertClaimsToMap(claimProperties);
        return Authentication.build(claimProperties.getSubject(), rolesFromClaims(claimProperties), claimMap);
    }

    private static List<String> rolesFromClaims(ClaimProperties claimProperties) {
        String role = claimProperties.getRole();
        return role == null ? List.of() : List.of(role);
    }

    private static String describeFailure(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
    }

    private String getTokenFromBearerToken(HttpRequest<?> request) {
        try {
            String authString = request.getHeaders().get(SecurityConstants.Http.AUTHORIZATION_HEADER);
            if (authString == null || !authString.toLowerCase().startsWith(SecurityConstants.Http.BEARER_PREFIX)) {
                return null;
            }
            return authString.substring(SecurityConstants.Http.BEARER_PREFIX.length());
        } catch (Exception ignored) {
            return null;
        }
    }

    private String getTokenFromSessionCookie(HttpRequest<?> request) {
        try {
            return request.getCookies().get(SecurityConstants.Http.SESSION_COOKIE).getValue();
        } catch (Exception ignored) {
            return null;
        }
    }

    private Map<String, Object> convertClaimsToMap(ClaimProperties claimProperties) {
        Map<String, Object> claimMap = new HashMap<>();
        addIfNotNull(claimMap, SecurityConstants.Claims.ISSUER, claimProperties.getIssuer());
        addIfNotNull(claimMap, SecurityConstants.Claims.AUDIENCE, claimProperties.getAudience());
        addIfNotNull(claimMap, SecurityConstants.Claims.SUBJECT, claimProperties.getSubject());
        addIfNotNull(claimMap, SecurityConstants.Claims.ID, claimProperties.getId());
        addIfNotNull(claimMap, SecurityConstants.Claims.TYPE, claimProperties.getType());
        addIfNotNull(claimMap, SecurityConstants.Claims.TENANT, claimProperties.getTenant());
        addIfNotNull(claimMap, SecurityConstants.Claims.PERMISSIONS, claimProperties.getPermissions());
        return claimMap;
    }

    private void addIfNotNull(Map<String, Object> claimMap, String key, Object value) {
        if(value != null) {
            claimMap.put(key, value);
        }
    }

    @Override
    public int getOrder() {
        return -1000;
    }
}
