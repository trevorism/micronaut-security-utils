package com.trevorism.micronaut;

import com.trevorism.secure.Permissions;
import com.trevorism.secure.Roles;
import io.micronaut.core.annotation.AnnotationValue;
import io.micronaut.security.authentication.Authentication;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

public class TrevorismSecurityRuleTest {

    @Test
    void getOrder() {
        assertEquals(-1000, new TrevorismSecurityRule().getOrder());
    }

    @Test
    void validateValidClaims() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                Map.of("value", Roles.USER)), new TestAuthentication(Roles.USER, "https://trevorism.com"));
        assertTrue(result);
    }

    @Test
    void validateInvalidClaims_WithBadIssuer() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                Map.of("value", Roles.ADMIN)), new TestAuthentication(Roles.USER, "https://trevorism"));
        assertFalse(result);
    }

    @Test
    void validateInvalidClaims_WithNoAuth() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                Map.of("value", Roles.ADMIN)), null);
        assertFalse(result);
    }

    @Test
    void validateInvalidClaims_WithNotEnoughPrivilege() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                Map.of("value", Roles.ADMIN)), new TestAuthentication(Roles.USER, "https://trevorism.com"));
        assertFalse(result);
    }

    @Test
    void validateValidSystemClaim_WithAllowInternal() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                Map.of("value", Roles.SYSTEM, "allowInternal", true)), new TestAuthentication(Roles.INTERNAL, "https://trevorism.com"));
        assertTrue(result);
    }

    @Test
    void validateValidClaimsValidAudience() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        rule.propertiesProvider = s -> "testAudienceGuid";
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                        Map.of("value", Roles.USER, "authorizeAudience", true)),
                new TestAuthentication(Roles.USER, "https://trevorism.com", "testAudienceGuid", null));
        assertTrue(result);
    }

    @Test
    void validateValidClaimsInvalidAudience() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        rule.propertiesProvider = s -> "testAudienceGuid";
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                        Map.of("value", Roles.USER, "authorizeAudience", true)),
                new TestAuthentication(Roles.USER, "https://trevorism.com", "invalid", null));
        assertFalse(result);
    }

    @Test
    void validateValidClaimsValidPermissions() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                        Map.of("value", Roles.USER, "permissions", Permissions.CREATE)),
                new TestAuthentication(Roles.USER, "https://trevorism.com", null, "CRUDE"));
        assertTrue(result);
    }

    @Test
    void validateValidClaimsInvalidPermissions() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                        Map.of("value", Roles.USER, "permissions", "CE")),
                new TestAuthentication(Roles.USER, "https://trevorism.com", null, "C"));
        assertFalse(result);
    }

    @Test
    void validateValidClaimsMissingPermissions() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                        Map.of("value", Roles.USER, "permissions", "CE")),
                new TestAuthentication(Roles.USER, "https://trevorism.com", null, null));
        assertTrue(result);
    }

    @Test
    void validateAdminBypassesPermissionCheck() {
        TrevorismSecurityRule rule = new TrevorismSecurityRule();
        boolean result = rule.validateClaims(new AnnotationValue<>("Secure",
                        Map.of("value", Roles.USER, "permissions", "CE")),
                new TestAuthentication(Roles.ADMIN, "https://trevorism.com", null, null));
        assertTrue(result);
    }

    @Test
    void systemTokenInsideTenantIsRefusedOnSystemRoute() {
        assertFalse(allows(Map.of("value", Roles.SYSTEM), tenantToken(Roles.SYSTEM)));
    }

    @Test
    void systemTokenInsideTenantPassesSystemRouteThatAllowsTenants() {
        assertTrue(allows(Map.of("value", Roles.SYSTEM, "allowTenant", true), tenantToken(Roles.SYSTEM)));
    }

    @Test
    void systemTokenOutsideTenantsPassesSystemRoute() {
        assertTrue(allows(Map.of("value", Roles.SYSTEM), new TestAuthentication(Roles.SYSTEM, ISSUER)));
    }

    @Test
    void internalTokenInsideTenantIsRefusedOnAdminRouteThatAllowsInternal() {
        assertFalse(allows(Map.of("value", Roles.ADMIN, "allowInternal", true), tenantToken(Roles.INTERNAL)));
    }

    @Test
    void internalTokenInsideTenantIsRefusedOnSystemRouteThatAllowsInternal() {
        assertFalse(allows(Map.of("value", Roles.SYSTEM, "allowInternal", true), tenantToken(Roles.INTERNAL)));
    }

    @Test
    void internalTokenOutsideTenantsPassesAdminRouteThatAllowsInternal() {
        assertTrue(allows(Map.of("value", Roles.ADMIN, "allowInternal", true), new TestAuthentication(Roles.INTERNAL, ISSUER)));
    }

    @Test
    void internalTokenInsideTenantPassesSystemRouteThatAllowsInternalAndTenants() {
        assertTrue(allows(Map.of("value", Roles.SYSTEM, "allowInternal", true, "allowTenant", true), tenantToken(Roles.INTERNAL)));
    }

    @Test
    void tokensInsideTenantStillPassUserAndTenantAdminRoutes() {
        assertTrue(allows(Map.of("value", Roles.TENANT_ADMIN), tenantToken(Roles.SYSTEM)));
        assertTrue(allows(Map.of("value", Roles.USER), tenantToken(Roles.USER)));
        assertTrue(allows(Map.of("value", Roles.USER, "allowInternal", true), tenantToken(Roles.INTERNAL)));
    }

    private static final String ISSUER = "https://trevorism.com";

    private static boolean allows(Map<CharSequence, Object> secure, Authentication authentication) {
        return new TrevorismSecurityRule().validateClaims(new AnnotationValue<>("Secure", secure), authentication);
    }

    private TestAuthentication tenantToken(String role) {
        return new TestAuthentication(role, ISSUER).inTenant("t1");
    }

    public class TestAuthentication implements Authentication {
        private final String role;
        private final String issuer;
        private final String audience;
        private final String permissions;
        private String tenant;

        public TestAuthentication inTenant(String tenant) {
            this.tenant = tenant;
            return this;
        }

        public TestAuthentication(String role, String issuer) {
            this.role = role;
            this.issuer = issuer;
            this.audience = null;
            this.permissions = null;
        }

        public TestAuthentication(String role, String issuer, String audience, String permissions) {
            this.role = role;
            this.issuer = issuer;
            this.audience = audience;
            this.permissions = permissions;
        }

        @Override
        public Map<String, Object> getAttributes() {
            HashMap<String, Object> map = new HashMap<>();
            map.put("issuer", issuer);
            if (audience != null) {
                map.put("audience", Set.of(audience));
            }
            if (tenant != null) {
                map.put("tenant", tenant);
            }
            if (permissions != null) {
                map.put("permissions", permissions);
            }
            return map;
        }

        @Override
        public Collection<String> getRoles() {
            return Arrays.asList(role);
        }

        @Override
        public String getName() {
            return null;
        }
    }
}