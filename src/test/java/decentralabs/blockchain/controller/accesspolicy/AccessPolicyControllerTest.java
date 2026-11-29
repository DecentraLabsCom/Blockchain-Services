package decentralabs.blockchain.controller.accesspolicy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.accesspolicy.AccessPolicyBatchRequest;
import decentralabs.blockchain.dto.accesspolicy.AccessPolicyEvaluateRequest;
import decentralabs.blockchain.service.accesspolicy.LabCategoryAccessPolicyService;
import decentralabs.blockchain.service.accesspolicy.PolicyEvaluation;
import decentralabs.blockchain.service.auth.InstitutionalSessionCredentialService;
import decentralabs.blockchain.service.auth.InstitutionalSessionCredentialService.Credential;
import decentralabs.blockchain.service.auth.MarketplaceEndpointAuthService;
import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class AccessPolicyControllerTest {

    private final MarketplaceEndpointAuthService marketplaceAuth = mock(MarketplaceEndpointAuthService.class);
    private final InstitutionalSessionCredentialService credentialService = mock(InstitutionalSessionCredentialService.class);
    private final LabCategoryAccessPolicyService accessPolicyService = mock(LabCategoryAccessPolicyService.class);
    private final AccessPolicyController controller = new AccessPolicyController(
        marketplaceAuth, credentialService, accessPolicyService
    );
    private final Credential credential = new Credential(
        "puc", "institution", "stable", "hash", "v1",
        Instant.EPOCH, Instant.EPOCH, Instant.EPOCH, "token-id"
    );
    private final PolicyEvaluation allowed = PolicyEvaluation.allow("policy-1", 2, true, "eligible");

    @BeforeEach
    void configureCredential() {
        when(credentialService.validate("session-token")).thenReturn(credential);
    }

    @Test
    void evaluateValidatesServiceAndSessionThenReturnsPolicyDecision() {
        var request = new AccessPolicyEvaluateRequest(
            "session-token", BigInteger.valueOf(42), BigInteger.valueOf(500), List.of("physics")
        );
        when(accessPolicyService.evaluate(credential, BigInteger.valueOf(42), BigInteger.valueOf(500), List.of("physics")))
            .thenReturn(allowed);

        assertThat(controller.evaluate("Bearer service", request)).isSameAs(allowed);

        verify(marketplaceAuth).enforceServiceAuthorization("Bearer service", "access-policy:evaluate");
    }

    @Test
    void evaluateRejectsMissingRequestSessionAndNonPositiveLabIds() {
        assertStatus(HttpStatus.BAD_REQUEST, () -> controller.evaluate(null, null));
        assertStatus(HttpStatus.UNAUTHORIZED, () -> controller.evaluate(null,
            new AccessPolicyEvaluateRequest(" ", BigInteger.ONE, BigInteger.ONE, List.of())));
        when(credentialService.validate("session-token")).thenReturn(credential);
        assertStatus(HttpStatus.BAD_REQUEST, () -> controller.evaluate(null,
            new AccessPolicyEvaluateRequest("session-token", BigInteger.ZERO, BigInteger.ONE, List.of())));
    }

    @Test
    void eligibilityUsesDefaultPriceAndEmptyCategoriesWhenOptionalValuesAreAbsent() {
        when(accessPolicyService.evaluate(credential, BigInteger.valueOf(7), BigInteger.ONE, List.of()))
            .thenReturn(allowed);

        assertThat(controller.eligibility(null, "session-token", BigInteger.valueOf(7), null, "bad-price"))
            .isSameAs(allowed);
    }

    @Test
    void eligibilityUsesProvidedPriceAndCategories() {
        var categories = List.of("water", "mechanics");
        when(accessPolicyService.evaluate(credential, BigInteger.valueOf(7), BigInteger.valueOf(75), categories))
            .thenReturn(allowed);

        controller.eligibility(null, "session-token", BigInteger.valueOf(7), categories, "75");

        verify(accessPolicyService).evaluate(credential, BigInteger.valueOf(7), BigInteger.valueOf(75), categories);
    }

    @Test
    void batchRejectsMissingAndOversizedRequestsAndEvaluatesEachValidLab() {
        assertStatus(HttpStatus.BAD_REQUEST, () -> controller.batch(null, null));
        assertStatus(HttpStatus.BAD_REQUEST, () -> controller.batch(null,
            new AccessPolicyBatchRequest("session-token", java.util.Collections.nCopies(101,
                new AccessPolicyEvaluateRequest("session-token", BigInteger.ONE, BigInteger.ONE, List.of())))));

        var evaluation = new AccessPolicyEvaluateRequest(
            "session-token", BigInteger.TEN, BigInteger.valueOf(3), List.of("physics")
        );
        when(accessPolicyService.evaluate(credential, BigInteger.TEN, BigInteger.valueOf(3), List.of("physics")))
            .thenReturn(allowed);
        assertThat(controller.batch(null, new AccessPolicyBatchRequest("session-token", List.of(evaluation))))
            .containsExactly(allowed);
    }

    private static void assertStatus(HttpStatus status, Runnable invocation) {
        assertThatThrownBy(invocation::run)
            .isInstanceOf(ResponseStatusException.class)
            .extracting(error -> ((ResponseStatusException) error).getStatusCode())
            .isEqualTo(status);
    }
}
