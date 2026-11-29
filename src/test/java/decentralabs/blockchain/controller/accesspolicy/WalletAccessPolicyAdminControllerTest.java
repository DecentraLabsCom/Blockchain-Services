package decentralabs.blockchain.controller.accesspolicy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.accesspolicy.AccessPolicyProfileRequest;
import decentralabs.blockchain.dto.accesspolicy.AccessPolicyTestRequest;
import decentralabs.blockchain.service.accesspolicy.AccessPolicyDecision;
import decentralabs.blockchain.service.accesspolicy.AccessPolicyGroup;
import decentralabs.blockchain.service.accesspolicy.AccessPolicyOverride;
import decentralabs.blockchain.service.accesspolicy.AccessPolicyProfile;
import decentralabs.blockchain.service.accesspolicy.LabCategoryAccessPolicyService;
import decentralabs.blockchain.service.organization.ProviderConfigurationPersistenceService;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.web.server.ResponseStatusException;

@ExtendWith(MockitoExtension.class)
class WalletAccessPolicyAdminControllerTest {
    @Mock
    private LabCategoryAccessPolicyService policyService;

    @Mock
    private ProviderConfigurationPersistenceService configuration;

    private WalletAccessPolicyAdminController controller;

    @BeforeEach
    void setUp() {
        controller = new WalletAccessPolicyAdminController(policyService, configuration);
        Properties properties = new Properties();
        properties.setProperty("provider.organization", "  UNED.ES ");
        when(configuration.loadConfigurationSafe()).thenReturn(properties);
    }

    @Test
    void readsDefaultAndExistingProfilesAndRejectsProfilesOutsideConfiguredInstitution() {
        when(policyService.profile("uned.es")).thenReturn(null);
        Map<String, Object> defaults = controller.get();
        AccessPolicyProfile defaultProfile = (AccessPolicyProfile) defaults.get("policy");
        assertThat(defaultProfile.institutionId()).isEqualTo("uned.es");
        assertThat(defaultProfile.defaultDecision()).isEqualTo(AccessPolicyDecision.DENY);
        assertThat(defaultProfile.version()).isZero();

        AccessPolicyProfile existing = new AccessPolicyProfile("uned.es", "Campus policy", 4, true,
            AccessPolicyDecision.ALLOW, List.of(), List.of());
        when(policyService.profile("uned.es")).thenReturn(existing);
        assertThat(controller.effective().get("policy")).isEqualTo(existing);
        assertThat(controller.getForInstitution(" UNED.ES ").get("policy")).isEqualTo(existing);
        assertThat(controller.export()).isEqualTo(existing);

        assertThatThrownBy(() -> controller.getForInstitution("other.edu"))
            .isInstanceOf(ResponseStatusException.class)
            .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode().value()).isEqualTo(404));
    }

    @Test
    void updateNormalizesNameIncrementsVersionAndPersistsTheSubmittedDecision() {
        AccessPolicyProfile current = new AccessPolicyProfile("uned.es", "Previous", 8, false,
            AccessPolicyDecision.DENY, List.of(), List.of());
        when(policyService.profile("uned.es")).thenReturn(current);
        AccessPolicyGroup group = new AccessPolicyGroup("physics", "Physics", Map.of("eduPersonAffiliation", List.of("staff")),
            List.of("physics"), List.of());
        AccessPolicyOverride override = new AccessPolicyOverride("biology", AccessPolicyDecision.DENY);

        Map<String, Object> response = controller.update(new AccessPolicyProfileRequest(
            "  Research policy  ", AccessPolicyDecision.ALLOW, true, List.of(group), List.of(override)
        ));

        AccessPolicyProfile updated = (AccessPolicyProfile) response.get("policy");
        assertThat(updated.name()).isEqualTo("Research policy");
        assertThat(updated.version()).isEqualTo(9);
        assertThat(updated.enabled()).isTrue();
        assertThat(updated.groups()).containsExactly(group);
        assertThat(updated.overrides()).containsExactly(override);
        verify(policyService).save(updated, "wallet-dashboard", "UPDATED");
    }

    @Test
    void nullUpdateUsesDefaultsAndCarriesForwardTheCurrentProfileFields() {
        AccessPolicyGroup group = new AccessPolicyGroup("staff", "Staff", Map.of(), List.of(), List.of());
        AccessPolicyProfile current = new AccessPolicyProfile("uned.es", "Existing", 2, true,
            AccessPolicyDecision.ALLOW, List.of(group), List.of());
        when(policyService.profile("uned.es")).thenReturn(current);

        AccessPolicyProfile updated = (AccessPolicyProfile) controller.update(null).get("policy");

        assertThat(updated.name()).isEqualTo("Existing");
        assertThat(updated.version()).isEqualTo(3);
        assertThat(updated.enabled()).isFalse();
        assertThat(updated.defaultDecision()).isEqualTo(AccessPolicyDecision.ALLOW);
        assertThat(updated.groups()).containsExactly(group);
    }

    @Test
    void activationAndDeactivationPersistVersionedProfiles() {
        AccessPolicyProfile current = new AccessPolicyProfile("uned.es", "Existing", 3, false,
            AccessPolicyDecision.DENY, List.of(), List.of());
        when(policyService.profile("uned.es")).thenReturn(current);

        AccessPolicyProfile enabled = (AccessPolicyProfile) controller.activate().get("policy");
        assertThat(enabled.enabled()).isTrue();
        assertThat(enabled.version()).isEqualTo(4);
        verify(policyService).save(enabled, "wallet-dashboard", "ACTIVATED");

        when(policyService.profile("uned.es")).thenReturn(enabled);
        AccessPolicyProfile disabled = (AccessPolicyProfile) controller.deactivateForInstitution("uned.es").get("policy");
        assertThat(disabled.enabled()).isFalse();
        assertThat(disabled.version()).isEqualTo(5);
        verify(policyService).save(disabled, "wallet-dashboard", "DEACTIVATED");
    }

    @Test
    void importRebindsInstitutionAndAdvancesLocalVersion() {
        when(policyService.profile("uned.es")).thenReturn(new AccessPolicyProfile("uned.es", "Local", 6, false,
            AccessPolicyDecision.DENY, List.of(), List.of()));
        AccessPolicyProfile imported = new AccessPolicyProfile("attacker.edu", "Imported", 99, true,
            AccessPolicyDecision.ALLOW, List.of(), List.of(new AccessPolicyOverride("physics", AccessPolicyDecision.ALLOW)));

        AccessPolicyProfile saved = (AccessPolicyProfile) controller.importForInstitution("UNED.ES", imported).get("policy");

        assertThat(saved.institutionId()).isEqualTo("uned.es");
        assertThat(saved.version()).isEqualTo(7);
        assertThat(saved.name()).isEqualTo("Imported");
        verify(policyService).save(saved, "wallet-dashboard", "IMPORTED");
        assertThatThrownBy(() -> controller.importPolicy(null))
            .isInstanceOf(ResponseStatusException.class)
            .hasMessageContaining("invalid_access_policy");
    }

    @Test
    void testEndpointEvaluatesInstitutionAttributesAgainstEnabledProfile() {
        AccessPolicyGroup group = new AccessPolicyGroup("physics-staff", "Physics staff",
            Map.of("eduPersonAffiliation", List.of("staff")), List.of("physics"), List.of());
        AccessPolicyProfile profile = new AccessPolicyProfile("uned.es", "Policy", 2, true,
            AccessPolicyDecision.DENY, List.of(group), List.of());
        when(policyService.profile("uned.es")).thenReturn(profile);

        var result = controller.testForInstitution("uned.es", new AccessPolicyTestRequest(
            Map.of("eduPersonAffiliation", List.of("staff")), BigInteger.TEN, List.of("Physics")
        ));

        assertThat(result.allowed()).isTrue();
        assertThat(result.reasonCode()).isEqualTo("ALLOW_POLICY_MATCH");
        assertThat(result.matchedGroupIds()).containsExactly("physics-staff");
    }

    @Test
    void auditUsesConfiguredInstitutionAndRequestLimit() {
        when(policyService.audit("uned.es", 7)).thenReturn(List.of(Map.of("event", "UPDATED")));

        assertThat(controller.audit(7)).containsExactly(Map.of("event", "UPDATED"));
        verify(policyService).audit("uned.es", 7);
    }

    @Test
    void failsClosedWhenProviderInstitutionIsMissing() {
        Properties emptyProperties = new Properties();
        when(configuration.loadConfigurationSafe()).thenReturn(emptyProperties);

        assertThatThrownBy(controller::get)
            .isInstanceOf(ResponseStatusException.class)
            .hasMessageContaining("institution_not_configured");
    }
}
