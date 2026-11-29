package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.contributor.Status;

class SamlMetadataHealthIndicatorTest {

    @Test
    void reportsDownWhenMetadataValidationIsDownAndPreservesDiagnostics() {
        SamlValidationService validation = mock(SamlValidationService.class);
        when(validation.metadataHealth()).thenReturn(Map.of("status", "DOWN", "error", "metadata unreachable"));

        var health = new SamlMetadataHealthIndicator(validation).health();

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails()).containsEntry("error", "metadata unreachable");
    }

    @Test
    void reportsUpForConfiguredMetadataStatusWithoutDroppingDetails() {
        SamlValidationService validation = mock(SamlValidationService.class);
        when(validation.metadataHealth()).thenReturn(Map.of("status", "UP", "issuer", "https://idp.example.edu"));

        var health = new SamlMetadataHealthIndicator(validation).health();

        assertThat(health.getStatus()).isEqualTo(Status.UP);
        assertThat(health.getDetails()).containsEntry("issuer", "https://idp.example.edu");
    }
}
