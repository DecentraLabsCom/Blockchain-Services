package decentralabs.blockchain.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;

class LabAdminGatewayCredentialServiceTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void authenticatesTrimmedTokensAndListsGatewayOriginsWithoutExposingCredentials() {
        LabAdminGatewayCredentialService service = service("""
            {
              "B.Lite.Example.edu": {"token": "secret-b", "accessUri": "https://b.lite.example.edu/"},
              "a.lite.example.edu": {"token": "secret-a", "accessUri": "https://a.lite.example.edu"}
            }
            """);

        assertThat(service.gatewayIdForToken("  secret-b  ")).contains("b.lite.example.edu");
        assertThat(service.gatewayIdForToken(null)).isEmpty();
        assertThat(service.gatewayIdForToken(" ")).isEmpty();
        assertThat(service.gatewayIdForToken("unknown")).isEmpty();
        List<LabAdminGatewayCredentialService.ConfiguredGateway> configured = service.configuredGateways();
        assertThat(configured).containsExactly(
            new LabAdminGatewayCredentialService.ConfiguredGateway(
                "a.lite.example.edu", "https://a.lite.example.edu"
            ),
            new LabAdminGatewayCredentialService.ConfiguredGateway(
                "b.lite.example.edu", "https://b.lite.example.edu/"
            )
        );
        assertThat(configured.toString()).doesNotContain("secret-a", "secret-b");
    }

    @Test
    void rejectsMalformedDuplicateAndUnsafeGatewayCredentialEntries() {
        assertInvalid("[]");
        assertInvalid("{\"lite.example.edu\":{\"token\":\"x\",\"accessUri\":\"http://lite.example.edu\"}}");
        assertInvalid("{\"lite.example.edu\":{\"token\":\"x\",\"accessUri\":\"https://lite.example.edu/app\"}}");
        assertInvalid("{\"lite.example.edu\":{\"token\":\"x\",\"accessUri\":\"https://user@lite.example.edu\"}}");
        assertInvalid("{\"lite.example.edu\":{\"token\":\"x\",\"accessUri\":\"https://other.example.edu\"}}");
        assertInvalid("{\"lite.example.edu\":{\"token\":\"x\",\"accessUri\":\"https://lite.example.edu\"},"
            + "\"LITE.EXAMPLE.EDU\":{\"token\":\"y\",\"accessUri\":\"https://lite.example.edu\"}}");
        assertInvalid("{\"one.example.edu\":{\"token\":\"same\",\"accessUri\":\"https://one.example.edu\"},"
            + "\"two.example.edu\":{\"token\":\"same\",\"accessUri\":\"https://two.example.edu\"}}");
    }

    private LabAdminGatewayCredentialService service(String json) {
        return new LabAdminGatewayCredentialService(objectMapper, json);
    }

    private void assertInvalid(String json) {
        assertThatThrownBy(() -> service(json))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Invalid LAB_ADMIN_GATEWAY_CREDENTIALS_JSON");
    }
}
