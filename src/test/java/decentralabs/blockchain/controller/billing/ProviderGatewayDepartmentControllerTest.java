package decentralabs.blockchain.controller.billing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.billing.UpdateGatewayDepartmentRequest;
import decentralabs.blockchain.service.billing.ProviderGatewayDepartmentService;
import decentralabs.blockchain.service.billing.ProviderGatewayDepartmentService.GatewayDepartment;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

class ProviderGatewayDepartmentControllerTest {

    @Test
    void listsConfiguredGatewaysAndUpdatesTheirDisplayNames() {
        ProviderGatewayDepartmentService service = mock(ProviderGatewayDepartmentService.class);
        ProviderGatewayDepartmentController controller = new ProviderGatewayDepartmentController(service);
        GatewayDepartment gateway = new GatewayDepartment("lite.example.edu", "https://lite.example.edu", "Physics");
        when(service.listConfiguredGateways()).thenReturn(List.of(gateway));
        when(service.updateDepartmentName("lite.example.edu", "Chemistry"))
            .thenReturn(new GatewayDepartment("lite.example.edu", "https://lite.example.edu", "Chemistry"));

        var listed = controller.listGateways();
        var updated = controller.updateDepartmentName(
            "lite.example.edu", new UpdateGatewayDepartmentRequest("Chemistry")
        );

        assertThat(listed.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(listed.getBody()).isEqualTo(Map.of("success", true, "gateways", List.of(gateway)));
        assertThat(updated.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(updated.getBody()).isEqualTo(Map.of("success", true, "gateway",
            new GatewayDepartment("lite.example.edu", "https://lite.example.edu", "Chemistry")));
        verify(service).updateDepartmentName("lite.example.edu", "Chemistry");
    }
}
