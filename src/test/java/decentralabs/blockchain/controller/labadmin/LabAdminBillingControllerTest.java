package decentralabs.blockchain.controller.labadmin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.security.LabAdminGatewayScope;
import decentralabs.blockchain.service.billing.ProviderIncomeAccountingService;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

class LabAdminBillingControllerTest {

    @Test
    void requiresAGatewayScopedCredentialAndNormalizesItsGatewayIdentity() {
        ProviderIncomeAccountingService accounting = mock(ProviderIncomeAccountingService.class);
        LabAdminBillingController controller = new LabAdminBillingController(accounting);
        Map<String, Object> report = Map.of("gatewayId", "lite.example.edu", "eur", "12.50");
        when(accounting.getReportForGateway("lite.example.edu")).thenReturn(report);

        var absent = controller.providerIncome(null);
        var institutionWide = controller.providerIncome(LabAdminGatewayScope.forInstitution());
        var gatewayScoped = controller.providerIncome(LabAdminGatewayScope.forGateway(" LITE.EXAMPLE.EDU "));

        assertThat(absent.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(institutionWide.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(gatewayScoped.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(gatewayScoped.getBody()).isSameAs(report);
        verify(accounting).getReportForGateway("lite.example.edu");
    }
}
