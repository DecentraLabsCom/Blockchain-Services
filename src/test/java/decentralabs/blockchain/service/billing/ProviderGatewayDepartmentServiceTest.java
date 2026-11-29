package decentralabs.blockchain.service.billing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.sql.ResultSet;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.web.server.ResponseStatusException;

import decentralabs.blockchain.security.LabAdminGatewayCredentialService;
import decentralabs.blockchain.security.LabAdminGatewayCredentialService.ConfiguredGateway;

class ProviderGatewayDepartmentServiceTest {

    @Test
    @SuppressWarnings("unchecked")
    void listMergesConfiguredGatewaysWithStoredDepartmentNames() throws Exception {
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(provider.getIfAvailable()).thenReturn(jdbc);
        LabAdminGatewayCredentialService credentials = mock(LabAdminGatewayCredentialService.class);
        when(credentials.configuredGateways()).thenReturn(List.of(
            new ConfiguredGateway("gateway-one", "https://one.example"),
            new ConfiguredGateway("gateway-two", "https://two.example")
        ));
        doAnswer(invocation -> {
            RowCallbackHandler callback = invocation.getArgument(1);
            ResultSet row = mock(ResultSet.class);
            when(row.getString("gateway_id")).thenReturn("gateway-one");
            when(row.getString("department_name")).thenReturn("Physics");
            callback.processRow(row);
            return null;
        }).when(jdbc).query(eq("SELECT gateway_id, department_name FROM provider_gateway_departments"), any(RowCallbackHandler.class));
        ProviderGatewayDepartmentService service = new ProviderGatewayDepartmentService(provider, credentials);

        List<ProviderGatewayDepartmentService.GatewayDepartment> gateways = service.listConfiguredGateways();

        assertThat(gateways).containsExactly(
            new ProviderGatewayDepartmentService.GatewayDepartment("gateway-one", "https://one.example", "Physics"),
            new ProviderGatewayDepartmentService.GatewayDepartment("gateway-two", "https://two.example", "")
        );
    }

    @Test
    @SuppressWarnings("unchecked")
    void updatingDepartmentTrimsAndUpsertsTheInstitutionManagedName() {
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(provider.getIfAvailable()).thenReturn(jdbc);
        LabAdminGatewayCredentialService credentials = mock(LabAdminGatewayCredentialService.class);
        when(credentials.configuredGateways()).thenReturn(List.of(
            new ConfiguredGateway("gateway-one", "https://one.example")
        ));
        ProviderGatewayDepartmentService service = new ProviderGatewayDepartmentService(provider, credentials);

        var updated = service.updateDepartmentName("gateway-one", "  Physics  ");

        assertThat(updated.departmentName()).isEqualTo("Physics");
        verify(jdbc).update(anyString(), eq("gateway-one"), eq("Physics"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void blankDepartmentNameDeletesTheOverride() {
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(provider.getIfAvailable()).thenReturn(jdbc);
        LabAdminGatewayCredentialService credentials = mock(LabAdminGatewayCredentialService.class);
        when(credentials.configuredGateways()).thenReturn(List.of(
            new ConfiguredGateway("gateway-one", "https://one.example")
        ));
        ProviderGatewayDepartmentService service = new ProviderGatewayDepartmentService(provider, credentials);

        var updated = service.updateDepartmentName("gateway-one", "  ");

        assertThat(updated.departmentName()).isEmpty();
        verify(jdbc).update("DELETE FROM provider_gateway_departments WHERE gateway_id = ?", "gateway-one");
    }

    @Test
    @SuppressWarnings("unchecked")
    void rejectsMalformedAndUnregisteredGatewayIdsBeforeWriting() {
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(provider.getIfAvailable()).thenReturn(jdbc);
        LabAdminGatewayCredentialService credentials = mock(LabAdminGatewayCredentialService.class);
        when(credentials.configuredGateways()).thenReturn(List.of());
        ProviderGatewayDepartmentService service = new ProviderGatewayDepartmentService(provider, credentials);

        assertThatThrownBy(() -> service.updateDepartmentName("../gateway", "Physics"))
            .isInstanceOf(ResponseStatusException.class)
            .extracting(error -> ((ResponseStatusException) error).getStatusCode())
            .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThatThrownBy(() -> service.updateDepartmentName("gateway-one", "Physics"))
            .isInstanceOf(ResponseStatusException.class)
            .extracting(error -> ((ResponseStatusException) error).getStatusCode())
            .isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    @SuppressWarnings("unchecked")
    void reportsUnavailableDatabaseForReadsAndUpdates() {
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        LabAdminGatewayCredentialService credentials = mock(LabAdminGatewayCredentialService.class);
        when(credentials.configuredGateways()).thenReturn(List.of(
            new ConfiguredGateway("gateway-one", "https://one.example")
        ));
        ProviderGatewayDepartmentService service = new ProviderGatewayDepartmentService(provider, credentials);

        assertThatThrownBy(service::departmentNames)
            .isInstanceOf(ResponseStatusException.class)
            .extracting(error -> ((ResponseStatusException) error).getStatusCode())
            .isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThatThrownBy(() -> service.updateDepartmentName("gateway-one", "Physics"))
            .isInstanceOf(ResponseStatusException.class)
            .extracting(error -> ((ResponseStatusException) error).getStatusCode())
            .isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }
}
