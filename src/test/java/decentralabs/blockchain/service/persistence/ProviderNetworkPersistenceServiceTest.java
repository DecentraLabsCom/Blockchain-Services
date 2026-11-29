package decentralabs.blockchain.service.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.domain.ProviderNetworkMembership;
import java.time.LocalDate;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

class ProviderNetworkPersistenceServiceTest {

    private JdbcTemplate jdbcTemplate;
    private ProviderNetworkPersistenceService service;

    @BeforeEach
    void setUp() {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:provider-network;MODE=MySQL;DB_CLOSE_DELAY=-1");
        jdbcTemplate = new JdbcTemplate(dataSource);
        jdbcTemplate.execute("""
            CREATE TABLE IF NOT EXISTS provider_network_registry (
                id BIGINT AUTO_INCREMENT PRIMARY KEY,
                provider_address VARCHAR(42) NOT NULL,
                contract_id VARCHAR(128) NOT NULL,
                agreement_version VARCHAR(64) NOT NULL,
                effective_date DATE NOT NULL,
                expiry_date DATE NULL,
                status VARCHAR(16) NOT NULL,
                suspension_reason VARCHAR(512) NULL,
                action_by VARCHAR(42) NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(provider_address, contract_id)
            )
            """);
        jdbcTemplate.update("DELETE FROM provider_network_registry");
        @SuppressWarnings("unchecked")
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(jdbcTemplate);
        service = new ProviderNetworkPersistenceService(provider);
    }

    @Test
    void membershipLifecycleCanBeFilteredByProviderStatusAndExpiry() {
        LocalDate today = LocalDate.now();
        ProviderNetworkMembership expiring = membership("0x" + "11".repeat(20), "contract-a", today.minusDays(2),
            today.plusDays(5), "v2", ProviderNetworkMembership.Status.ACTIVE);
        ProviderNetworkMembership noExpiry = membership("0x" + "22".repeat(20), "contract-b", today,
            null, "v3", ProviderNetworkMembership.Status.ACTIVE);

        service.createMembership(expiring);
        service.createMembership(noExpiry);

        assertThat(expiring.getId()).isPositive();
        assertThat(service.findAllActive()).extracting(membership -> membership.getProviderAddress())
            .containsExactly(expiring.getProviderAddress(), noExpiry.getProviderAddress());
        assertThat(service.findByProvider(expiring.getProviderAddress()))
            .get().extracting(membership -> membership.getAgreementVersion()).isEqualTo("v2");
        assertThat(service.findExpiringBefore(today.plusDays(7)))
            .extracting(membership -> membership.getProviderAddress()).containsExactly(expiring.getProviderAddress());

        service.updateMembershipStatus(expiring.getId(), ProviderNetworkMembership.Status.SUSPENDED,
            "agreement under review", "operator-7");

        assertThat(service.findByProvider(expiring.getProviderAddress())).isEmpty();
        assertThat(service.findAllActive()).extracting(membership -> membership.getProviderAddress())
            .containsExactly(noExpiry.getProviderAddress());
        assertThat(service.findAll()).filteredOn(row -> row.getId().equals(expiring.getId()))
            .singleElement().satisfies(row -> {
                assertThat(row.getStatus()).isEqualTo(ProviderNetworkMembership.Status.SUSPENDED);
                assertThat(row.getSuspensionReason()).isEqualTo("agreement under review");
                assertThat(row.getActionBy()).isEqualTo("operator-7");
                assertThat(row.getCreatedAt()).isNotNull();
                assertThat(row.getUpdatedAt()).isNotNull();
            });
    }

    @Test
    void absentOptionalJdbcTemplateKeepsMembershipRegistryUnavailableWithoutBreakingCallers() {
        @SuppressWarnings("unchecked")
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(null);
        ProviderNetworkPersistenceService unavailable = new ProviderNetworkPersistenceService(provider);
        ProviderNetworkMembership membership = membership("0x" + "33".repeat(20), "contract-c", LocalDate.now(),
            null, "v1", ProviderNetworkMembership.Status.ACTIVE);

        assertThat(unavailable.createMembership(membership)).isSameAs(membership);
        assertThat(unavailable.findAll()).isEmpty();
        assertThat(unavailable.findAllActive()).isEmpty();
        assertThat(unavailable.findByProvider(membership.getProviderAddress())).isEmpty();
        assertThat(unavailable.findExpiringBefore(LocalDate.now())).isEmpty();
        unavailable.updateMembershipStatus(999, ProviderNetworkMembership.Status.TERMINATED, "closed", "operator");
    }

    private static ProviderNetworkMembership membership(
        String provider,
        String contract,
        LocalDate effective,
        LocalDate expiry,
        String version,
        ProviderNetworkMembership.Status status
    ) {
        return ProviderNetworkMembership.builder()
            .providerAddress(provider)
            .contractId(contract)
            .agreementVersion(version)
            .effectiveDate(effective)
            .expiryDate(expiry)
            .status(status)
            .suspensionReason(null)
            .actionBy("onboarding")
            .build();
    }
}
