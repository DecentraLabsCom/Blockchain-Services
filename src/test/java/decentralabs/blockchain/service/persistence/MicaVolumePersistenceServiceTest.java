package decentralabs.blockchain.service.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.domain.MicaOfferVolume;
import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

class MicaVolumePersistenceServiceTest {

    private JdbcTemplate jdbc;
    private MicaVolumePersistenceService service;

    @BeforeEach
    void setUp() {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:mica-volume-" + UUID.randomUUID() + ";MODE=MySQL;DB_CLOSE_DELAY=-1");
        jdbc = new JdbcTemplate(dataSource);
        jdbc.execute("""
            CREATE TABLE mica_offer_volume (
                id BIGINT AUTO_INCREMENT PRIMARY KEY,
                period_start DATE NOT NULL,
                period_end DATE NOT NULL,
                eur_volume DECIMAL(20, 2) NOT NULL,
                credit_volume DECIMAL(20, 7) NOT NULL,
                transaction_count INT NOT NULL,
                computed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """);
        service = new MicaVolumePersistenceService(providerFor(jdbc));
    }

    @Test
    void recordsSnapshotsReadsTheirFieldsAndAggregatesTheRollingVolume() {
        MicaOfferVolume snapshot = snapshot("125.50", "12.3456789", 4);

        service.recordSnapshot(snapshot);

        List<MicaOfferVolume> recent = service.findRecentSnapshots(5);
        assertThat(recent).singleElement().satisfies(saved -> {
            assertThat(saved.getId()).isPositive();
            assertThat(saved.getPeriodStart()).isEqualTo(snapshot.getPeriodStart());
            assertThat(saved.getPeriodEnd()).isEqualTo(snapshot.getPeriodEnd());
            assertThat(saved.getEurVolume()).isEqualByComparingTo("125.50");
            assertThat(saved.getCreditVolume()).isEqualByComparingTo("12.3456789");
            assertThat(saved.getTransactionCount()).isEqualTo(4);
            assertThat(saved.getComputedAt()).isNotNull();
        });
        JdbcTemplate rollingJdbc = mock(JdbcTemplate.class);
        doReturn(new BigDecimal("125.50")).when(rollingJdbc)
            .queryForObject(anyString(), eq(BigDecimal.class));
        MicaVolumePersistenceService rollingService = new MicaVolumePersistenceService(providerFor(rollingJdbc));
        assertThat(rollingService.getLatestRollingVolume()).isEqualByComparingTo("125.50");
        org.mockito.Mockito.verify(rollingJdbc).queryForObject(
            org.mockito.ArgumentMatchers.argThat(sql -> sql.contains("DATE_SUB(CURDATE(), INTERVAL 12 MONTH)")),
            eq(BigDecimal.class)
        );
    }

    @Test
    void treatsANullAggregateResultAsZero() {
        JdbcTemplate rollingJdbc = mock(JdbcTemplate.class);
        doReturn(null).when(rollingJdbc).queryForObject(anyString(), eq(BigDecimal.class));
        MicaVolumePersistenceService rollingService = new MicaVolumePersistenceService(providerFor(rollingJdbc));

        assertThat(rollingService.getLatestRollingVolume()).isEqualByComparingTo(BigDecimal.ZERO);
    }

    @Test
    void returnsSafeEmptyValuesWhenJdbcOrItsSchemaIsUnavailable() {
        JdbcTemplate missingTableJdbc = jdbcWithoutTable();
        MicaVolumePersistenceService missingTableService = new MicaVolumePersistenceService(providerFor(missingTableJdbc));
        MicaVolumePersistenceService noJdbcService = new MicaVolumePersistenceService(providerFor(null));

        missingTableService.recordSnapshot(snapshot("5", "1", 1));
        assertThat(missingTableService.findRecentSnapshots(10)).isEmpty();
        assertThat(missingTableService.getLatestRollingVolume()).isEqualByComparingTo(BigDecimal.ZERO);
        noJdbcService.recordSnapshot(snapshot("5", "1", 1));
        assertThat(noJdbcService.findRecentSnapshots(10)).isEmpty();
        assertThat(noJdbcService.getLatestRollingVolume()).isEqualByComparingTo(BigDecimal.ZERO);
    }

    private static ObjectProvider<JdbcTemplate> providerFor(JdbcTemplate jdbcTemplate) {
        @SuppressWarnings("unchecked")
        ObjectProvider<JdbcTemplate> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(jdbcTemplate);
        return provider;
    }

    private static JdbcTemplate jdbcWithoutTable() {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:mica-missing-" + UUID.randomUUID());
        return new JdbcTemplate(dataSource);
    }

    private static MicaOfferVolume snapshot(String eur, String credits, int transactions) {
        LocalDate end = LocalDate.now();
        return MicaOfferVolume.builder()
            .periodStart(end.minusMonths(1))
            .periodEnd(end)
            .eurVolume(new BigDecimal(eur))
            .creditVolume(new BigDecimal(credits))
            .transactionCount(transactions)
            .build();
    }
}
