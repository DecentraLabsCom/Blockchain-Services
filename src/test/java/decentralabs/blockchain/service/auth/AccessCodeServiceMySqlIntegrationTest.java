package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.web.server.ResponseStatusException;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

@Testcontainers(disabledWithoutDocker = true)
class AccessCodeServiceMySqlIntegrationTest {

    private static final String RESERVATION = "0x" + "12".repeat(32);
    private static final String GATEWAY = "lab.example";

    @Container
    @SuppressWarnings("resource")
    private static final MySQLContainer MYSQL = new MySQLContainer("mysql:8.4")
        .withDatabaseName("blockchain_services")
        .withUsername("test")
        .withPassword("test");

    private static DriverManagerDataSource dataSource;
    private JdbcTemplate jdbc;
    private JwtService jwtService;
    private AccessCodeService service;

    @BeforeAll
    static void migrateSchema() {
        dataSource = new DriverManagerDataSource(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
    }

    @BeforeEach
    void resetDatabase() {
        jdbc = new JdbcTemplate(dataSource);
        jdbc.update("DELETE FROM lab_access_codes");
        jdbc.update("DELETE FROM access_authorization_provisioning");
        jdbc.update(
            "INSERT INTO access_authorization_provisioning (reservation_key, status, fencing_token, generation, heartbeat_at, expires_at) "
                + "VALUES (?, 'ACTIVATED', UUID(), 3, CURRENT_TIMESTAMP, DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 1 DAY))",
            RESERVATION
        );
        jwtService = mock(JwtService.class);
        when(jwtService.extractAllClaims("signed-jwt")).thenReturn(Map.of(
            "resourceType", "lab",
            "labURL", "https://lab.example/guacamole/",
            "aud", "https://lab.example/guacamole",
            "targetGatewayId", GATEWAY,
            "exp", Instant.now().plusSeconds(3600).getEpochSecond()
        ));
        service = new AccessCodeService(
            new StaticListableBeanFactory(Map.of("jdbcTemplate", jdbc)).getBeanProvider(JdbcTemplate.class),
            jwtService,
            new AccessCodeTokenCipher(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]))
        );
    }

    @Test
    void encryptedDeliverySurvivesLostResponseAndRequiresGatewayCommit() {
        var issued = service.issue("signed-jwt", RESERVATION, 3);
        Map<String, Object> stored = jdbc.queryForMap(
            "SELECT access_token, access_token_ciphertext, recoverable_code, recoverable_code_ciphertext FROM lab_access_codes"
        );
        assertThat(stored.get("access_token")).isNull();
        assertThat(stored.get("recoverable_code")).isNull();
        assertThat(stored.get("access_token_ciphertext")).isNotNull();
        assertThat(stored.get("recoverable_code_ciphertext")).isNotNull();
        assertThat(service.recoverDelivery(RESERVATION, 3).getAccessCode()).isEqualTo(issued.getAccessCode());

        assertThatThrownBy(() -> service.prepareRedeem(issued.getAccessCode(), "other.example"))
            .isInstanceOf(ResponseStatusException.class);
        var prepared = service.prepareRedeem(issued.getAccessCode(), GATEWAY.toUpperCase());
        assertThat(prepared.getToken()).isEqualTo("signed-jwt");
        assertThat(prepared.getRedemptionHandle()).isNotBlank();
        assertThatThrownBy(() -> service.prepareRedeem(issued.getAccessCode(), GATEWAY))
            .isInstanceOf(ResponseStatusException.class)
            .hasMessageContaining("already in progress");

        service.releaseRedeem(issued.getAccessCode(), GATEWAY, prepared.getRedemptionHandle());
        var retried = service.prepareRedeem(issued.getAccessCode(), GATEWAY);
        assertThat(retried.getRedemptionHandle()).isNotEqualTo(prepared.getRedemptionHandle());
        service.commitRedeem(issued.getAccessCode(), GATEWAY, retried.getRedemptionHandle());

        assertThat(jdbc.queryForMap("SELECT consumed_at, access_token_ciphertext, recoverable_code_ciphertext FROM lab_access_codes"))
            .containsEntry("access_token_ciphertext", null)
            .containsEntry("recoverable_code_ciphertext", null);
        assertThat(jdbc.queryForObject(
            "SELECT status FROM access_authorization_provisioning WHERE reservation_key = ?", String.class, RESERVATION
        )).isEqualTo("CONSUMED");
        assertThat(service.recoverDelivery(RESERVATION, 3)).isNull();
    }

    @Test
    void expiredOpaqueCodeIsRefreshedWithoutExtendingTheSignedCredential() {
        var issued = service.issue("signed-jwt", RESERVATION, 3);
        long expiredCodeTime = Instant.now().minusSeconds(1).getEpochSecond();
        jdbc.update("UPDATE lab_access_codes SET expires_at = FROM_UNIXTIME(?)", expiredCodeTime);

        var refreshed = service.recoverDelivery(RESERVATION, 3);

        assertThat(refreshed.getAccessCode()).isNotEqualTo(issued.getAccessCode());
        assertThat(service.recoverDelivery(RESERVATION, 3).getAccessCode()).isEqualTo(refreshed.getAccessCode());
        assertThatThrownBy(() -> service.redeem(issued.getAccessCode(), GATEWAY))
            .isInstanceOf(ResponseStatusException.class);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM lab_access_codes", Integer.class)).isEqualTo(1);
    }

    @Test
    void aNewProvisioningGenerationRevokesTheOldDeliveryAndCleanupExpiresTheNewOne() {
        var oldDelivery = service.issue("signed-jwt", RESERVATION, 3);
        jdbc.update("UPDATE access_authorization_provisioning SET generation = 4, status = 'ACTIVATED' WHERE reservation_key = ?", RESERVATION);
        var newDelivery = service.issue("signed-jwt", RESERVATION, 4);

        assertThat(service.recoverDelivery(RESERVATION, 3)).isNull();
        assertThat(jdbc.queryForObject(
            "SELECT COUNT(*) FROM lab_access_codes WHERE code_hash = ? AND consumed_at IS NOT NULL",
            Integer.class,
            hash(oldDelivery.getAccessCode())
        )).isEqualTo(1);
        assertThat(service.recoverDelivery(RESERVATION, 4).getAccessCode()).isEqualTo(newDelivery.getAccessCode());

        long expired = Instant.now().minusSeconds(1).getEpochSecond();
        jdbc.update("UPDATE lab_access_codes SET credential_expires_at = FROM_UNIXTIME(?), redemption_handle_hash = 'lease', redemption_expires_at = FROM_UNIXTIME(?)", expired, expired);
        service.cleanupExpired();

        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM lab_access_codes", Integer.class)).isZero();
        assertThat(jdbc.queryForObject(
            "SELECT status FROM access_authorization_provisioning WHERE reservation_key = ?", String.class, RESERVATION
        )).isEqualTo("REVOKED");
    }

    @Test
    void nonReservationCodesAreDeletedWhenCommittedAndExpiredCredentialsAreRejected() {
        Map<String, Object> claims = Map.of(
            "resourceType", "fmu",
            "labURL", "https://lab.example/fmu/model",
            "aud", "https://lab.example/fmu/model",
            "targetGatewayId", GATEWAY
        );
        when(jwtService.extractAllClaims("fmu-jwt")).thenReturn(claims);
        var issued = service.issue("fmu-jwt");
        var prepared = service.prepareRedeem(issued.getAccessCode(), GATEWAY);
        service.commitRedeem(issued.getAccessCode(), GATEWAY, prepared.getRedemptionHandle());
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM lab_access_codes", Integer.class)).isZero();
        assertThatThrownBy(() -> service.redeem(issued.getAccessCode(), GATEWAY))
            .isInstanceOf(ResponseStatusException.class)
            .hasMessageContaining("Invalid or expired access code");

        when(jwtService.extractAllClaims("expired-jwt")).thenReturn(Map.of(
            "resourceType", "fmu",
            "labURL", "https://lab.example/fmu/model",
            "aud", "https://lab.example/fmu/model",
            "targetGatewayId", GATEWAY,
            "exp", Instant.now().minusSeconds(10).getEpochSecond()
        ));
        assertThatThrownBy(() -> service.issue("expired-jwt"))
            .isInstanceOf(ResponseStatusException.class)
            .hasMessageContaining("Expired access credential");
    }

    private String hash(String code) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(code.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new AssertionError(ex);
        }
    }
}
