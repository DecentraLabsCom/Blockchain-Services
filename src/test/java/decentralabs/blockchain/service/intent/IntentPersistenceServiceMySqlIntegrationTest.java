package decentralabs.blockchain.service.intent;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import decentralabs.blockchain.dto.intent.ActionIntentPayload;
import decentralabs.blockchain.dto.intent.IntentMeta;
import decentralabs.blockchain.dto.intent.IntentStatus;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

@Testcontainers(disabledWithoutDocker = true)
class IntentPersistenceServiceMySqlIntegrationTest {

    @Container
    @SuppressWarnings("resource")
    private static final MySQLContainer MYSQL = new MySQLContainer("mysql:8.4")
        .withDatabaseName("blockchain_services")
        .withUsername("test")
        .withPassword("test");

    private static JdbcTemplate jdbcTemplate;
    private IntentPersistenceService encryptedPersistence;
    private IntentPersistenceService plainPersistence;

    @BeforeAll
    static void migrateSchema() {
        DataSource dataSource = new DriverManagerDataSource(
            MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword()
        );
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        jdbcTemplate = new JdbcTemplate(dataSource);
    }

    @BeforeEach
    void clearIntents() {
        jdbcTemplate.update("DELETE FROM intents");
        DataSource dataSource = jdbcTemplate.getDataSource();
        String key = Base64.getEncoder().encodeToString(new byte[32]);
        encryptedPersistence = new IntentPersistenceService(dataSource, new IntentPayloadCipher(key));
        plainPersistence = new IntentPersistenceService(dataSource);
    }

    @Test
    void encryptedPayloadCanBeRehydratedAfterRestartWithoutPersistingAuthenticationMaterial() throws Exception {
        IntentRecord record = record("req-persisted", "LAB_LIST", IntentStatus.QUEUED);
        record.setLabId(null);
        record.setPucHash(null);
        IntentMeta meta = new IntentMeta();
        meta.setRequestId("req-persisted");
        meta.setSigner("0x" + "11".repeat(20));
        meta.setExecutor("0x" + "22".repeat(20));
        meta.setAction(3);
        meta.setPayloadHash("0x" + "33".repeat(32));
        meta.setNonce(9L);
        meta.setRequestedAt(1_700_000_000L);
        meta.setExpiresAt(1_700_000_300L);
        ActionIntentPayload payload = new ActionIntentPayload();
        payload.setExecutor(meta.getExecutor());
        payload.setLabId(BigInteger.valueOf(42));
        payload.setPucHash("0x" + "44".repeat(32));
        payload.setUri("https://gateway.example/labs/42");
        record.setPayloadJson(new ObjectMapper().writeValueAsString(
            new IntentPersistencePayload(meta, payload, null, "university.example")
        ));

        encryptedPersistence.upsert(record);

        String persistedJson = jdbcTemplate.queryForObject(
            "SELECT payload_json FROM intents WHERE request_id = ?", String.class, record.getRequestId()
        );
        assertThat(persistedJson).contains("ciphertext").doesNotContain("university.example", payload.getUri());

        IntentRecord rehydrated = new IntentPersistenceService(
            jdbcTemplate.getDataSource(), new IntentPayloadCipher(Base64.getEncoder().encodeToString(new byte[32]))
        ).findByRequestId(record.getRequestId()).orElseThrow();
        assertThat(rehydrated.getStatus()).isEqualTo(IntentStatus.QUEUED);
        assertThat(rehydrated.getActionPayload().getLabId()).isEqualTo(BigInteger.valueOf(42));
        assertThat(rehydrated.getPucHash()).isEqualTo(payload.getPucHash());
        assertThat(rehydrated.getSigner()).isEqualTo(meta.getSigner());
        assertThat(rehydrated.getExecutor()).isEqualTo(meta.getExecutor());
        assertThat(rehydrated.getInstitutionId()).isEqualTo("university.example");
        assertThat(rehydrated.getNonce()).isEqualTo(9L);
        assertThat(rehydrated.getExpiresAt()).isEqualTo(1_700_000_300L);
        assertThat(rehydrated.getCreatedAt()).isEqualTo(record.getCreatedAt());
    }

    @Test
    void pendingAndExecutedReservationQueriesFollowDurableStateAndTimeBounds() {
        Instant old = Instant.parse("2026-01-01T00:00:00Z");
        IntentRecord queued = record("req-queued", "LAB_LIST", IntentStatus.QUEUED);
        queued.setUpdatedAt(old);
        queued.setPayloadJson(null);
        IntentRecord executed = record("req-reservation", "RESERVATION_REQUEST", IntentStatus.EXECUTED);
        executed.setReservationKey("0x" + "55".repeat(32));
        executed.setLabId("42");
        executed.setUpdatedAt(old.plusSeconds(30));
        executed.setPayloadJson(null);
        encryptedPersistence.upsert(queued);
        encryptedPersistence.upsert(executed);

        List<IntentRecord> pending = encryptedPersistence.findPending();
        assertThat(pending).hasSize(1);
        assertThat(pending.getFirst().getRequestId()).isEqualTo("req-queued");
        assertThat(encryptedPersistence.findExecutedReservationRequestKeys(old.plusSeconds(60), 10))
            .containsExactly(executed.getReservationKey());
        assertThat(encryptedPersistence.findExecutedReservationRequestKeys(null, 10)).isEmpty();
        assertThat(encryptedPersistence.findExecutedReservationRequestKeys(old.plusSeconds(60), 0)).isEmpty();
        Optional<IntentRecord> byReservation = encryptedPersistence.findByReservationKey(executed.getReservationKey());
        assertThat(byReservation).isPresent();
        assertThat(byReservation.orElseThrow().getRequestId()).isEqualTo("req-reservation");

        executed.setStatus(IntentStatus.FAILED);
        executed.setError("retry exhausted");
        plainPersistence.upsert(executed);
        List<IntentRecord> pendingAfterFailure = encryptedPersistence.findPending();
        assertThat(pendingAfterFailure).hasSize(1);
        assertThat(pendingAfterFailure.getFirst().getRequestId()).isEqualTo("req-queued");
        assertThat(encryptedPersistence.findExecutedReservationRequestKeys(old.plusSeconds(60), 10)).isEmpty();
        IntentRecord failed = encryptedPersistence.findByReservationKey(executed.getReservationKey()).orElseThrow();
        assertThat(failed.getStatus()).isEqualTo(IntentStatus.FAILED);
    }

    @Test
    void absentOrLegacyPayloadsDoNotBlockStatusAndTimestampHydration() throws Exception {
        IntentRecord record = record("req-legacy", "LAB_UPDATE", IntentStatus.AUTHORIZED_PENDING_REGISTRATION);
        record.setPayloadJson("{\"legacy\":true}");
        plainPersistence.upsert(record);

        IntentRecord read = plainPersistence.findByRequestId(record.getRequestId()).orElseThrow();
        assertThat(new ObjectMapper().readTree(read.getPayloadJson()).path("legacy").asBoolean()).isTrue();
        assertThat(read.getActionPayload()).isNull();
        assertThat(read.getCreatedAt()).isEqualTo(record.getCreatedAt());
        assertThat(read.getUpdatedAt()).isEqualTo(record.getUpdatedAt());
        assertThat(plainPersistence.findByRequestId("does-not-exist")).isEmpty();
    }

    private static IntentRecord record(String id, String action, IntentStatus status) {
        IntentRecord record = new IntentRecord(id, action, "provider");
        record.setStatus(status);
        record.setCreatedAt(Instant.parse("2026-01-01T00:00:00Z"));
        record.setUpdatedAt(record.getCreatedAt());
        record.setNonce(1L);
        record.setExpiresAt(1_800_000_000L);
        return record;
    }
}
