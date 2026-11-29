package decentralabs.blockchain.service.accesspolicy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class AccessPolicyPersistenceServiceTest {

    private static final AccessPolicyProfile POLICY = new AccessPolicyProfile(
        "pucv.cl",
        "PUCV access",
        4,
        true,
        AccessPolicyDecision.DENY,
        List.of(new AccessPolicyGroup(
            "students",
            "Students",
            Map.of("schacHomeOrganization", List.of("pucv.cl")),
            List.of("booking"),
            List.of("admin")
        )),
        List.of(new AccessPolicyOverride("booking", AccessPolicyDecision.ALLOW))
    );

    private JdbcTemplate jdbc;
    private ObjectMapper objectMapper;
    private AccessPolicyPersistenceService service;

    @BeforeEach
    void setUp() {
        JdbcDataSource dataSource = new JdbcDataSource();
        dataSource.setURL("jdbc:h2:mem:access-policy-" + UUID.randomUUID() + ";MODE=MySQL;DB_CLOSE_DELAY=-1");
        jdbc = new JdbcTemplate(dataSource);
        jdbc.execute("""
            CREATE TABLE access_policy_profiles (
                institution_id VARCHAR(128) PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                version INT NOT NULL,
                default_decision VARCHAR(16) NOT NULL,
                enabled BOOLEAN NOT NULL,
                groups_json CLOB NOT NULL,
                overrides_json CLOB NOT NULL,
                created_at TIMESTAMP NOT NULL,
                updated_at TIMESTAMP NOT NULL
            )
            """);
        jdbc.execute("""
            CREATE TABLE access_policy_audit_events (
                id BIGINT AUTO_INCREMENT PRIMARY KEY,
                institution_id VARCHAR(128) NOT NULL,
                policy_version INT NOT NULL,
                event_type VARCHAR(64) NOT NULL,
                actor VARCHAR(255),
                details_json CLOB NOT NULL,
                created_at TIMESTAMP NOT NULL
            )
            """);
        objectMapper = new ObjectMapper();
        service = new AccessPolicyPersistenceService(jdbc, objectMapper);
    }

    @Test
    void readsPolicyJsonAndAuditRowsFromPersistence() throws Exception {
        Timestamp createdAt = Timestamp.from(Instant.parse("2026-11-29T10:00:00Z"));
        jdbc.update(
            "INSERT INTO access_policy_profiles VALUES (?,?,?,?,?,?,?,?,?)",
            POLICY.institutionId(), POLICY.name(), POLICY.version(), POLICY.defaultDecision().name(), POLICY.enabled(),
            objectMapper.writeValueAsString(POLICY.groups()), objectMapper.writeValueAsString(POLICY.overrides()),
            createdAt, createdAt
        );
        jdbc.update(
            "INSERT INTO access_policy_audit_events (institution_id,policy_version,event_type,actor,details_json,created_at) VALUES (?,?,?,?,?,?)",
            "pucv.cl", 4, "PUBLISHED", "admin@pucv.cl", "{\"enabled\":true}", createdAt
        );

        assertThat(service.find(" PUCV.CL ")).isEqualTo(POLICY);
        assertThat(service.find("missing.cl")).isNull();
        assertThat(service.audit(" PUCV.CL ", 20))
            .singleElement()
            .satisfies(event -> {
                assertThat(event).containsEntry("event_type", "PUBLISHED");
                assertThat(event).containsEntry("policy_version", 4);
                assertThat(event).containsEntry("actor", "admin@pucv.cl");
                assertThat(event.get("details_json").toString()).contains("\"enabled\":true");
            });
    }

    @Test
    void defaultsAuditEventTypeAndClampsAuditQueryLimits() {
        JdbcTemplate savingJdbc = mock(JdbcTemplate.class);
        doReturn(1).when(savingJdbc).update(anyString(), any(Object[].class));
        AccessPolicyPersistenceService savingService = new AccessPolicyPersistenceService(savingJdbc, objectMapper);
        org.mockito.ArgumentCaptor<Object[]> saveArguments = org.mockito.ArgumentCaptor.captor();
        savingService.save(POLICY, "admin@pucv.cl", null);
        verify(savingJdbc, times(2)).update(anyString(), saveArguments.capture());
        assertThat(saveArguments.getAllValues().get(1)[2]).isEqualTo("UPDATED");

        Timestamp first = Timestamp.from(Instant.parse("2026-11-29T10:00:00Z"));
        Timestamp second = Timestamp.from(Instant.parse("2026-11-29T10:00:01Z"));
        Timestamp third = Timestamp.from(Instant.parse("2026-11-29T10:00:02Z"));
        jdbc.update(
            "INSERT INTO access_policy_audit_events (institution_id,policy_version,event_type,actor,details_json,created_at) VALUES (?,?,?,?,?,?)",
            "pucv.cl", 1, "UPDATED", "admin", "{}", first
        );
        jdbc.update(
            "INSERT INTO access_policy_audit_events (institution_id,policy_version,event_type,actor,details_json,created_at) VALUES (?,?,?,?,?,?)",
            "pucv.cl", 2, "PREVIOUS", "other", "{}", second
        );
        jdbc.update(
            "INSERT INTO access_policy_audit_events (institution_id,policy_version,event_type,actor,details_json,created_at) VALUES (?,?,?,?,?,?)",
            "pucv.cl", 3, "OLDER", "other", "{}", third
        );

        assertThat(service.audit("pucv.cl", 0)).hasSize(1);
        assertThat(service.audit("pucv.cl", 2)).extracting(event -> event.get("event_type"))
            .containsExactly("OLDER", "PREVIOUS");
        assertThat(service.audit("pucv.cl", 101)).hasSize(3);
    }

    @Test
    void fallsBackToTheCachedProfileWhenStoredJsonCannotBeRead() {
        service.save(POLICY, "admin@pucv.cl", "PUBLISHED");
        jdbc.update("UPDATE access_policy_profiles SET groups_json=? WHERE institution_id=?", "not-json", "pucv.cl");

        assertThat(service.find("pucv.cl")).isSameAs(POLICY);
    }

    @Test
    void keepsThePolicyInMemoryWhenTheOptionalPersistenceSchemaIsUnavailable() {
        JdbcDataSource unavailableDataSource = new JdbcDataSource();
        unavailableDataSource.setURL("jdbc:h2:mem:missing-access-policy-" + UUID.randomUUID());
        JdbcTemplate unavailableJdbc = new JdbcTemplate(unavailableDataSource);
        AccessPolicyPersistenceService fallback = new AccessPolicyPersistenceService(unavailableJdbc, objectMapper);

        fallback.save(POLICY, "admin@pucv.cl", null);

        assertThat(fallback.find("pucv.cl")).isSameAs(POLICY);
        assertThat(fallback.audit("pucv.cl", 20)).isEmpty();
    }
}
