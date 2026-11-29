package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.lenient;

import decentralabs.blockchain.config.FmuSessionTicketProperties;
import decentralabs.blockchain.dto.auth.FmuSessionTicketIssueRequest;
import decentralabs.blockchain.dto.auth.FmuSessionTicketRedeemRequest;
import decentralabs.blockchain.service.wallet.BlockchainBookingService;
import java.sql.ResultSet;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementSetter;
import org.springframework.jdbc.core.ResultSetExtractor;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class FmuSessionTicketServiceTest {

    @Mock
    private JwtService jwtService;

    @Mock
    private ObjectProvider<JdbcTemplate> jdbcTemplateProvider;

    @Mock
    private JdbcTemplate jdbcTemplate;

    @Mock
    private AccessCredentialAuditService accessCredentialAuditService;

    @Mock
    private BlockchainBookingService blockchainBookingService;

    private FmuSessionTicketService service;
    private AccessCodeTokenCipher ticketCipher;

    @BeforeEach
    void setUp() {
        ticketCipher = new AccessCodeTokenCipher(
            Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32])
        );
        service = buildService(null);
        lenient().when(blockchainBookingService.isFmuSessionReservationAuthorized(
            anyString(), anyString(), anyString(), anyString(), anyLong()
        )).thenReturn(true);
    }

    @Test
    void shouldIssueAndRedeemTicketMultipleTimesWithoutDatabase() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);

        FmuSessionTicketIssueRequest issueRequest = new FmuSessionTicketIssueRequest();
        issueRequest.setLabId("42");
        issueRequest.setReservationKey("0xabc");
        var issueResponse = service.issue("Bearer booking-token", issueRequest);

        assertThat(issueResponse.getSessionTicket()).startsWith("st_");
        assertThat(issueResponse.getLabId()).isEqualTo("42");
        assertThat(issueResponse.isOneTimeUse()).isFalse();
        assertThat(issueResponse.getExpiresAt()).isLessThan(((Number) claims.get("exp")).longValue());
        org.mockito.Mockito.verify(accessCredentialAuditService)
            .recordFmuTicketIssuedRequired(org.mockito.Mockito.eq(issueResponse.getSessionTicket()), org.mockito.Mockito.eq(claims), org.mockito.Mockito.anyLong());

        FmuSessionTicketRedeemRequest redeemRequest = new FmuSessionTicketRedeemRequest();
        redeemRequest.setSessionTicket(issueResponse.getSessionTicket());
        redeemRequest.setLabId("42");
        redeemRequest.setReservationKey("0xabc");
        var redeemResponse = service.redeem(redeemRequest, "lab.example");

        assertThat(redeemResponse.getClaims()).containsEntry("resourceType", "fmu");
        assertThat(redeemResponse.getClaims()).containsEntry("accessKey", "test.fmu");
        // Second redeem should also succeed — ticket is reusable within validity period
        var redeemResponse2 = service.redeem(redeemRequest, "lab.example");
        assertThat(redeemResponse2.getClaims()).containsEntry("resourceType", "fmu");
    }

    @Test
    void shouldPersistTicketWhenDatabaseIsAvailable() {
        service = buildService(jdbcTemplate);

        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);

        FmuSessionTicketIssueRequest issueRequest = new FmuSessionTicketIssueRequest();
        issueRequest.setLabId("42");
        issueRequest.setReservationKey("0xabc");

        var issueResponse = service.issue("Bearer booking-token", issueRequest);

        assertThat(issueResponse.getSessionTicket()).startsWith("st_");
        ArgumentCaptor<String> ticketHash = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> encryptedClaims = ArgumentCaptor.forClass(String.class);
        org.mockito.Mockito.verify(jdbcTemplate).update(
            org.mockito.ArgumentMatchers.contains("INSERT INTO fmu_session_tickets"),
            ticketHash.capture(),
            anyString(),
            anyString(),
            encryptedClaims.capture(),
            anyLong()
        );
        assertThat(ticketHash.getValue()).hasSize(64).doesNotContain(issueResponse.getSessionTicket());
        assertThat(encryptedClaims.getValue()).startsWith("v1.").doesNotContain("user-1");
    }

    @Test
    void shouldRedeemPersistedTicketMultipleTimes() throws Exception {
        service = buildService(jdbcTemplate);

        long now = System.currentTimeMillis() / 1000;
        when(jdbcTemplate.update(org.mockito.ArgumentMatchers.contains("DELETE FROM fmu_session_tickets WHERE expires_at"), anyLong())).thenReturn(0);
        when(jdbcTemplate.query(
            anyString(),
            any(PreparedStatementSetter.class),
            org.mockito.ArgumentMatchers.<ResultSetExtractor<Object>>any()
        ))
            .thenAnswer(invocation -> {
                ResultSetExtractor<Object> extractor = invocation.getArgument(2);
                ResultSet resultSet = org.mockito.Mockito.mock(ResultSet.class);
                when(resultSet.next()).thenReturn(true);
                when(resultSet.getString(1)).thenReturn(ticketCipher.encrypt("""
                    {"sub":"user-1","labId":42,"accessKey":"test.fmu","resourceType":"fmu","reservationKey":"0xabc","targetGatewayId":"lab.example","payerInstitutionWallet":"0x1234567890abcdef1234567890abcdef12345678","pucHash":"0x1111111111111111111111111111111111111111111111111111111111111111","nbf":%d,"exp":%d}
                    """.formatted(now - 30, now + 300).trim()));
                when(resultSet.getLong(2)).thenReturn(now + 120);
                return extractor.extractData(resultSet);
            });

        FmuSessionTicketRedeemRequest redeemRequest = new FmuSessionTicketRedeemRequest();
        redeemRequest.setSessionTicket("st_test");
        redeemRequest.setLabId("42");
        redeemRequest.setReservationKey("0xabc");

        var redeemResponse = service.redeem(redeemRequest, "lab.example");
        assertThat(redeemResponse.getClaims()).containsEntry("resourceType", "fmu");

        // Second redeem should also succeed — ticket is reusable within validity period
        var redeemResponse2 = service.redeem(redeemRequest, "lab.example");
        assertThat(redeemResponse2.getClaims()).containsEntry("resourceType", "fmu");
    }

    @Test
    void shouldDeletePersistedTicketWhenRequiredAuditFails() {
        service = buildService(jdbcTemplate);

        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);
        doThrow(new IllegalStateException("audit unavailable"))
            .when(accessCredentialAuditService)
            .recordFmuTicketIssuedRequired(anyString(), any(), anyLong());

        assertThatThrownBy(() -> service.issue("Bearer booking-token", new FmuSessionTicketIssueRequest()))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("audit unavailable");

        org.mockito.Mockito.verify(jdbcTemplate).update(
            org.mockito.ArgumentMatchers.contains("DELETE FROM fmu_session_tickets WHERE ticket_hash"),
            anyString()
        );
    }

    @Test
    void shouldRejectRedeemFromDifferentGateway() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);

        var issueResponse = service.issue("Bearer booking-token", new FmuSessionTicketIssueRequest());
        FmuSessionTicketRedeemRequest redeemRequest = new FmuSessionTicketRedeemRequest();
        redeemRequest.setSessionTicket(issueResponse.getSessionTicket());

        assertThatThrownBy(() -> service.redeem(redeemRequest, "other.example"))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("GATEWAY_ID_MISMATCH");
    }

    @Test
    void shouldRejectRedeemWhenReservationIsNoLongerAccessAuthorizedOnChain() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);

        var issueResponse = service.issue("Bearer booking-token", new FmuSessionTicketIssueRequest());
        when(blockchainBookingService.isFmuSessionReservationAuthorized(
            anyString(), anyString(), anyString(), anyString(), anyLong()
        )).thenReturn(false);

        FmuSessionTicketRedeemRequest redeemRequest = new FmuSessionTicketRedeemRequest();
        redeemRequest.setSessionTicket(issueResponse.getSessionTicket());

        assertThatThrownBy(() -> service.redeem(redeemRequest, "lab.example"))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("RESERVATION_NOT_ACTIVE");
    }

    @Test
    void shouldCheckOnChainAuthorizationBeforeClientSuppliedMetadata() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);

        var issueResponse = service.issue("Bearer booking-token", new FmuSessionTicketIssueRequest());
        FmuSessionTicketRedeemRequest redeemRequest = new FmuSessionTicketRedeemRequest();
        redeemRequest.setSessionTicket(issueResponse.getSessionTicket());
        redeemRequest.setLabId("client-supplied-different-lab");

        assertThatThrownBy(() -> service.redeem(redeemRequest, "lab.example"))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("LAB_MISMATCH");
        verify(blockchainBookingService).isFmuSessionReservationAuthorized(
            anyString(), anyString(), anyString(), anyString(), anyLong()
        );
    }

    @Test
    void shouldRevokeAllTicketsForReservationKey() {
        service = buildService(jdbcTemplate);

        int revoked = service.revokeByReservationKey("0xabc");

        assertThat(revoked).isZero();
        verify(jdbcTemplate).update(
            "DELETE FROM fmu_session_tickets WHERE reservation_key = ?",
            "0xabc"
        );
    }

    @Test
    void shouldRejectNonFmuToken() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        claims.put("resourceType", "lab");
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);

        assertThatThrownBy(() -> service.issue("Bearer booking-token", new FmuSessionTicketIssueRequest()))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("FORBIDDEN");
    }

    @Test
    void shouldRejectMissingBearerToken() {
        assertThatThrownBy(() -> service.issue(null, new FmuSessionTicketIssueRequest()))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("UNAUTHORIZED");
    }

    @Test
    void shouldFailClosedWhenPersistenceIsRequiredButUnavailable() {
        long now = System.currentTimeMillis() / 1000;
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(validClaims(now));
        ReflectionTestUtils.setField(service, "requirePersistence", true);

        assertThatThrownBy(() -> service.issue("Bearer booking-token", new FmuSessionTicketIssueRequest()))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("SESSION_TICKET_PERSISTENCE_UNAVAILABLE");
    }

    @Test
    void issueCopiesTheTrustedPerLabInputUpdateLimitIntoTheRedeemedTicket() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        claims.put("fmuExecutionPolicy", Map.of("maxInputUpdatesPerWindow", 500));
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);
        FmuSessionTicketProperties policy = new FmuSessionTicketProperties();
        policy.setMaxInputUpdatesPerWindowByLabJson("{\"42\": 12}");
        policy.validate();
        ReflectionTestUtils.setField(service, "executionPolicyProperties", policy);

        var issued = service.issue("Bearer booking-token", null);
        FmuSessionTicketRedeemRequest redeem = new FmuSessionTicketRedeemRequest();
        redeem.setSessionTicket(issued.getSessionTicket());

        var redeemed = service.redeem(redeem, "lab.example");

        assertThat(redeemed.getClaims().get("fmuExecutionPolicy"))
            .isEqualTo(Map.of("maxInputUpdatesPerWindow", 12));
    }

    @Test
    void issueRejectsMalformedUntrustedFmuExecutionPolicyWhenApplyingConfiguredLimits() {
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = validClaims(now);
        claims.put("fmuExecutionPolicy", Map.of(7, "invalid-key"));
        when(jwtService.validateToken("booking-token")).thenReturn(true);
        when(jwtService.extractAllClaims("booking-token")).thenReturn(claims);
        FmuSessionTicketProperties policy = new FmuSessionTicketProperties();
        policy.setMaxInputUpdatesPerWindowByLabJson("{\"42\": 12}");
        policy.validate();
        ReflectionTestUtils.setField(service, "executionPolicyProperties", policy);

        assertThatThrownBy(() -> service.issue("Bearer booking-token", null))
            .isInstanceOf(SessionTicketException.class)
            .extracting("code")
            .isEqualTo("FORBIDDEN");
    }

    private FmuSessionTicketService buildService(JdbcTemplate template) {
        when(jdbcTemplateProvider.getIfAvailable()).thenReturn(template);
        FmuSessionTicketService candidate = new FmuSessionTicketService(
            jwtService,
            jdbcTemplateProvider,
            accessCredentialAuditService,
            ticketCipher,
            blockchainBookingService,
            new FmuSessionTicketProperties()
        );
        ReflectionTestUtils.setField(candidate, "maxTtlSeconds", 300L);
        ReflectionTestUtils.setField(candidate, "requirePersistence", false);
        return candidate;
    }

    private Map<String, Object> validClaims(long now) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "user-1");
        claims.put("labId", 42);
        claims.put("accessKey", "test.fmu");
        claims.put("resourceType", "fmu");
        claims.put("reservationKey", "0xabc");
        claims.put("targetGatewayId", "lab.example");
        claims.put("payerInstitutionWallet", "0x1234567890abcdef1234567890abcdef12345678");
        claims.put("pucHash", "0x" + "11".repeat(32));
        claims.put("nbf", now - 30);
        claims.put("exp", now + 300);
        return claims;
    }
}
