package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentMatchers;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class SessionStartedOnChainPublisherServiceTest {
    private static final BigInteger CHAIN_ID = BigInteger.valueOf(11155111);

    @Mock private ObjectProvider<JdbcTemplate> jdbcTemplateProvider;
    @Mock private JdbcTemplate jdbcTemplate;
    @Mock private SessionStartedOnChainClient onChainClient;
    @Mock private InstitutionalWalletTransactionDispatcher transactionDispatcher;

    @BeforeEach
    void noUnknownTransactionsByDefault() {
        lenient().when(onChainClient.connectedChainId()).thenReturn(CHAIN_ID);
        lenient().when(onChainClient.signerAddress()).thenReturn("0xwallet");
        lenient().when(jdbcTemplate.query(
            contains("WHERE onchain_status = 'STUCK_UNKNOWN'"), anyTransactionRowMapper(), any(Object[].class)
        )).thenReturn(List.of());
    }

    @Test
    void dispatchesWithDurablyReservedNonceAndDoesNotWaitForReceipt() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        when(onChainClient.prepareSessionStarted(any(), eq(BigInteger.valueOf(45)), eq(0)))
            .thenReturn(prepared("0x" + "a".repeat(64)));
        mockDispatch(BigInteger.valueOf(45), "0x" + "a".repeat(64));

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(onChainClient).prepareSessionStarted(any(), eq(BigInteger.valueOf(45)), eq(0));
        verify(jdbcTemplate).update(contains("onchain_wallet_address = ?"), any(Object[].class));
        verify(jdbcTemplate).update(contains("onchain_status = 'SUBMITTED'"), any(Object[].class));
        verify(onChainClient, never()).transactionState(anyString());
    }

    @Test
    void quarantinesAlreadyUsedObservationBeforeBroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        org.mockito.Mockito.doThrow(new SessionStartedOnChainClient.SessionStartedPreflightException(
            "SessionStarted preflight reverted: Session already used"
        )).when(onChainClient).validateSessionStartedPreflight(any());

        assertThat(service.publishPending(10)).isZero();

        verify(onChainClient).validateSessionStartedPreflight(any());
        verify(transactionDispatcher, never()).dispatchPrepared(anyString(), any(), any(), any(), any(), any(), any());
        verify(jdbcTemplate).update(contains("onchain_status = ?"), any(Object[].class));
    }

    @Test
    void retriesManualInterventionCausedByStartedAtBeingInTheFuture() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("MANUAL_INTERVENTION", 1, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        org.mockito.Mockito.doThrow(new SessionStartedOnChainClient.SessionStartedPreflightException(
            "SessionStarted preflight reverted: execution reverted: StartedAt in future"
        )).when(onChainClient).validateSessionStartedPreflight(any());

        assertThat(service.publishPending(10)).isZero();

        verify(onChainClient).validateSessionStartedPreflight(any());
        verify(transactionDispatcher, never()).dispatchPrepared(anyString(), any(), any(), any(), any(), any(), any());
        verify(jdbcTemplate).update(contains("onchain_status = CASE WHEN"), any(Object[].class));
    }

    @Test
    void claimsSessionStartedWithDatabaseOwnedLeaseAndFencesDurableWrites() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.prepareSessionStarted(any(), eq(BigInteger.valueOf(45)), eq(0)))
            .thenReturn(prepared("0x" + "a".repeat(64)));
        mockDispatch(BigInteger.valueOf(45), "0x" + "a".repeat(64));

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate, atLeastOnce()).update(contains("onchain_claim_id = ?"), any(Object[].class));
        verify(jdbcTemplate).update(
            contains("onchain_claim_expires_at = TIMESTAMPADD(MICROSECOND, ?, CURRENT_TIMESTAMP(6))"),
            any(Object[].class)
        );
        verify(jdbcTemplate, atLeastOnce()).update(
            argThat(sql -> sql.contains("onchain_claim_id = ?") && sql.contains("onchain_version = ?")),
            any(Object[].class)
        );
        verify(jdbcTemplate, atLeastOnce()).update(
            argThat(sql -> sql.contains("onchain_claim_id = ?")
                && sql.contains("onchain_claimed_by = ?")
                && sql.contains("onchain_claim_version = ?")),
            any(Object[].class)
        );
    }

    @Test
    void receiptMonitorMarksSubmittedTransactionAsMined() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "b".repeat(64);
        mockSubmittedQuery(List.of(
            mappedRecord("SUBMITTED", 1, "0xwallet", BigInteger.valueOf(45), hash, Instant.now())
        ));
        mockPendingEmpty();
        when(onChainClient.transactionStateStrict(hash)).thenReturn(SessionStartedOnChainClient.TransactionState.SUCCEEDED);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).update(contains("onchain_status = 'MINED_SUCCESS'"), any(Object[].class));
        verify(onChainClient).transactionStateStrict(hash);
        verify(onChainClient, never()).transactionState(hash);
        verify(transactionDispatcher, never()).dispatchPrepared(anyString(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void reusesReservedNonceForReplacementBroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("RETRY", 2, "0xwallet", BigInteger.valueOf(47), "0x" + "c".repeat(64), Instant.now());
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        when(onChainClient.prepareSessionStarted(any(), eq(BigInteger.valueOf(47)), eq(2)))
            .thenReturn(prepared("0x" + "d".repeat(64)));
        mockDispatchWithExistingNonce(BigInteger.valueOf(47), "0x" + "d".repeat(64));

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(transactionDispatcher).dispatchPrepared(
            eq("0xwallet"), eq(CHAIN_ID), eq(BigInteger.valueOf(47)), any(), any(), any(), any()
        );
        verify(onChainClient).prepareSessionStarted(any(), eq(BigInteger.valueOf(47)), eq(2));
    }

    @Test
    void rebroadcastsPersistedSessionStartedMaterialBeforePreparingReplacement() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "9".repeat(64);
        String raw = "0xf861-persisted";
        SessionStartedTransactionRecord stale = mappedRecord(
            "SUBMITTING", 2, "0xwallet", BigInteger.valueOf(47), hash,
            Instant.now().minusSeconds(600), raw
        );
        mockSubmittedQuery(List.of());
        mockPendingQuery(stale);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.transactionStateStrict(hash)).thenReturn(SessionStartedOnChainClient.TransactionState.PENDING);
        when(onChainClient.transactionVisible(hash)).thenReturn(false);
        when(transactionDispatcher.rebroadcastPrepared(any())).thenReturn(hash);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(transactionDispatcher).rebroadcastPrepared(
            eq(new InstitutionalWalletTransactionDispatcher.PreparedTransaction(raw, hash))
        );
        verify(transactionDispatcher, never()).dispatchPrepared(anyString(), any(), any(), any(), any(), any(), any());
        verify(onChainClient, never()).prepareSessionStarted(any(), any(), any(Integer.class));
    }

    @Test
    void persistedSubmissionWithMinedSuccessIsFinalizedWithoutRebroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "6".repeat(64);
        SessionStartedTransactionRecord persisted = mappedRecord(
            "SUBMITTING", 2, "0xwallet", BigInteger.valueOf(47), hash,
            Instant.now().minusSeconds(30), "0xf861-signed"
        );
        mockSubmittedQuery(List.of());
        mockPendingQuery(persisted);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.transactionStateStrict(hash)).thenReturn(SessionStartedOnChainClient.TransactionState.SUCCEEDED);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).update(contains("onchain_status = 'MINED_SUCCESS'"), any(Object[].class));
        verify(onChainClient).transactionStateStrict(hash);
        verify(transactionDispatcher, never()).rebroadcastPrepared(any());
    }

    @Test
    void persistedSubmissionWithMinedFailureIsTerminalizedWithoutRebroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "7".repeat(64);
        SessionStartedTransactionRecord persisted = mappedRecord(
            "SUBMITTING", 2, "0xwallet", BigInteger.valueOf(48), hash,
            Instant.now().minusSeconds(30), "0xf861-signed"
        );
        mockSubmittedQuery(List.of());
        mockPendingQuery(persisted);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.transactionStateStrict(hash)).thenReturn(SessionStartedOnChainClient.TransactionState.FAILED);

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(contains("onchain_status = 'MINED_FAILED'"), any(Object[].class));
        verify(onChainClient).transactionStateStrict(hash);
        verify(transactionDispatcher, never()).rebroadcastPrepared(any());
    }

    @Test
    void preparesAndBroadcastsARealSameNonceReplacementForAStalePendingAttestation() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        SessionStartedTransactionRecord replacement = mappedRecord(
            "REPLACEMENT_PENDING", 1, "0xwallet", BigInteger.valueOf(47),
            "0x" + "1".repeat(64), Instant.now().minusSeconds(600), "0xf861-old"
        );
        mockSubmittedQuery(List.of());
        mockPendingQuery(replacement);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        when(onChainClient.prepareSessionStarted(
            any(), eq(BigInteger.valueOf(47)), eq(1), isNull(BigInteger.class)
        )).thenReturn(new InstitutionalWalletTransactionDispatcher.PreparedTransaction(
            "0xf861-new", "0x" + "2".repeat(64), BigInteger.valueOf(2)
        ));
        when(transactionDispatcher.dispatchPrepared(
            eq("0xwallet"), eq(CHAIN_ID), eq(BigInteger.valueOf(47)), any(), any(), any(), any()
        )).thenAnswer(invocation -> {
            Function<BigInteger, InstitutionalWalletTransactionDispatcher.PreparedTransaction> preparer =
                invocation.getArgument(4);
            Consumer<InstitutionalWalletTransactionDispatcher.PreparedTransaction> preparedConsumer =
                invocation.getArgument(5);
            Consumer<String> hashConsumer = invocation.getArgument(6);
            var prepared = preparer.apply(BigInteger.valueOf(47));
            preparedConsumer.accept(prepared);
            hashConsumer.accept(prepared.transactionHash());
            return prepared.transactionHash();
        });

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(onChainClient).prepareSessionStarted(
            any(), eq(BigInteger.valueOf(47)), eq(1), isNull(BigInteger.class)
        );
        verify(transactionDispatcher).dispatchPrepared(
            eq("0xwallet"), eq(CHAIN_ID), eq(BigInteger.valueOf(47)), any(), any(), any(), any()
        );
        verify(jdbcTemplate).update(
            argThat(sql -> sql.contains("session_started_attestation_hash_history")
                && sql.contains("onchain_claim_id = ?")
                && sql.contains("onchain_claimed_by = ?")
                && sql.contains("onchain_claim_version = ?")),
            any(Object[].class)
        );
        verify(jdbcTemplate, atLeastOnce()).update(contains("onchain_version = onchain_version + 1"), any(Object[].class));
    }

    @Test
    void marksAlreadyRecordedSessionWithoutBroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(true);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(transactionDispatcher, never()).dispatchPrepared(anyString(), any(), any(), any(), any(), any(), any());
        verify(jdbcTemplate).update(contains("onchain_status = 'MINED_SUCCESS'"), any(Object[].class));
    }

    @Test
    void queryExcludesAttestationsAtMaxPublishAttempts() {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        ReflectionTestUtils.setField(service, "maxAttempts", 3);
        mockSubmittedQuery(List.of());
        when(jdbcTemplate.query(contains("onchain_status IN"), anyTransactionRowMapper(), any(Object[].class)))
            .thenReturn(List.of());

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).query(
            contains("onchain_publish_attempts < ?"), anyTransactionRowMapper(), any(Object[].class)
        );
    }

    @Test
    void staleSubmittingAtMaxAttemptsIsMovedToManualIntervention() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        ReflectionTestUtils.setField(service, "maxAttempts", 3);
        mockSubmittedQuery(List.of());
        mockPendingQuery("SUBMITTING", 3, null, null, null, Instant.now().minusSeconds(600));
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).update(
            argThat(sql -> sql.contains("onchain_status = 'MANUAL_INTERVENTION'")
                && sql.contains("onchain_publish_attempts >= ?")),
            any(Object[].class)
        );
        verify(onChainClient).hasSessionStarted("0xabc");
    }

    @Test
    void reconcilesExhaustedStaleSubmittingMaterialBeforeManualIntervention() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        ReflectionTestUtils.setField(service, "maxAttempts", 3);
        String hash = "0x" + "c".repeat(64);
        SessionStartedTransactionRecord stale = mappedRecord(
            "SUBMITTING", 3, "0xwallet", BigInteger.valueOf(45), hash,
            Instant.now().minusSeconds(600), "0xf861-persisted"
        );
        mockSubmittedQuery(List.of());
        mockPendingQuery(stale);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.transactionStateStrict(hash))
            .thenReturn(SessionStartedOnChainClient.TransactionState.PENDING);
        when(onChainClient.transactionVisible(hash)).thenReturn(true);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).update(
            argThat(sql -> sql.contains("onchain_status = 'SUBMITTED'")
                && sql.contains("onchain_tx_hash <=> ?")),
            any(Object[].class)
        );
        verify(jdbcTemplate, never()).update(
            contains("onchain_status = 'MANUAL_INTERVENTION'"), any(Object[].class)
        );
    }

    @Test
    void staleThresholdUsesTheDatabaseClock() {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        ReflectionTestUtils.setField(service, "lockTimeoutSeconds", 42L);
        mockSubmittedQuery(List.of());
        mockPendingEmpty();

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).query(
            argThat(sql -> sql.contains("TIMESTAMPADD(SECOND, -?, CURRENT_TIMESTAMP)")),
            anyTransactionRowMapper(), any(Object[].class)
        );
    }

    @Test
    void submittedStaleThresholdUsesTheDatabaseClock() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "c".repeat(64);
        mockSubmittedQuery(List.of(mappedRecord(
            "SUBMITTED", 1, "0xwallet", BigInteger.valueOf(45), hash,
            Instant.now().minusSeconds(600)
        )));
        mockPendingEmpty();
        when(onChainClient.transactionStateStrict(hash))
            .thenReturn(SessionStartedOnChainClient.TransactionState.PENDING);

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            argThat(sql -> sql.contains("TIMESTAMPADD(MICROSECOND, -?, CURRENT_TIMESTAMP)")),
            any(Object[].class)
        );
    }

    @Test
    void skipsWhenDatasourceIsUnavailable() {
        SessionStartedOnChainPublisherService service = buildService(null);
        assertThat(service.publishPending()).isZero();
        verify(onChainClient, never()).hasSessionStarted(anyString());
    }

    @Test
    void reservationGuardSupersedesConcurrentDuplicateBeforeBroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenAnswer(invocation -> {
            String sql = invocation.getArgument(0);
            if (sql.contains("onchain_reservation_guard = reservation_key")) {
                throw new DuplicateKeyException("reservation already claimed");
            }
            return 1;
        });

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(contains("onchain_status = 'SUPERSEDED'"), any(Object[].class));
        verify(transactionDispatcher, never()).dispatchPrepared(anyString(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void quarantinesUncertainBroadcastWithoutClearingTheReservationGuard() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        org.mockito.Mockito.doThrow(new InstitutionalWalletDispatchException(
            "broadcast outcome uncertain", new IllegalStateException("rpc response lost")
        )).when(transactionDispatcher).dispatchPrepared(
            anyString(), isNull(), isNull(), any(), any(), any(), any()
        );

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            contains("onchain_status = 'STUCK_UNKNOWN'"),
            any(Object[].class)
        );
        verify(jdbcTemplate, never()).update(contains("onchain_reservation_guard = CASE"), any(Object[].class));
    }

    @Test
    void retriesWhenNonceAllocationFailsBeforeBroadcast() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        org.mockito.Mockito.doThrow(new InstitutionalWalletDispatchException(
            "nonce allocation blocked",
            InstitutionalWalletDispatchException.Outcome.PRE_BROADCAST_BLOCKED,
            new IllegalStateException("wallet busy")
        )).when(transactionDispatcher).dispatchPrepared(
            anyString(), isNull(), isNull(), any(), any(), any(), any()
        );

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            contains("onchain_status = ?"),
            any(Object[].class)
        );
        verify(jdbcTemplate, never()).update(contains("onchain_status = 'STUCK_UNKNOWN'"), any(Object[].class));
    }

    @Test
    void sendsPermanentPreparationFailureToManualIntervention() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("QUEUED", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        org.mockito.Mockito.doThrow(new InstitutionalWalletDispatchException(
            "signed transaction encoding is invalid",
            InstitutionalWalletDispatchException.Outcome.PRE_BROADCAST_PERMANENT,
            new IllegalArgumentException("bad calldata")
        )).when(transactionDispatcher).dispatchPrepared(
            anyString(), isNull(), isNull(), any(), any(), any(), any()
        );

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            contains("onchain_status = ?"),
            any(Object[].class)
        );
    }

    @Test
    void automaticallyReopensFailedPreBroadcastAttestation() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("FAILED", 5, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        when(onChainClient.prepareSessionStarted(any(), eq(BigInteger.valueOf(45)), eq(0)))
            .thenReturn(prepared("0x" + "a".repeat(64)));
        mockDispatch(BigInteger.valueOf(45), "0x" + "a".repeat(64));

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).query(
            contains("onchain_status = 'FAILED'"), anyTransactionRowMapper(), any(Object[].class)
        );
        verify(jdbcTemplate).update(
            contains("WHEN onchain_status = 'FAILED' THEN 1"),
            any(Object[].class)
        );
        verify(jdbcTemplate).update(contains("onchain_status = 'SUBMITTED'"), any(Object[].class));
    }

    @Test
    void recoversExpiredSubmittingAttestationThatLostBeforeNonceReservation() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        mockSubmittedQuery(List.of());
        mockPendingQuery("SUBMITTING", 1, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        when(onChainClient.prepareSessionStarted(any(), eq(BigInteger.valueOf(45)), eq(1)))
            .thenReturn(prepared("0x" + "a".repeat(64)));
        mockDispatch(BigInteger.valueOf(45), "0x" + "a".repeat(64));

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).query(
            contains("onchain_status IN ('QUEUED', 'RETRY', 'SUBMITTING', 'REPLACEMENT_PENDING')"),
            anyTransactionRowMapper(), any(Object[].class)
        );
        verify(onChainClient).prepareSessionStarted(any(), eq(BigInteger.valueOf(45)), eq(1));
        verify(jdbcTemplate).update(contains("onchain_wallet_address = ?"), any(Object[].class));
    }

    @Test
    void transitionsAnExhaustedTransientPreBroadcastRetryToManualIntervention() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        ReflectionTestUtils.setField(service, "maxAttempts", 1);
        mockSubmittedQuery(List.of());
        mockPendingQuery("RETRY", 0, null, null, null, null);
        when(jdbcTemplate.update(anyString(), any(Object[].class))).thenReturn(1);
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.signerAddress()).thenReturn("0xwallet");
        org.mockito.Mockito.doThrow(new InstitutionalWalletDispatchException(
            "temporary signing RPC failure",
            InstitutionalWalletDispatchException.Outcome.PRE_BROADCAST_TRANSIENT,
            new IllegalStateException("rpc unavailable")
        )).when(transactionDispatcher).dispatchPrepared(
            anyString(), isNull(), isNull(), any(), any(), any(), any()
        );

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            contains("CASE WHEN onchain_publish_attempts >= ?"),
            any(Object[].class)
        );
    }

    @Test
    void reconcilesUnknownSessionFromAuthoritativeContractState() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        SessionStartedTransactionRecord unknown = mappedRecord(
            "STUCK_UNKNOWN", 5, "0xwallet", BigInteger.valueOf(45),
            "0x" + "e".repeat(64), Instant.now().minusSeconds(60)
        );
        mockUnknownQuery(List.of(unknown));
        mockSubmittedQuery(List.of());
        mockPendingEmpty();
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(true);

        assertThat(service.publishPending(10)).isEqualTo(1);

        verify(jdbcTemplate).update(contains("onchain_status = 'MINED_SUCCESS'"), any(Object[].class));
        verify(onChainClient, never()).transactionStateStrict(anyString());
    }

    @Test
    void retriesUnknownSessionOnlyWhenNodeProvesItsNonceWasNotConsumed() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "f".repeat(64);
        SessionStartedTransactionRecord unknown = mappedRecord(
            "STUCK_UNKNOWN", 5, "0xwallet", BigInteger.valueOf(45), hash,
            Instant.now().minusSeconds(60)
        );
        mockUnknownQuery(List.of(unknown));
        mockSubmittedQuery(List.of());
        mockPendingEmpty();
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.transactionStateStrict(hash))
            .thenReturn(SessionStartedOnChainClient.TransactionState.PENDING);
        when(onChainClient.transactionVisible(hash)).thenReturn(false);
        when(onChainClient.pendingNonce("0xwallet")).thenReturn(BigInteger.valueOf(45));

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            contains("onchain_status = 'RETRY'"), any(Object[].class)
        );
    }

    @Test
    void returnsVisibleUnknownSessionToSubmittedMonitoring() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        String hash = "0x" + "a".repeat(64);
        SessionStartedTransactionRecord unknown = mappedRecord(
            "STUCK_UNKNOWN", 5, "0xwallet", BigInteger.valueOf(45), hash,
            Instant.now().minusSeconds(60)
        );
        mockUnknownQuery(List.of(unknown));
        mockSubmittedQuery(List.of());
        mockPendingEmpty();
        when(onChainClient.hasSessionStarted("0xabc")).thenReturn(false);
        when(onChainClient.transactionStateStrict(hash)).thenReturn(SessionStartedOnChainClient.TransactionState.PENDING);
        when(onChainClient.transactionVisible(hash)).thenReturn(true);

        assertThat(service.publishPending(10)).isZero();

        verify(jdbcTemplate).update(
            contains("onchain_status = 'SUBMITTED'"), any(Object[].class)
        );
        verify(onChainClient, never()).pendingNonce(anyString());
        verify(onChainClient, never()).broadcastSignedRawTransaction(anyString());
    }

    private SessionStartedOnChainPublisherService buildService(JdbcTemplate template) {
        when(jdbcTemplateProvider.getIfAvailable()).thenReturn(template);
        SessionStartedOnChainPublisherService service = new SessionStartedOnChainPublisherService(
            jdbcTemplateProvider, onChainClient, transactionDispatcher
        );
        ReflectionTestUtils.setField(service, "maxAttempts", 5);
        return service;
    }

    private void mockSubmittedQuery(List<SessionStartedTransactionRecord> rows) {
        when(jdbcTemplate.query(
            contains("WHERE onchain_status = 'SUBMITTED'"), anyTransactionRowMapper(), any(Object[].class)
        )).thenAnswer(invocation -> rows);
    }

    private void mockUnknownQuery(List<SessionStartedTransactionRecord> rows) {
        when(jdbcTemplate.query(
            contains("WHERE onchain_status = 'STUCK_UNKNOWN'"), anyTransactionRowMapper(), any(Object[].class)
        )).thenAnswer(invocation -> rows);
    }

    private void mockPendingEmpty() {
        when(jdbcTemplate.query(
            contains("onchain_status IN"), anyTransactionRowMapper(), any(Object[].class)
        )).thenReturn(List.of());
    }

    private void mockPendingQuery(
        String status, int attempts, String wallet, BigInteger txNonce, String hash, Instant submittedAt
    ) throws Exception {
        when(jdbcTemplate.query(
            contains("onchain_status IN"), anyTransactionRowMapper(), any(Object[].class)
        )).thenAnswer(invocation -> {
            RowMapper<?> mapper = invocation.getArgument(1);
            return List.of(mapRow(mapper, status, attempts, wallet, txNonce, hash, submittedAt));
        });
    }

    private void mockPendingQuery(SessionStartedTransactionRecord record) {
        when(jdbcTemplate.query(
            contains("onchain_status IN"), anyTransactionRowMapper(), any(Object[].class)
        )).thenAnswer(invocation -> List.of(record));
    }

    private SessionStartedTransactionRecord mappedRecord(
        String status, int attempts, String wallet, BigInteger txNonce, String hash, Instant submittedAt
    ) throws Exception {
        return mappedRecord(status, attempts, wallet, txNonce, hash, submittedAt, null);
    }

    private SessionStartedTransactionRecord mappedRecord(
        String status, int attempts, String wallet, BigInteger txNonce, String hash,
        Instant submittedAt, String rawTransaction
    ) throws Exception {
        RowMapper<SessionStartedTransactionRecord> mapper = extractMapper();
        return mapRow(mapper, status, attempts, wallet, txNonce, hash, submittedAt, rawTransaction);
    }

    @SuppressWarnings("unchecked")
    private RowMapper<SessionStartedTransactionRecord> extractMapper() throws Exception {
        SessionStartedOnChainPublisherService service = buildService(jdbcTemplate);
        var method = SessionStartedOnChainPublisherService.class.getDeclaredMethod("transactionRowMapper");
        method.setAccessible(true);
        return (RowMapper<SessionStartedTransactionRecord>) method.invoke(service);
    }

    private SessionStartedTransactionRecord mapRow(
        RowMapper<?> mapper, String status, int attempts, String wallet,
        BigInteger txNonce, String hash, Instant submittedAt
    ) throws Exception {
        return mapRow(mapper, status, attempts, wallet, txNonce, hash, submittedAt, null);
    }

    private SessionStartedTransactionRecord mapRow(
        RowMapper<?> mapper, String status, int attempts, String wallet,
        BigInteger txNonce, String hash, Instant submittedAt, String rawTransaction
    ) throws Exception {
        ResultSet rs = org.mockito.Mockito.mock(ResultSet.class);
        when(rs.getLong("id")).thenReturn(7L);
        when(rs.getString("reservation_key")).thenReturn("0xabc");
        when(rs.getString("lab_id")).thenReturn("42");
        when(rs.getString("puc_hash")).thenReturn("0x" + "1".repeat(64));
        when(rs.getString("signer_address")).thenReturn(wallet == null ? "0xwallet" : wallet);
        when(rs.getString("gateway_id")).thenReturn("gateway-a");
        when(rs.getString("session_id")).thenReturn("guac-session-1");
        when(rs.getString("access_type")).thenReturn("guacamole");
        when(rs.getTimestamp("started_at")).thenReturn(Timestamp.from(Instant.ofEpochSecond(1_700_010_000L)));
        when(rs.getString("nonce")).thenReturn("0x" + "2".repeat(64));
        when(rs.getString("credential_hash")).thenReturn("a".repeat(64));
        when(rs.getString("client_proof_hash")).thenReturn("0x" + "3".repeat(64));
        when(rs.getString("signature")).thenReturn("0x" + "4".repeat(130));
        when(rs.getString("onchain_status")).thenReturn(status);
        when(rs.getInt("onchain_publish_attempts")).thenReturn(attempts);
        when(rs.getString("onchain_wallet_address")).thenReturn(wallet);
        when(rs.getObject("onchain_chain_id")).thenReturn(txNonce == null ? null : new BigDecimal(CHAIN_ID));
        when(rs.getObject("onchain_nonce")).thenReturn(txNonce == null ? null : new BigDecimal(txNonce));
        if (txNonce != null) {
            when(rs.getBigDecimal("onchain_chain_id")).thenReturn(new BigDecimal(CHAIN_ID));
            when(rs.getBigDecimal("onchain_nonce")).thenReturn(new BigDecimal(txNonce));
        }
        when(rs.getString("onchain_tx_hash")).thenReturn(hash);
        when(rs.getTimestamp("onchain_submitted_at"))
            .thenReturn(submittedAt == null ? null : Timestamp.from(submittedAt));
        when(rs.getString("onchain_signed_raw_transaction")).thenReturn(rawTransaction);
        @SuppressWarnings("unchecked")
        SessionStartedTransactionRecord record =
            ((RowMapper<SessionStartedTransactionRecord>) mapper).mapRow(rs, 0);
        return record;
    }

    private void mockDispatch(BigInteger nonce, String hash) throws Exception {
        when(transactionDispatcher.dispatchPrepared(eq("0xwallet"), isNull(), isNull(), any(), any(), any(), any()))
            .thenAnswer(invocation -> executePreparedDispatch(invocation, nonce, hash, true));
    }

    private void mockDispatchWithExistingNonce(BigInteger nonce, String hash) throws Exception {
        when(transactionDispatcher.dispatchPrepared(eq("0xwallet"), eq(CHAIN_ID), eq(nonce), any(), any(), any(), any()))
            .thenAnswer(invocation -> executePreparedDispatch(invocation, nonce, hash, false));
    }

    private String executePreparedDispatch(
        org.mockito.invocation.InvocationOnMock invocation, BigInteger nonce, String hash, boolean persistNonce
    ) {
        BiConsumer<BigInteger, BigInteger> nonceConsumer = invocation.getArgument(3);
        Function<BigInteger, InstitutionalWalletTransactionDispatcher.PreparedTransaction> preparer = invocation.getArgument(4);
        Consumer<InstitutionalWalletTransactionDispatcher.PreparedTransaction> preparedConsumer = invocation.getArgument(5);
        Consumer<String> hashConsumer = invocation.getArgument(6);
        if (persistNonce) nonceConsumer.accept(CHAIN_ID, nonce);
        var prepared = preparer.apply(nonce);
        assertThat(prepared.transactionHash()).isEqualTo(hash);
        preparedConsumer.accept(prepared);
        hashConsumer.accept(prepared.transactionHash());
        return hash;
    }

    private InstitutionalWalletTransactionDispatcher.PreparedTransaction prepared(String hash) {
        return new InstitutionalWalletTransactionDispatcher.PreparedTransaction("0x01", hash);
    }

    private RowMapper<?> anyTransactionRowMapper() {
        return ArgumentMatchers.<RowMapper<?>>any();
    }
}
