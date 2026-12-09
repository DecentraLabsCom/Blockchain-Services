package decentralabs.blockchain.service.wallet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.service.auth.InstitutionalWalletNonceReservationService;
import java.math.BigInteger;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

@Testcontainers(disabledWithoutDocker = true)
class InstitutionalTransactionOutboxMySqlIntegrationTest {

    private static final BigInteger SEPOLIA = BigInteger.valueOf(11155111);
    private static final String WALLET_A = "0x" + "aa".repeat(20);
    private static final String WALLET_B = "0x" + "bb".repeat(20);
    private static final String RECIPIENT = "0x" + "cc".repeat(20);

    @Container
    @SuppressWarnings("resource")
    private static final MySQLContainer MYSQL = new MySQLContainer("mysql:8.4")
        .withDatabaseName("blockchain_services")
        .withUsername("test")
        .withPassword("test");

    private static DriverManagerDataSource dataSource;
    private JdbcTemplate jdbc;
    private InstitutionalWalletNonceReservationService nonceReservationService;
    private InstitutionalTransactionOutboxService service;

    @BeforeAll
    static void migrateSchema() {
        dataSource = new DriverManagerDataSource(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
    }

    @BeforeEach
    void resetOutbox() {
        jdbc = new JdbcTemplate(dataSource);
        jdbc.update("DELETE FROM institutional_transaction_outbox_hash_history");
        jdbc.update("DELETE FROM institutional_transaction_outbox");
        nonceReservationService = mock(InstitutionalWalletNonceReservationService.class);
        service = new InstitutionalTransactionOutboxService(
            new StaticListableBeanFactory(Map.of("jdbcTemplate", jdbc)).getBeanProvider(JdbcTemplate.class),
            nonceReservationService
        );
    }

    @Test
    void replacementLifecyclePersistsHashesFencesTransitionsAndPromotesTheMinedHash() {
        when(nonceReservationService.reserve(WALLET_A, SEPOLIA, BigInteger.TEN)).thenReturn(BigInteger.TEN);
        var reserved = service.reserveOrLoad(
            WALLET_A, SEPOLIA, BigInteger.TEN, "replace-operation", BigInteger.valueOf(100),
            BigInteger.valueOf(21_000), RECIPIENT, BigInteger.ZERO, "0x1234"
        );
        assertThat(reserved.status()).isEqualTo("RESERVED");
        assertThat(reserved.nonce()).isEqualTo(BigInteger.TEN);

        var sameOperation = service.reserveOrLoad(
            WALLET_A, SEPOLIA, BigInteger.valueOf(99), "replace-operation", BigInteger.valueOf(200),
            BigInteger.valueOf(21_001), RECIPIENT.toUpperCase(), BigInteger.ZERO, "0X1234"
        );
        assertThat(sameOperation.id()).isEqualTo(reserved.id());
        verify(nonceReservationService).reserve(WALLET_A, SEPOLIA, BigInteger.TEN);

        assertThatThrownBy(() -> service.reserveOrLoad(
            WALLET_A, SEPOLIA, BigInteger.valueOf(11), "later-operation", BigInteger.valueOf(100),
            BigInteger.valueOf(21_000), RECIPIENT, BigInteger.ZERO, "0xabcd"
        )).isInstanceOf(InstitutionalTransactionOutboxService.TransactionBlockedException.class);

        service.markSigned(reserved, "0xraw-original", "0xhash-original", BigInteger.valueOf(100));
        var prepared = service.findByOperationKey(WALLET_A, SEPOLIA, "replace-operation").orElseThrow();
        service.markSubmitted(prepared, "0xhash-original");
        var submitted = service.findByOperationKey(WALLET_A, SEPOLIA, "replace-operation").orElseThrow();
        service.markReplacementPending(submitted, "replacement required");
        var replacementPending = service.findByOperationKey(WALLET_A, SEPOLIA, "replace-operation").orElseThrow();

        service.markReplacementPrepared(
            replacementPending, "0xhash-original", "0xraw-replacement", "0xhash-replacement", BigInteger.valueOf(150)
        );
        var replacementPrepared = service.findByOperationKey(WALLET_A, SEPOLIA, "replace-operation").orElseThrow();
        assertThat(replacementPrepared.status()).isEqualTo("PREPARED");
        assertThat(replacementPrepared.currentGasPrice()).isEqualTo(BigInteger.valueOf(150));
        assertThat(service.findReplacedHashes(replacementPrepared.id())).containsExactly("0xhash-original");

        service.markReplacementSubmitted(replacementPending, "0xhash-replacement");
        var replacementSubmitted = service.findByOperationKey(WALLET_A, SEPOLIA, "replace-operation").orElseThrow();
        service.markMinedSuccess(replacementSubmitted, "0xhash-original");

        var completed = service.findByOperationKey(WALLET_A, SEPOLIA, "replace-operation").orElseThrow();
        assertThat(completed.status()).isEqualTo("MINED_SUCCESS");
        assertThat(completed.txHash()).isEqualTo("0xhash-original");
        assertThat(service.findBlocking(WALLET_A, SEPOLIA)).isNull();
    }

    @Test
    void recoveryAndReceiptQueriesStayScopedToTheActiveChainAndWallet() {
        when(nonceReservationService.reserve(WALLET_A, SEPOLIA, BigInteger.ONE)).thenReturn(BigInteger.ONE);
        when(nonceReservationService.reserve(WALLET_B, SEPOLIA, BigInteger.valueOf(2))).thenReturn(BigInteger.valueOf(2));
        when(nonceReservationService.reserve(WALLET_A, BigInteger.ONE, BigInteger.valueOf(3)))
            .thenReturn(BigInteger.valueOf(3));

        reserve(WALLET_A, SEPOLIA, BigInteger.ONE, "active");
        var otherWallet = reserve(WALLET_B, SEPOLIA, BigInteger.valueOf(2), "other-wallet");
        reserve(WALLET_A, BigInteger.ONE, BigInteger.valueOf(3), "other-chain");
        service.markSigned(otherWallet, "0xraw", "0xhash-other-wallet", BigInteger.valueOf(100));
        var preparedOtherWallet = service.findByOperationKey(WALLET_B, SEPOLIA, "other-wallet").orElseThrow();
        service.markSubmitted(preparedOtherWallet, "0xhash-other-wallet");
        var submittedOtherWallet = service.findByOperationKey(WALLET_B, SEPOLIA, "other-wallet").orElseThrow();
        assertThat(service.findSubmitted(SEPOLIA, WALLET_B, 10))
            .extracting(attempt -> attempt.operationKey())
            .containsExactly("other-wallet");
        service.markStuckUnknown(submittedOtherWallet, "receipt lookup exhausted");

        assertThat(service.findRecoveryCandidates(SEPOLIA, WALLET_A, 10))
            .extracting(attempt -> attempt.operationKey())
            .containsExactly("active");
        assertThat(service.findSubmitted(SEPOLIA, WALLET_B, 10))
            .isEmpty();
        assertThat(service.findStuckUnknown(SEPOLIA, WALLET_B, 10))
            .extracting(attempt -> attempt.operationKey())
            .containsExactly("other-wallet");
        assertThat(service.findRecoveryCandidates(SEPOLIA, WALLET_B, 10)).isEmpty();
        assertThat(service.findRecoveryCandidates(BigInteger.ONE, WALLET_A, 10))
            .extracting(attempt -> attempt.operationKey())
            .containsExactly("other-chain");
        assertThat(service.findSubmitted(SEPOLIA, WALLET_A, 0)).isEmpty();
        assertThat(service.findRecoveryCandidates(SEPOLIA, " ", 10)).isEmpty();
        assertThat(service.findRecoveryCandidates((BigInteger) null, WALLET_A, 10)).isEmpty();
    }

    @Test
    void stuckUnknownRetainsInsufficientGasAsTheLastObservedError() {
        when(nonceReservationService.reserve(WALLET_A, SEPOLIA, BigInteger.valueOf(8)))
            .thenReturn(BigInteger.valueOf(8));
        var reserved = reserve(WALLET_A, SEPOLIA, BigInteger.valueOf(8), "insufficient-gas");
        service.markSigned(reserved, "0xraw", "0xhash", BigInteger.valueOf(100));
        var prepared = service.findByOperationKey(WALLET_A, SEPOLIA, "insufficient-gas").orElseThrow();
        service.markRetryable(prepared, "insufficient funds for gas * price + value");
        var retryable = service.findByOperationKey(WALLET_A, SEPOLIA, "insufficient-gas").orElseThrow();

        service.markStuckUnknown(retryable, "Institutional transaction exceeded the retry budget; manual intervention required");

        var stuck = service.findByOperationKey(WALLET_A, SEPOLIA, "insufficient-gas").orElseThrow();
        String lastError = jdbc.queryForObject(
            "SELECT last_error FROM institutional_transaction_outbox WHERE id = ?", String.class, stuck.id()
        );
        assertThat(stuck.status()).isEqualTo("STUCK_UNKNOWN");
        assertThat(lastError)
            .contains("exceeded the retry budget")
            .contains("insufficient funds for gas * price + value");
    }

    private InstitutionalTransactionOutboxService.Attempt reserve(
        String wallet,
        BigInteger chainId,
        BigInteger nodeNonce,
        String operationKey
    ) {
        return service.reserveOrLoad(
            wallet, chainId, nodeNonce, operationKey, BigInteger.valueOf(100), BigInteger.valueOf(21_000),
            RECIPIENT, BigInteger.ZERO, "0x1234"
        );
    }
}
