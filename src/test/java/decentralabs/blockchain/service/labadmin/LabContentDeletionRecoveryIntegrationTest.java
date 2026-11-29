package decentralabs.blockchain.service.labadmin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Answers.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.service.wallet.InstitutionalTransactionOutboxService;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import java.io.FileNotFoundException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.EthGetTransactionReceipt;
import org.web3j.protocol.core.methods.response.TransactionReceipt;

class LabContentDeletionRecoveryIntegrationTest {
    private static final BigInteger LAB_ID = BigInteger.valueOf(42);
    private static final BigInteger CHAIN_ID = BigInteger.valueOf(11155111);
    private static final String WALLET = "0x" + "32".repeat(20);
    private static final String OPERATION = "lab-admin:delete:42:retry";
    private static final String METADATA = "content/lab-42/metadata.json";
    private static final String FIRST_HASH = "0x" + "10".repeat(32);
    private static final String REPLACEMENT_HASH = "0x" + "20".repeat(32);

    @TempDir
    Path contentRoot;

    private EmbeddedDatabase database;
    private JdbcTemplate jdbc;
    private ObjectProvider<JdbcTemplate> jdbcProvider;
    private LabContentRetentionService retention;
    private InstitutionalTransactionOutboxService transactions;
    private WalletService wallet;
    private Web3j web3j;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception {
        database = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2)
            .setName("lab-retention-" + UUID.randomUUID() + ";MODE=MySQL").build();
        new ResourceDatabasePopulator(
            new ClassPathResource("db/migration/V49__lab_content_deletion_outbox.sql")
        ).execute(database);
        jdbc = new JdbcTemplate(database);
        // H2 requires separate ALTER TABLE statements for these V52 columns.
        jdbc.execute("ALTER TABLE lab_content_deletion_outbox ADD COLUMN operation_key VARCHAR(255)");
        jdbc.execute("ALTER TABLE lab_content_deletion_outbox ADD COLUMN broadcast_status VARCHAR(32)"
            + " NOT NULL DEFAULT 'PREPARED'");

        jdbcProvider = mock(ObjectProvider.class);
        when(jdbcProvider.getIfAvailable()).thenReturn(jdbc);
        transactions = mock(InstitutionalTransactionOutboxService.class);
        InstitutionalWalletService institutionalWallet = mock(InstitutionalWalletService.class);
        when(institutionalWallet.getInstitutionalWalletAddress()).thenReturn(WALLET);
        wallet = mock(WalletService.class);
        web3j = mock(Web3j.class, RETURNS_DEEP_STUBS);
        when(wallet.getWeb3jInstance()).thenReturn(web3j);
        EthChainId chainId = new EthChainId();
        chainId.setResult("0x" + CHAIN_ID.toString(16));
        when(web3j.ethChainId().send()).thenReturn(chainId);

        retention = new LabContentRetentionService(jdbcProvider, transactions, institutionalWallet, wallet);
        ReflectionTestUtils.setField(retention, "contentBasePath", contentRoot.toString());
        Path metadata = contentRoot.resolve(METADATA);
        Files.createDirectories(metadata.getParent());
        Files.writeString(metadata, "{\"name\":\"Controls lab\"}");
    }

    @AfterEach
    void closeDatabase() {
        if (database != null) database.shutdown();
    }

    @ParameterizedTest
    @CsvSource({"0x1, TOMBSTONED, CONFIRMED_DELETED", "0x0, CANCELLED, CANCELLED"})
    void receiptForSupersededHashDeterminesWhetherContentIsRetained(
        String receiptStatus, String finalStatus, String broadcastStatus
    ) throws Exception {
        prepareAmbiguousDeletion();
        when(transactions.findByOperationKey(WALLET, CHAIN_ID, OPERATION)).thenReturn(Optional.of(
            new InstitutionalTransactionOutboxService.Attempt(9, CHAIN_ID, WALLET, OPERATION,
                BigInteger.ONE, "SUBMITTED", null, REPLACEMENT_HASH)
        ));
        when(transactions.findReplacedHashes(9)).thenReturn(List.of(FIRST_HASH));
        when(web3j.ethGetTransactionReceipt(REPLACEMENT_HASH).send()).thenReturn(new EthGetTransactionReceipt());
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setStatus(receiptStatus);
        EthGetTransactionReceipt response = new EthGetTransactionReceipt();
        response.setResult(receipt);
        when(web3j.ethGetTransactionReceipt(FIRST_HASH).send()).thenReturn(response);

        retention.processDeletionOutbox();

        assertThat(row()).containsEntry("status", finalStatus).containsEntry("broadcast_status", broadcastStatus)
            .containsEntry("lease_id", null).containsEntry("attempts", 1);
        assertThat(contentRoot.resolve(METADATA)).exists();
        if ("TOMBSTONED".equals(finalStatus)) {
            assertThat(row()).containsEntry("transaction_hash", FIRST_HASH);
            assertThatThrownBy(() -> retention.assertAvailable(METADATA)).isInstanceOf(FileNotFoundException.class);
            retention.garbageCollect(Instant.now().plus(8, ChronoUnit.DAYS));
            assertThat(contentRoot.resolve(METADATA)).doesNotExist();
            assertThat(row()).containsEntry("status", "PURGED");
        } else {
            retention.assertAvailable(METADATA);
            assertThat(contentRoot.resolve("tombstones/lab-42.json")).doesNotExist();
        }
    }

    @Test
    void pendingSignedTransactionSchedulesRetryBeforeFallingBackToLabPresence() throws Exception {
        prepareAmbiguousDeletion();
        when(transactions.findByOperationKey(WALLET, CHAIN_ID, OPERATION)).thenReturn(Optional.of(
            new InstitutionalTransactionOutboxService.Attempt(9, CHAIN_ID, WALLET, OPERATION,
                BigInteger.ONE, "PREPARED", "signed-fixture", null)
        ));
        Instant started = Instant.now();
        retention.processDeletionOutbox();

        Map<String, Object> after = row();
        assertThat(after).containsEntry("status", "PENDING_TOMBSTONE")
            .containsEntry("broadcast_status", "BROADCAST_UNKNOWN").containsEntry("lease_id", null)
            .containsEntry("last_error", "Institutional deletion transaction remains recoverable without a receipt");
        assertThat(((java.sql.Timestamp) after.get("next_attempt_at")).toInstant()).isAfter(started);
        assertThatThrownBy(() -> retention.assertAvailable(METADATA)).isInstanceOf(FileNotFoundException.class);
        retention.processDeletionOutbox();
        assertThat(row()).containsEntry("attempts", 1);
        verify(wallet, never()).resolveLabPresence(LAB_ID);
    }

    @ParameterizedTest
    @CsvSource({"ABSENT, TOMBSTONED, CONFIRMED_DELETED", "EXISTS, PENDING_TOMBSTONE, STUCK_UNKNOWN",
        "UNKNOWN, PENDING_TOMBSTONE, BROADCAST_UNKNOWN"})
    void reconcilesChainPresenceWhenTransactionMaterialIsMissing(
        WalletService.LabPresence presence, String status, String broadcastStatus
    ) throws Exception {
        prepareAmbiguousDeletion();
        when(transactions.findByOperationKey(WALLET, CHAIN_ID, OPERATION)).thenReturn(Optional.empty());
        when(wallet.resolveLabPresence(LAB_ID)).thenReturn(presence);

        retention.processDeletionOutbox();

        assertThat(row()).containsEntry("status", status).containsEntry("broadcast_status", broadcastStatus)
            .containsEntry("lease_id", null);
        assertThat(Files.exists(contentRoot.resolve("tombstones/lab-42.json")))
            .isEqualTo(presence == WalletService.LabPresence.ABSENT);
        assertThatThrownBy(() -> retention.assertAvailable(METADATA)).isInstanceOf(FileNotFoundException.class);
    }

    @Test
    void confirmedDeletionRetriesFilesystemFailureAndRecoversAfterRestart() throws Exception {
        // Start at the durable hand-off left by a confirmed chain deletion.
        jdbc.update("""
            INSERT INTO lab_content_deletion_outbox
                (lab_id, metadata_uri, content_relative_path, transaction_hash, broadcast_status, deleted_at)
            VALUES (?, ?, ?, ?, 'CONFIRMED_DELETED', CURRENT_TIMESTAMP)
            """, LAB_ID, METADATA, "content/lab-42", FIRST_HASH);
        makeDeletionDue();
        Path tombstoneRoot = contentRoot.resolve("tombstones");
        Files.writeString(tombstoneRoot, "Simulate a filesystem collision");

        retention.processDeletionOutbox();

        assertThat(row()).containsEntry("status", "PENDING_TOMBSTONE").containsEntry("attempts", 1)
            .containsEntry("broadcast_status", "CONFIRMED_DELETED").containsEntry("lease_id", null);
        assertThat(row().get("last_error")).isNotNull();
        assertThatThrownBy(() -> retention.assertAvailable(METADATA)).isInstanceOf(FileNotFoundException.class);
        Files.delete(tombstoneRoot);
        makeDeletionDue();
        LabContentRetentionService restarted = new LabContentRetentionService(jdbcProvider);
        ReflectionTestUtils.setField(restarted, "contentBasePath", contentRoot.toString());
        restarted.processDeletionOutbox();

        assertThat(row()).containsEntry("status", "TOMBSTONED").containsEntry("attempts", 2)
            .containsEntry("transaction_hash", FIRST_HASH).containsEntry("last_error", null);
        assertThat(tombstoneRoot.resolve("lab-42.json")).exists();
        verifyNoInteractions(transactions);
    }

    private void prepareAmbiguousDeletion() {
        retention.prepareDeletion(LAB_ID, METADATA, OPERATION);
        retention.markBroadcastUnknown(LAB_ID, OPERATION, "RPC timed out");
        assertThat(row()).containsEntry("broadcast_status", "BROADCAST_UNKNOWN");
        makeDeletionDue();
    }

    private void makeDeletionDue() {
        jdbc.update("UPDATE lab_content_deletion_outbox SET next_attempt_at = ? WHERE lab_id = ?",
            java.sql.Timestamp.from(Instant.now().minusSeconds(5)), LAB_ID);
    }

    private Map<String, Object> row() {
        return jdbc.queryForMap("SELECT * FROM lab_content_deletion_outbox WHERE lab_id = ?", LAB_ID);
    }
}
