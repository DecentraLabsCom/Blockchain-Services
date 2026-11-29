package decentralabs.blockchain.service.billing;

import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.datatypes.generated.Bytes32;
import org.web3j.abi.datatypes.generated.Uint256;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.utils.Numeric;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ProviderIncomeAccountingIntegrationTest {
    private static final int CHAIN = 31337;
    private static final String CONTRACT = "0x" + "ab".repeat(20);
    private static final String PROVIDER = "0x" + "12".repeat(20);
    private static final String GATEWAY = "lab.example.test";
    private static final BigInteger LAB = BigInteger.valueOf(7);
    private static final String CONFIRMED = word(1);
    private static final String ACCRUED = word(2);
    private static final String BATCHED = word(3);
    private static final String ACTIVITY = word(4);

    private EmbeddedDatabase database;
    private JdbcTemplate jdbc;
    private ProviderIncomeAccountingService accounting;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception {
        database = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2)
            .generateUniqueName(false).setName("income-" + java.util.UUID.randomUUID() + ";MODE=MySQL")
            .build();
        new ResourceDatabasePopulator(
            new ClassPathResource("db/migration/V58__provider_income_accounting.sql")
        ).execute(database);
        jdbc = new JdbcTemplate(database);
        // This fixture supplies the event journal projection read by accounting.
        jdbc.execute("""
            CREATE TABLE contract_event_journal (
                chain_id DECIMAL(65,0), contract_address VARCHAR(42), event_signature CHAR(66),
                transaction_hash CHAR(66), log_index DECIMAL(65,0), block_number DECIMAL(65,0),
                block_hash CHAR(66), status VARCHAR(16), canonical_status VARCHAR(16),
                PRIMARY KEY (chain_id, contract_address, event_signature, transaction_hash, block_hash, log_index)
            )
            """);

        ObjectProvider<JdbcTemplate> jdbcProvider = mock(ObjectProvider.class);
        when(jdbcProvider.getIfAvailable()).thenReturn(jdbc);
        WalletService wallet = mock(WalletService.class);
        Web3j web3j = mock(Web3j.class, RETURNS_DEEP_STUBS);
        EthChainId chainId = new EthChainId();
        chainId.setResult(Numeric.encodeQuantity(BigInteger.valueOf(CHAIN)));
        when(web3j.ethChainId().send()).thenReturn(chainId);
        when(wallet.getWeb3jInstance()).thenReturn(web3j);
        InstitutionalWalletService institutionalWallet = mock(InstitutionalWalletService.class);
        when(institutionalWallet.getInstitutionalWalletAddress()).thenReturn(PROVIDER);
        ProviderGatewayDepartmentService departments = mock(ProviderGatewayDepartmentService.class);
        when(departments.departmentNames()).thenReturn(Map.of(GATEWAY, "Controls"));

        accounting = new ProviderIncomeAccountingService(jdbcProvider, wallet, institutionalWallet, departments);
        ReflectionTestUtils.setField(accounting, "contractAddress", CONTRACT);
        ReflectionTestUtils.setField(accounting, "trackingStartBlock", "5");
    }

    @AfterEach
    void closeDatabase() {
        if (database != null) database.shutdown();
    }

    @Test
    void reconcilesCanonicalSourcesInChainOrderAndProjectsPaidCredits() {
        String first = word(101);
        String second = word(102);
        String batch = word(301);
        String claim = word(401);
        snapshot(first, GATEWAY, 10, "CANONICAL");
        snapshot(second, GATEWAY, 11, "CANONICAL");
        snapshot(word(103), "other.example.test", 12, "CANONICAL");
        snapshot(word(104), GATEWAY, 13, "ORPHANED");

        accrual(second, 30, 20, 1, "CANONICAL");
        accrual(first, 20, 20, 0, "CANONICAL");
        accrual(first, 99, 19, 0, "ORPHANED");
        String root = scopeRoot(scopeRoot(word(0), first, 20), second, 30);
        createBatch(batch, 50, root, 21);
        activity("CLAIM_SUBMITTED", batch, claim, null, null, 22);
        activity("CLAIM_APPROVED", null, claim, null, null, 23);
        activity("SCOPE_REFERENCED", batch, claim, 50, root, 24);
        activity("CLAIM_PAID", null, claim, null, null, 25);

        accounting.reconcileBatchSources();
        accounting.reconcileBatchSources();

        assertThat(jdbc.queryForList(
            "SELECT reservation_id FROM provider_income_batch_sources WHERE batch_id=? ORDER BY accrual_log_index",
            String.class, batch
        )).containsExactly(first, second);
        Map<String, Object> report = accounting.getReportForGateway(GATEWAY);
        assertThat(report).containsEntry("gatewayLabel", "Controls")
            .containsEntry("firstObservedConfirmationBlock", "10")
            .containsEntry("scopeReferenceMismatchCount", 0);
        assertThat(onlyRow(report)).containsEntry("confirmedReservations", 2)
            .containsEntry("accruedRaw", "50").containsEntry("paidRaw", "50")
            .containsEntry("unbatchedRaw", "0").containsEntry("queuedRaw", "0");
    }

    @Test
    void mismatchedBatchIsVisibleButDoesNotConsumeSourcesOfTheNextBatch() {
        String reservation = word(101);
        snapshot(reservation, GATEWAY, 10, "CANONICAL");
        accrual(reservation, 20, 11, 0, "CANONICAL");
        createBatch(word(301), 20, word(999), 12);
        accrual(reservation, 30, 13, 0, "CANONICAL");
        createBatch(word(302), 30, scopeRoot(word(0), reservation, 30), 14);

        accounting.reconcileBatchSources();

        Map<String, Object> report = accounting.getReportForGateway(GATEWAY);
        assertThat(report).containsEntry("unresolvedBatchCount", 1)
            .containsEntry("unresolvedBatchAmountRaw", "20");
        assertThat(onlyRow(report)).containsEntry("accruedRaw", "50")
            .containsEntry("queuedRaw", "30").containsEntry("unbatchedRaw", "20");
        assertThat(jdbc.queryForList("SELECT source_status FROM provider_income_batches ORDER BY block_number",
            String.class)).containsExactly("UNRESOLVED", "MATCHED");
    }

    @Test
    void emptyGatewayScopeReturnsNoProviderTotalsAndBlankScopeIsRejected() {
        snapshot(word(101), GATEWAY, 10, "CANONICAL");

        Map<String, Object> report = accounting.getReportForGateway("empty.example.test");
        assertThat(report).containsEntry("rows", List.of())
            .containsEntry("gatewayLabel", "empty.example.test")
            .containsEntry("firstObservedConfirmationBlock", null)
            .doesNotContainKey("providerAddress");
        assertThatIllegalArgumentException().isThrownBy(() -> accounting.getReportForGateway(" "));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> onlyRow(Map<String, Object> report) {
        List<Map<String, Object>> rows = (List<Map<String, Object>>) report.get("rows");
        assertThat(rows).hasSize(1);
        return rows.getFirst();
    }

    private void snapshot(String reservation, String gateway, int block, String canonicalStatus) {
        Log event = journal(CONFIRMED, block, 0, canonicalStatus);
        jdbc.update("""
            INSERT INTO provider_income_reservations (
                chain_id, contract_address, reservation_id, reservation_key, lab_id, provider_address,
                access_uri, gateway_id, price_raw, provider_share_raw, transaction_hash, log_index,
                block_number, block_hash, event_signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, CHAIN, CONTRACT, reservation, word(1000 + block), LAB.toString(), PROVIDER,
            "https://" + gateway + "/lab", gateway, "100", "80", event.getTransactionHash(),
            event.getLogIndex(), event.getBlockNumber(), event.getBlockHash(), CONFIRMED);
    }

    private void accrual(String reservation, long amount, int block, int index, String canonicalStatus) {
        accounting.recordAccrual(LAB, reservation, BigInteger.valueOf(amount),
            journal(ACCRUED, block, index, canonicalStatus));
    }

    private void createBatch(String batch, long amount, String root, int block) {
        accounting.recordBatchCreated(batch, LAB, BigInteger.valueOf(amount), root,
            journal(BATCHED, block, 0, "CANONICAL"));
    }

    private void activity(String kind, String batch, String claim, Integer amount, String root, int block) {
        accounting.recordSettlementActivity(kind, batch, claim, LAB,
            amount == null ? null : BigInteger.valueOf(amount), root, null,
            journal(ACTIVITY, block, 0, "CANONICAL"));
    }

    private Log journal(String signature, int block, int index, String canonicalStatus) {
        Log event = new Log();
        event.setTransactionHash(word(10_000 + block));
        event.setBlockHash(word(20_000 + block));
        event.setBlockNumber(Numeric.encodeQuantity(BigInteger.valueOf(block)));
        event.setTransactionIndex("0x0");
        event.setLogIndex(Numeric.encodeQuantity(BigInteger.valueOf(index)));
        event.setTopics(List.of(signature));
        jdbc.update("""
            INSERT INTO contract_event_journal VALUES (?, ?, ?, ?, ?, ?, ?, 'DONE', ?)
            """, CHAIN, CONTRACT, signature, event.getTransactionHash(), index, block,
            event.getBlockHash(), canonicalStatus);
        return event;
    }

    private static String scopeRoot(String previous, String reservation, long amount) {
        String encoded = FunctionEncoder.encodeConstructor(List.of(new Uint256(LAB),
            new Bytes32(Numeric.hexStringToByteArray(reservation)), new Uint256(amount)));
        return Hash.sha3(previous + Numeric.cleanHexPrefix(Hash.sha3("0x" + Numeric.cleanHexPrefix(encoded))));
    }

    private static String word(long value) {
        return Numeric.toHexStringWithPrefixZeroPadded(BigInteger.valueOf(value), 64);
    }
}
