package decentralabs.blockchain.service.billing;

import static decentralabs.blockchain.domain.ProviderSettlementOperation.Action.APPROVE;
import static decentralabs.blockchain.domain.ProviderSettlementOperation.Action.PAY;
import static decentralabs.blockchain.domain.ProviderSettlementOperation.Action.SUBMIT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import decentralabs.blockchain.domain.ProviderInvoiceRecord;
import decentralabs.blockchain.domain.ProviderSettlementOperation;
import decentralabs.blockchain.domain.ProviderSettlementOperation.Action;
import decentralabs.blockchain.domain.ProviderSettlementOperation.Status;
import decentralabs.blockchain.service.persistence.ProviderSettlementPersistenceService;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

@Testcontainers(disabledWithoutDocker = true)
class ProviderSettlementProjectionMySqlIntegrationTest {

    private static final String PROVIDER = "0x" + "1".repeat(40);
    private static final String ACCOUNTANT = "0x" + "2".repeat(40);
    private static final String BATCH = hash('b');
    private static final String BLOCK = hash('c');
    private static final BigInteger BLOCK_NUMBER = BigInteger.valueOf(3_147_200);
    private static final BigDecimal EUR = new BigDecimal("19.75");
    private static final BigDecimal CREDITS = new BigDecimal("19.7523145");

    @Container
    @SuppressWarnings("resource")
    private static final MySQLContainer MYSQL = new MySQLContainer("mysql:8.4")
        .withDatabaseName("blockchain_services")
        .withUsername("test")
        .withPassword("test");

    private static DriverManagerDataSource dataSource;
    private JdbcTemplate jdbc;
    private TransactionTemplate transactions;
    private ProviderSettlementPersistenceService persistence;

    @BeforeAll
    static void migrateSchema() {
        dataSource = new DriverManagerDataSource(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
    }

    @BeforeEach
    void resetProjection() {
        jdbc = new JdbcTemplate(dataSource);
        jdbc.update("DELETE FROM provider_settlement_operations");
        jdbc.update("DELETE FROM provider_approvals");
        jdbc.update("DELETE FROM provider_payouts");
        jdbc.update("DELETE FROM provider_invoice_records");
        transactions = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        persistence = new ProviderSettlementPersistenceService(
            new StaticListableBeanFactory(Map.of("jdbcTemplate", jdbc)).getBeanProvider(JdbcTemplate.class)
        );
    }

    @Test
    void confirmedEventsProjectAnInvoiceApprovalAndPayoutExactlyOnceAcrossReplay() {
        var submit = operation(SUBMIT, 'a').invoiceRef("invoice-2026-01").invoiceReferenceHash(hash('d')).build();
        persistence.createOrLoadSettlementOperation(submit);
        assertThat(persistence.findInvoiceByClaimId(submit.getClaimId())).isEmpty();

        recordEvent(submit, hash('d'), hash('1'), PROVIDER);
        assertThat(load(submit).getStatus()).isEqualTo(Status.MINED);
        assertThat(load(submit).getBlockNumber()).isEqualTo(BLOCK_NUMBER);
        assertThat(load(submit).getTransactionHash()).isEqualTo(hash('1'));
        project(load(submit));
        var invoice = persistence.findInvoiceByClaimId(submit.getClaimId()).orElseThrow();
        assertThat(invoice.getStatus()).isEqualTo(ProviderInvoiceRecord.Status.SUBMITTED);
        assertThat(invoice.getInvoiceRef()).isEqualTo("invoice-2026-01");
        assertThat(invoice.getEurAmount()).isEqualByComparingTo(EUR);
        assertThat(load(submit).getInvoiceRecordId()).isEqualTo(invoice.getId());

        var approve = operation(APPROVE, 'a').invoiceRecordId(invoice.getId())
            .approvalRef("approval-01").approvalReferenceHash(hash('e')).build();
        persistence.createOrLoadSettlementOperation(approve);
        recordEvent(approve, hash('f'), hash('9'), ACCOUNTANT);
        assertThat(load(approve).getStatus()).isEqualTo(Status.PREPARED);
        assertThat(load(approve).getTransactionHash()).isNull();
        var submittedInvoices = persistence.findInvoicesByStatus(ProviderInvoiceRecord.Status.SUBMITTED);
        assertThat(submittedInvoices).hasSize(1);
        assertThat(submittedInvoices.getFirst().getId()).isEqualTo(invoice.getId());

        recordEvent(approve, hash('e'), hash('2'), ACCOUNTANT);
        project(load(approve));
        var approval = persistence.findApprovalByInvoiceId(invoice.getId()).orElseThrow();
        assertThat(approval.getApprovedBy()).isEqualTo(ACCOUNTANT);
        assertThat(approval.getApprovalRef()).isEqualTo("approval-01");
        assertThat(persistence.findInvoiceById(invoice.getId()).orElseThrow().getStatus())
            .isEqualTo(ProviderInvoiceRecord.Status.APPROVED);

        var pay = operation(PAY, 'a').invoiceRecordId(invoice.getId())
            .paymentRef("payment-01").paymentReferenceHash(hash('f'))
            .paymentAttestation("cleared").paymentAttestationHash(hash('3'))
            .bankRef("bank-trace-01").eurcTxHash(hash('4')).build();
        persistence.createOrLoadSettlementOperation(pay);
        recordEvent(pay, hash('f'), hash('5'), ACCOUNTANT);
        project(load(pay));

        var payout = persistence.findPayoutByInvoiceId(invoice.getId()).orElseThrow();
        assertThat(payout.getPaidBy()).isEqualTo(ACCOUNTANT);
        assertThat(payout.getClaimId()).isEqualTo(invoice.getClaimId());
        assertThat(payout.getCreditAmount()).isEqualByComparingTo(CREDITS);
        assertThat(payout.getPaymentRef()).isEqualTo("payment-01");
        assertThat(payout.getPaymentAttestation()).isEqualTo("cleared");
        assertThat(payout.getBankRef()).isEqualTo("bank-trace-01");
        assertThat(payout.getEurcTxHash()).isEqualTo(hash('4'));

        recordEvent(submit, hash('d'), hash('6'), ACCOUNTANT);
        recordEvent(pay, hash('f'), hash('7'), PROVIDER);
        project(load(submit));
        project(load(approve));
        project(load(pay));

        assertThat(load(submit).getTransactionHash()).isEqualTo(hash('1'));
        assertThat(load(pay).getTransactionHash()).isEqualTo(hash('5'));
        assertThat(persistence.findPendingSettlementOperations(10)).isEmpty();
        assertThat(persistence.findInvoicesByProvider(PROVIDER)).singleElement()
            .satisfies(projected -> {
                assertThat(projected.getId()).isEqualTo(invoice.getId());
                assertThat(projected.getStatus()).isEqualTo(ProviderInvoiceRecord.Status.PAID);
            });
        assertThat(persistence.findPayoutsByProvider(PROVIDER)).containsExactly(payout);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM provider_approvals", Integer.class)).isEqualTo(1);
    }

    @Test
    void retryKeepsTheOriginalPayloadAndInvalidationRemovesOnlyAffectedPendingProjections() {
        var submit = operation(SUBMIT, 'a').invoiceRef("invoice-2026-02").invoiceReferenceHash(hash('d')).build();
        persistence.createOrLoadSettlementOperation(submit);
        recordEvent(submit, hash('d'), hash('1'), PROVIDER);
        project(load(submit));

        var retry = operation(SUBMIT, 'a').invoiceRef("invoice-2026-02").invoiceReferenceHash(hash('d'))
            .eurAmount(new BigDecimal("19.7500")).build();
        assertThat(persistence.createOrLoadSettlementOperation(retry).getStatus()).isEqualTo(Status.PROJECTED);
        retry.setEurAmount(new BigDecimal("20.00"));
        assertThatThrownBy(() -> persistence.createOrLoadSettlementOperation(retry))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("different payload");

        var approve = operation(APPROVE, 'a').invoiceRecordId(load(submit).getInvoiceRecordId())
            .approvalRef("approval-02").approvalReferenceHash(hash('e')).build();
        var unrelated = operation(SUBMIT, '8').batchId(hash('9')).build();
        var sameBatch = operation(SUBMIT, '7').build();
        persistence.createOrLoadSettlementOperation(approve);
        persistence.createOrLoadSettlementOperation(unrelated);
        persistence.createOrLoadSettlementOperation(sameBatch);

        transactions.executeWithoutResult(ignored -> persistence.markSettlementClaimInvalidated(
            submit.getClaimIdHash(), ProviderInvoiceRecord.Status.DISPUTED
        ));
        assertThat(persistence.findInvoiceByClaimId(submit.getClaimId()).orElseThrow().getStatus())
            .isEqualTo(ProviderInvoiceRecord.Status.DISPUTED);
        assertThat(load(approve).getStatus()).isEqualTo(Status.REJECTED);
        assertThat(load(sameBatch).getStatus()).isEqualTo(Status.PREPARED);

        transactions.executeWithoutResult(ignored -> persistence.markSettlementBatchInvalidated(BATCH));
        assertThat(load(sameBatch).getStatus()).isEqualTo(Status.REJECTED);
        assertThat(load(submit).getStatus()).isEqualTo(Status.PROJECTED);
        var pendingOperations = persistence.findPendingSettlementOperations(10);
        assertThat(pendingOperations).hasSize(1);
        assertThat(pendingOperations.getFirst().getOperationKey()).isEqualTo(unrelated.getOperationKey());
    }

    private void recordEvent(ProviderSettlementOperation operation, String reference, String transaction, String actor) {
        transactions.executeWithoutResult(ignored -> persistence.markSettlementEvent(
            operation.getAction(), operation.getClaimIdHash(), reference, transaction, BLOCK_NUMBER, BLOCK, actor
        ));
    }

    private void project(ProviderSettlementOperation mined) {
        transactions.executeWithoutResult(ignored -> persistence.projectSettlementOperation(
            mined.getOperationKey(), mined.getChainActor(), mined.getTransactionHash(), mined.getBlockNumber(), mined.getBlockHash()
        ));
    }

    private ProviderSettlementOperation load(ProviderSettlementOperation operation) {
        return persistence.findSettlementOperation(operation.getOperationKey()).orElseThrow();
    }

    private static ProviderSettlementOperation.ProviderSettlementOperationBuilder operation(Action action, char claim) {
        return ProviderSettlementOperation.builder()
            .operationKey(action + "-claim-" + claim)
            .action(action).claimId("claim-" + claim).claimIdHash(hash(claim))
            .labId("42").providerAddress(PROVIDER).batchId(BATCH)
            .eurAmount(EUR).creditAmount(CREDITS);
    }

    private static String hash(char digit) {
        return "0x" + String.valueOf(digit).repeat(64);
    }
}
