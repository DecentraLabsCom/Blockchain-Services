package decentralabs.blockchain.service.billing;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.domain.FundingOrder;
import decentralabs.blockchain.domain.ProviderInvoiceRecord;
import decentralabs.blockchain.domain.ProviderNetworkMembership;
import decentralabs.blockchain.service.persistence.FundingOrderPersistenceService;
import decentralabs.blockchain.service.persistence.ProviderNetworkPersistenceService;
import decentralabs.blockchain.service.persistence.ProviderSettlementPersistenceService;
import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class BillingSchedulersTest {

    @Test
    void reconcilesInvoicedFundingOrdersAndKeepsTheScheduleAliveOnPersistenceFailure() {
        FundingOrderPersistenceService persistence = mock(FundingOrderPersistenceService.class);
        FundingOrder order = FundingOrder.builder()
            .id(19L)
            .institutionAddress("0x1111111111111111111111111111111111111111")
            .eurGrossAmount(new BigDecimal("50.00"))
            .build();
        when(persistence.findFundingOrdersByStatus(FundingOrder.Status.INVOICED))
            .thenReturn(List.of()).thenReturn(List.of(order));
        PaymentReconciliationScheduler scheduler = new PaymentReconciliationScheduler(persistence);

        scheduler.reconcilePendingPayments();
        scheduler.reconcilePendingPayments();
        doThrow(new IllegalStateException("database unavailable"))
            .when(persistence).findFundingOrdersByStatus(FundingOrder.Status.INVOICED);
        scheduler.reconcilePendingPayments();

        verify(persistence, times(3)).findFundingOrdersByStatus(FundingOrder.Status.INVOICED);
    }

    @Test
    void flagsSubmittedReceivablesAndContainsPersistenceFailures() {
        ProviderSettlementPersistenceService persistence = mock(ProviderSettlementPersistenceService.class);
        ProviderInvoiceRecord invoice = ProviderInvoiceRecord.builder()
            .invoiceRef("invoice-19")
            .labId("7")
            .providerAddress("0x1111111111111111111111111111111111111111")
            .eurAmount(new BigDecimal("75.00"))
            .build();
        when(persistence.findInvoicesByStatus(ProviderInvoiceRecord.Status.SUBMITTED))
            .thenReturn(List.of()).thenReturn(List.of(invoice));
        ReceivableAgingScheduler scheduler = new ReceivableAgingScheduler(persistence);

        scheduler.flagAgedReceivables();
        scheduler.flagAgedReceivables();
        doThrow(new IllegalStateException("database unavailable"))
            .when(persistence).findInvoicesByStatus(ProviderInvoiceRecord.Status.SUBMITTED);
        scheduler.flagAgedReceivables();

        verify(persistence, times(3)).findInvoicesByStatus(ProviderInvoiceRecord.Status.SUBMITTED);
    }

    @Test
    void checksTheConfiguredExpiryWindowAndContainsPersistenceFailures() {
        ProviderNetworkPersistenceService persistence = mock(ProviderNetworkPersistenceService.class);
        ProviderNetworkMembership membership = ProviderNetworkMembership.builder()
            .providerAddress("0x1111111111111111111111111111111111111111")
            .contractId("agreement-19")
            .expiryDate(LocalDate.now().plusDays(10))
            .build();
        when(persistence.findExpiringBefore(any())).thenReturn(List.of()).thenReturn(List.of(membership));
        ProviderContractExpiryScheduler scheduler = new ProviderContractExpiryScheduler(persistence);
        ReflectionTestUtils.setField(scheduler, "warningDays", 30);

        scheduler.checkExpiringContracts();
        scheduler.checkExpiringContracts();
        doThrow(new IllegalStateException("database unavailable")).when(persistence).findExpiringBefore(any());
        scheduler.checkExpiringContracts();

        verify(persistence, times(3)).findExpiringBefore(any());
    }
}
