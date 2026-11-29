package decentralabs.blockchain.service.billing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.config.BackendOperatingMode;
import decentralabs.blockchain.config.BackendOperatingModeConfiguration;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import java.math.BigInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class WalletDashboardAuthorizationServiceTest {

    private static final String INSTITUTION = "0x1111111111111111111111111111111111111111";

    @Mock
    private BackendOperatingModeConfiguration operatingMode;

    @Mock
    private InstitutionalWalletService institutionalWallet;

    @Mock
    private WalletService walletService;

    private WalletDashboardAuthorizationService service;

    @BeforeEach
    void setUp() {
        service = new WalletDashboardAuthorizationService(operatingMode, institutionalWallet, walletService);
    }

    @Test
    void consumerOnlyKeepsInstitutionPolicyAccessButDisablesProviderCapabilities() {
        when(operatingMode.operatingMode()).thenReturn(BackendOperatingMode.CONSUMER_ONLY);
        when(institutionalWallet.getInstitutionalWalletAddress()).thenReturn("  " + INSTITUTION + "  ");
        when(walletService.isInstitution(INSTITUTION)).thenReturn(true);

        assertThat(service.canManageInstitutionPolicies()).isTrue();
        assertThat(service.canManageProviderNetwork()).isFalse();
        assertThat(service.canReadProviderIncomeReport()).isFalse();
        assertThat(service.canReviewProviderSettlements()).isFalse();
        assertThat(service.canReadProviderPayouts("0x2222222222222222222222222222222222222222")).isFalse();
        assertThat(service.canSubmitProviderInvoice("7")).isFalse();
    }

    @Test
    void providerAdminCanManageProviderOperationsAndReadAnyPayout() {
        providerMode();
        institutionalAddress();
        when(walletService.isInstitution(INSTITUTION)).thenReturn(false);
        when(walletService.isDefaultAdmin(INSTITUTION)).thenReturn(true);

        assertThat(service.canManageInstitutionPolicies()).isTrue();
        assertThat(service.canManageProviderNetwork()).isTrue();
        assertThat(service.canReadProviderIncomeReport()).isTrue();
        assertThat(service.canReviewProviderSettlements()).isTrue();
        assertThat(service.canReadProviderPayouts("0x2222222222222222222222222222222222222222")).isTrue();
        assertThat(service.canSubmitProviderInvoice("7")).isFalse();
    }

    @Test
    void providerCanReadOwnPayoutsAndSubmitAnInvoiceForAnOwnedLab() {
        providerMode();
        institutionalAddress();
        when(walletService.isDefaultAdmin(INSTITUTION)).thenReturn(false);
        when(walletService.isLabProvider(INSTITUTION)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(INSTITUTION, BigInteger.valueOf(7))).thenReturn(true);

        assertThat(service.canReadProviderIncomeReport()).isTrue();
        assertThat(service.canReadProviderPayouts("  " + INSTITUTION.toUpperCase() + " ")).isTrue();
        assertThat(service.canReadProviderPayouts("0x2222222222222222222222222222222222222222")).isFalse();
        assertThat(service.canSubmitProviderInvoice("7")).isTrue();
        assertThat(service.canSubmitProviderInvoice("not-a-lab-id")).isFalse();
        assertThat(service.canManageInstitutionPolicies()).isFalse();
        assertThat(service.canManageProviderNetwork()).isFalse();
        assertThat(service.canReviewProviderSettlements()).isFalse();
    }

    @Test
    void absentInstitutionalWalletAndInvalidPayoutTargetsFailClosed() {
        providerMode();
        when(institutionalWallet.getInstitutionalWalletAddress()).thenReturn(null);

        assertThat(service.canManageInstitutionPolicies()).isFalse();
        assertThat(service.canManageProviderNetwork()).isFalse();
        assertThat(service.canReadProviderIncomeReport()).isFalse();
        assertThat(service.canReviewProviderSettlements()).isFalse();
        assertThat(service.canReadProviderPayouts(null)).isFalse();
        assertThat(service.canReadProviderPayouts(" ")).isFalse();
        assertThat(service.canSubmitProviderInvoice("7")).isFalse();
    }

    private void providerMode() {
        when(operatingMode.operatingMode()).thenReturn(BackendOperatingMode.PROVIDER_CONSUMER);
    }

    private void institutionalAddress() {
        when(institutionalWallet.getInstitutionalWalletAddress()).thenReturn(INSTITUTION);
    }
}
