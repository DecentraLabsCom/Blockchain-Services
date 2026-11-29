package decentralabs.blockchain.service.wallet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.wallet.WalletImportRequest;
import decentralabs.blockchain.dto.wallet.WalletResponse;
import org.junit.jupiter.api.Test;

class WalletAdministrationServiceTest {

    @Test
    void createsAndImportsWalletsBeforeUpdatingTheInstitutionalRuntime() {
        WalletService wallets = mock(WalletService.class);
        InstitutionalWalletService institutionalWallet = mock(InstitutionalWalletService.class);
        WalletAdministrationService service = new WalletAdministrationService(wallets, institutionalWallet);
        WalletResponse created = success("0x1111111111111111111111111111111111111111");
        WalletResponse imported = success("0x2222222222222222222222222222222222222222");
        WalletImportRequest request = WalletImportRequest.builder().password("import-password").build();
        when(wallets.createWallet("create-password")).thenReturn(created);
        when(wallets.importWallet(request)).thenReturn(imported);

        assertThat(service.createAndConfigureInstitutionalWallet("create-password")).isSameAs(created);
        assertThat(service.importAndConfigureInstitutionalWallet(request)).isSameAs(imported);

        verify(institutionalWallet).saveConfigToFile(created.getAddress(), "create-password");
        verify(institutionalWallet).configureRuntimeWallet(created.getAddress(), "create-password");
        verify(institutionalWallet).saveConfigToFile(imported.getAddress(), "import-password");
        verify(institutionalWallet).configureRuntimeWallet(imported.getAddress(), "import-password");
    }

    @Test
    void doesNotReplaceInstitutionalConfigurationForFailedOrAddresslessWallets() {
        WalletService wallets = mock(WalletService.class);
        InstitutionalWalletService institutionalWallet = mock(InstitutionalWalletService.class);
        WalletAdministrationService service = new WalletAdministrationService(wallets, institutionalWallet);
        when(wallets.createWallet("failed")).thenReturn(WalletResponse.error("wallet unavailable"));
        when(wallets.createWallet("blank-address")).thenReturn(success(" "));

        service.createAndConfigureInstitutionalWallet("failed");
        service.createAndConfigureInstitutionalWallet("blank-address");

        verify(institutionalWallet, never()).saveConfigToFile(org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.anyString());
        verify(institutionalWallet, never()).configureRuntimeWallet(org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.anyString());
    }

    private static WalletResponse success(String address) {
        return WalletResponse.builder().success(true).address(address).build();
    }
}
