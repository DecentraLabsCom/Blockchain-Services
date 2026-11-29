package decentralabs.blockchain.service.wallet;

import decentralabs.blockchain.service.persistence.WalletPersistenceService;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.crypto.Credentials;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class InstitutionalWalletServiceTest {

    @TempDir
    Path tempDir;

    private static final String PRIVATE_KEY =
        "0x59c6995e998f97a5a0044966f0945389d2f5dc5b28d07f0bcdce5dab66f5d7bf";
    private static final Credentials CREDENTIALS = Credentials.create(PRIVATE_KEY);

    @Mock
    private WalletService walletService;

    @Mock
    private WalletPersistenceService persistenceService;

    private InstitutionalWalletService institutionalWalletService;

    @BeforeEach
    void setUp() {
        institutionalWalletService = new InstitutionalWalletService(walletService, persistenceService);
        ReflectionTestUtils.setField(institutionalWalletService, "institutionalWalletAddress", CREDENTIALS.getAddress());
        ReflectionTestUtils.setField(institutionalWalletService, "institutionalWalletPassword", "secret");
        ReflectionTestUtils.setField(institutionalWalletService, "walletEncryptionKeyFile", "./test-data/.wallet-encryption-key");
        ReflectionTestUtils.setField(institutionalWalletService, "walletConfigEncryptionKey", "test-encryption-key");
    }

    @Test
    void initializeInstitutionalWalletShouldValidatePresence() {
        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn("encrypted");

        institutionalWalletService.initializeInstitutionalWallet();

        verify(persistenceService).getWallet(CREDENTIALS.getAddress());
        verifyNoInteractions(walletService);
    }

    @Test
    void initializeInstitutionalWalletThrowsWhenWalletMissing() {
        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn(null);

        institutionalWalletService.initializeInstitutionalWallet();

        verify(persistenceService).getWallet(CREDENTIALS.getAddress());
    }

    @Test
    void getInstitutionalCredentialsDecryptsAndCaches() {
        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn("encrypted");
        when(walletService.decryptPrivateKey("encrypted", "secret")).thenReturn(PRIVATE_KEY);

        Credentials firstCall = institutionalWalletService.getInstitutionalCredentials();
        Credentials secondCall = institutionalWalletService.getInstitutionalCredentials();

        assertThat(firstCall.getAddress()).isEqualTo(CREDENTIALS.getAddress());
        assertThat(secondCall).isSameAs(firstCall);
        verify(persistenceService, times(1)).getWallet(CREDENTIALS.getAddress());
        verify(walletService, times(1)).decryptPrivateKey("encrypted", "secret");
    }

    @Test
    void getInstitutionalCredentialsFailsWhenAddressMismatch() {
        ReflectionTestUtils.setField(institutionalWalletService, "institutionalWalletAddress", "0x123");
        when(persistenceService.getWallet("0x123")).thenReturn("encrypted");
        when(walletService.decryptPrivateKey("encrypted", "secret")).thenReturn(PRIVATE_KEY);

        assertThatThrownBy(() -> institutionalWalletService.getInstitutionalCredentials())
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("does not match configured address");
    }

    @Test
    void clearCredentialsCacheForcesReDecryptOnNextUse() {
        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn("encrypted");
        when(walletService.decryptPrivateKey("encrypted", "secret")).thenReturn(PRIVATE_KEY);

        institutionalWalletService.getInstitutionalCredentials();
        institutionalWalletService.clearCredentialsCache();
        institutionalWalletService.getInstitutionalCredentials();

        verify(walletService, times(2)).decryptPrivateKey("encrypted", "secret");
    }

    @Test
    void configureRuntimeWalletReplacesAddressAndCachedCredentials() {
        String rotatedPrivateKey = "0x" + "11".repeat(32);
        Credentials rotatedCredentials = Credentials.create(rotatedPrivateKey);
        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn("encrypted-old");
        when(walletService.decryptPrivateKey("encrypted-old", "secret")).thenReturn(PRIVATE_KEY);
        institutionalWalletService.getInstitutionalCredentials();

        when(persistenceService.getWallet(rotatedCredentials.getAddress())).thenReturn("encrypted-new");
        when(walletService.decryptPrivateKey("encrypted-new", "rotated-secret")).thenReturn(rotatedPrivateKey);

        institutionalWalletService.configureRuntimeWallet(rotatedCredentials.getAddress(), "rotated-secret");

        assertThat(institutionalWalletService.getInstitutionalWalletAddress())
            .isEqualTo(rotatedCredentials.getAddress());
        assertThat(institutionalWalletService.getInstitutionalCredentials().getAddress())
            .isEqualTo(rotatedCredentials.getAddress());
        verify(walletService).decryptPrivateKey("encrypted-new", "rotated-secret");
    }

    @Test
    void isConfiguredReturnsTrueOnlyWhenWalletPresent() {
        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn("encrypted");
        assertThat(institutionalWalletService.isConfigured()).isTrue();

        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn(null);
        assertThat(institutionalWalletService.isConfigured()).isFalse();
    }

    @Test
    void savedWalletConfigurationGeneratesAnEncryptionKeyAndReloadsWithoutPlaintextSecrets() throws Exception {
        Path configFile = tempDir.resolve("nested/wallet-config.properties");
        Path keyFile = tempDir.resolve("nested/.wallet-encryption-key");
        ReflectionTestUtils.setField(institutionalWalletService, "walletConfigFile", configFile.toString());
        ReflectionTestUtils.setField(institutionalWalletService, "walletEncryptionKeyFile", keyFile.toString());
        ReflectionTestUtils.setField(institutionalWalletService, "walletConfigEncryptionKey", "");

        institutionalWalletService.saveConfigToFile(CREDENTIALS.getAddress(), "config-password");

        assertThat(Files.exists(configFile)).isTrue();
        assertThat(Files.exists(keyFile)).isTrue();
        assertThat(Files.readString(keyFile, StandardCharsets.UTF_8)).hasSize(44);
        Properties saved = new Properties();
        try (FileInputStream input = new FileInputStream(configFile.toFile())) {
            saved.load(input);
        }
        String encryptedPassword = saved.getProperty("institutional.wallet.password.encrypted");
        assertThat(encryptedPassword).isNotBlank().isNotEqualTo("config-password");

        when(persistenceService.getWallet(CREDENTIALS.getAddress())).thenReturn("encrypted-private-key");
        when(walletService.decryptPrivateKey("encrypted-private-key", "config-password"))
            .thenReturn(PRIVATE_KEY);
        InstitutionalWalletService restarted = new InstitutionalWalletService(walletService, persistenceService);
        ReflectionTestUtils.setField(restarted, "walletConfigFile", configFile.toString());
        ReflectionTestUtils.setField(restarted, "walletEncryptionKeyFile", keyFile.toString());
        ReflectionTestUtils.setField(restarted, "institutionalWalletAddress", "");
        ReflectionTestUtils.setField(restarted, "institutionalWalletPassword", "");
        ReflectionTestUtils.setField(restarted, "walletConfigEncryptionKey", "");

        restarted.initializeInstitutionalWallet();

        assertThat(restarted.getInstitutionalWalletAddress()).isEqualTo(CREDENTIALS.getAddress());
        assertThat(restarted.getInstitutionalCredentials().getAddress()).isEqualTo(CREDENTIALS.getAddress());
        verify(walletService).decryptPrivateKey("encrypted-private-key", "config-password");
    }

    @Test
    void malformedEncryptedConfigPasswordDoesNotReachWalletPersistence() throws Exception {
        Path configFile = tempDir.resolve("wallet-config.properties");
        Properties properties = new Properties();
        properties.setProperty("institutional.wallet.address", CREDENTIALS.getAddress());
        properties.setProperty("institutional.wallet.password.encrypted", "not-valid-base64!");
        try (var output = Files.newOutputStream(configFile)) {
            properties.store(output, "fixture");
        }

        InstitutionalWalletService restarted = new InstitutionalWalletService(walletService, persistenceService);
        ReflectionTestUtils.setField(restarted, "walletConfigFile", configFile.toString());
        ReflectionTestUtils.setField(restarted, "walletConfigEncryptionKey", "test-encryption-key");
        ReflectionTestUtils.setField(restarted, "institutionalWalletAddress", "");
        ReflectionTestUtils.setField(restarted, "institutionalWalletPassword", "");

        restarted.initializeInstitutionalWallet();

        assertThat(ReflectionTestUtils.getField(restarted, "institutionalWalletPassword")).isEqualTo("");
        verifyNoInteractions(persistenceService, walletService);
    }
}
