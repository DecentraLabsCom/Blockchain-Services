package decentralabs.blockchain.service.wallet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.wallet.BalanceResponse;
import decentralabs.blockchain.dto.billing.CreditLedgerSnapshot;
import decentralabs.blockchain.dto.wallet.EventListenerResponse;
import decentralabs.blockchain.dto.wallet.NetworkResponse;
import decentralabs.blockchain.dto.wallet.PayoutRequestSimulationResult;
import decentralabs.blockchain.dto.wallet.TransactionHistoryResponse;
import decentralabs.blockchain.dto.wallet.WalletImportRequest;
import decentralabs.blockchain.event.NetworkSwitchEvent;
import decentralabs.blockchain.contract.Diamond;
import decentralabs.blockchain.service.persistence.WalletPersistenceService;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.abi.FunctionReturnDecoder;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.TypeEncoder;
import org.web3j.abi.datatypes.DynamicArray;
import org.web3j.abi.datatypes.Address;
import org.web3j.abi.datatypes.Bool;
import org.web3j.abi.datatypes.Type;
import org.web3j.abi.datatypes.Utf8String;
import org.web3j.abi.datatypes.generated.Bytes32;
import org.web3j.abi.datatypes.generated.Uint8;
import org.web3j.abi.datatypes.generated.Uint48;
import org.web3j.abi.datatypes.generated.Uint256;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.Response;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthCall;
import org.web3j.protocol.core.methods.response.EthBlockNumber;
import org.web3j.protocol.core.methods.response.EthGetBalance;
import org.web3j.protocol.core.methods.response.EthGetTransactionCount;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;

@ExtendWith(MockitoExtension.class)
@SuppressWarnings("unchecked")
class WalletServiceTest {

    private static final String PRIVATE_KEY =
        "0x59c6995e998f97a5a0044966f0945389d2f5dc5b28d07f0bcdce5dab66f5d7bf";

    @Mock
    private WalletPersistenceService walletPersistenceService;

    @Mock
    private ApplicationEventPublisher eventPublisher;

    @Mock
    private Web3j web3j;

    private WalletService service;

    @BeforeEach
    void setUp() {
        service = new WalletService(walletPersistenceService, eventPublisher);
        ReflectionTestUtils.setField(service, "mainnetRpcUrl", "https://main-a.example, https://main-b.example");
        ReflectionTestUtils.setField(service, "sepoliaRpcUrl", "https://sep-a.example, https://sep-b.example");
        ReflectionTestUtils.setField(service, "defaultNetwork", "sepolia");
        ReflectionTestUtils.setField(service, "contractAddress", "0x2222222222222222222222222222222222222222");
        ReflectionTestUtils.setField(service, "defaultWalletAddress", "0x1111111111111111111111111111111111111111");
    }

    @Test
    void init_parsesRpcUrlsAndSetsDefaults() {
        service.init();

        Map<String, List<String>> networkRpcUrls =
            (Map<String, List<String>>) ReflectionTestUtils.getField(service, "networkRpcUrls");
        Map<String, Integer> currentRpcIndex =
            (Map<String, Integer>) ReflectionTestUtils.getField(service, "currentRpcIndex");

        assertThat(networkRpcUrls).isNotNull();
        assertThat(networkRpcUrls.get("mainnet")).containsExactly("https://main-a.example", "https://main-b.example");
        assertThat(networkRpcUrls.get("sepolia")).containsExactly("https://sep-a.example", "https://sep-b.example");
        assertThat(currentRpcIndex).containsEntry("mainnet", 0).containsEntry("sepolia", 0);
        assertThat(ReflectionTestUtils.getField(service, "activeNetwork")).isEqualTo("sepolia");
        assertThat(ReflectionTestUtils.getField(service, "httpClient")).isNotNull();
    }

    @Test
    void createWallet_createsAndPersistsInstitutionalWallet() {
        when(walletPersistenceService.getCurrentWalletAddress()).thenReturn(null);

        var response = service.createWallet("strong-password");

        assertThat(response.isSuccess()).isTrue();
        assertThat(response.getAddress()).startsWith("0x");
        assertThat(response.getPrivateKey()).isNull();
        assertThat(response.getEncryptedPrivateKey()).isNotBlank();
        assertThat(response.getMessage()).contains("created successfully");
        verify(walletPersistenceService).saveWallet(response.getAddress(), response.getEncryptedPrivateKey());
    }

    @Test
    void createWallet_mentionsReplacementWhenWalletAlreadyExists() {
        when(walletPersistenceService.getCurrentWalletAddress()).thenReturn("0xold");

        var response = service.createWallet("strong-password");

        assertThat(response.isSuccess()).isTrue();
        assertThat(response.getMessage()).contains("replaced previous wallet 0xold");
    }

    @Test
    void importWallet_supportsPrivateKeyMnemonicAndValidationError() {
        when(walletPersistenceService.getCurrentWalletAddress()).thenReturn(null);

        WalletImportRequest privateKeyRequest = WalletImportRequest.builder()
            .privateKey(PRIVATE_KEY.substring(2))
            .password("strong-password")
            .build();
        var privateKeyResponse = service.importWallet(privateKeyRequest);
        assertThat(privateKeyResponse.isSuccess()).isTrue();
        assertThat(privateKeyResponse.getAddress()).startsWith("0x");
        assertThat(privateKeyResponse.getEncryptedPrivateKey()).isNotBlank();

        WalletImportRequest mnemonicRequest = WalletImportRequest.builder()
            .mnemonic("test test test test test test test test test test test junk")
            .password("another-strong-password")
            .build();
        var mnemonicResponse = service.importWallet(mnemonicRequest);
        assertThat(mnemonicResponse.isSuccess()).isTrue();
        assertThat(mnemonicResponse.getAddress()).startsWith("0x");

        WalletImportRequest invalidRequest = WalletImportRequest.builder()
            .password("another-strong-password")
            .build();
        var invalidResponse = service.importWallet(invalidRequest);
        assertThat(invalidResponse.isSuccess()).isFalse();
        assertThat(invalidResponse.getError()).contains("Either privateKey or mnemonic");
    }

    @Test
    void revealInstitutionalPrivateKey_returnsPrivateKeyWhenPasswordMatches() {
        String encrypted = ReflectionTestUtils.invokeMethod(service, "encryptPrivateKey", PRIVATE_KEY, "secret");
        when(walletPersistenceService.getCurrentWalletAddress()).thenReturn("0xabc");
        when(walletPersistenceService.getWallet("0xabc")).thenReturn(encrypted);

        var response = service.revealInstitutionalPrivateKey("secret");

        assertThat(response.isSuccess()).isTrue();
        assertThat(response.getAddress()).isEqualTo("0xabc");
        assertThat(response.getPrivateKey()).isEqualTo(PRIVATE_KEY);
    }

    @Test
    void revealInstitutionalPrivateKey_rejectsMissingWalletOrWrongPassword() {
        when(walletPersistenceService.getCurrentWalletAddress()).thenReturn(" ");

        var missingResponse = service.revealInstitutionalPrivateKey("secret");

        assertThat(missingResponse.isSuccess()).isFalse();
        assertThat(missingResponse.getError()).contains("not configured");

        String encrypted = ReflectionTestUtils.invokeMethod(service, "encryptPrivateKey", PRIVATE_KEY, "secret");
        when(walletPersistenceService.getCurrentWalletAddress()).thenReturn("0xabc");
        when(walletPersistenceService.getWallet("0xabc")).thenReturn(encrypted);

        var invalidResponse = service.revealInstitutionalPrivateKey("wrong");

        assertThat(invalidResponse.isSuccess()).isFalse();
        assertThat(invalidResponse.getError()).contains("Invalid password");
    }

    @Test
    void getBalance_returnsEthBalanceAndServiceCredits() throws Exception {
        WalletService spyService = spy(service);
        String walletAddress = "0x1111111111111111111111111111111111111111";
        ReflectionTestUtils.setField(spyService, "activeNetwork", "sepolia");
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstanceForNetwork(org.mockito.ArgumentMatchers.anyString());
        stubGetBalance(walletAddress, BigInteger.ONE);
        stubEthCalls(
            web3j,
            ethCallResponse(encodeValues(new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(150_000_000))))
        );

        BalanceResponse response = spyService.getBalance(walletAddress);

        assertThat(response.isSuccess()).isTrue();
        assertThat(response.getBalanceWei()).isEqualTo("1");
        assertThat(response.getBalanceEth()).isEqualTo("1E-18");
        assertThat(response.getLabCreditAddress()).isEqualTo("0x2222222222222222222222222222222222222222");
        assertThat(response.getLabBalanceRaw()).isEqualTo("150000000");
        assertThat(response.getLabBalance()).isEqualTo("15");
        assertThat(response.getNetwork()).isEqualTo("sepolia");
    }

    @Test
    void getBalance_returnsErrorWhenRpcFails() {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doThrow(new RuntimeException("rpc down"))
            .when(spyService).getWeb3jInstanceForNetwork(org.mockito.ArgumentMatchers.anyString());

        BalanceResponse response = spyService.getBalance("0xwallet");

        assertThat(response.isSuccess()).isFalse();
        assertThat(response.getError()).contains("rpc down");
    }

    @Test
    void getTransactionHistory_returnsCountAndHandlesErrors() throws Exception {
        WalletService spyService = spy(service);
        ReflectionTestUtils.setField(spyService, "activeNetwork", "sepolia");
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstanceForNetwork(org.mockito.ArgumentMatchers.anyString());
        stubTransactionCount("0xwallet", BigInteger.valueOf(7));

        TransactionHistoryResponse success = spyService.getTransactionHistory("0xwallet");

        assertThat(success.isSuccess()).isTrue();
        assertThat(success.getTransactionCount()).isEqualTo("7");
        assertThat(success.getTransactions()).isEmpty();
        assertThat(success.getNetwork()).isEqualTo("sepolia");

        org.mockito.Mockito.doThrow(new RuntimeException("history down"))
            .when(spyService).getWeb3jInstanceForNetwork(org.mockito.ArgumentMatchers.anyString());
        TransactionHistoryResponse failure = spyService.getTransactionHistory("0xwallet");

        assertThat(failure.isSuccess()).isFalse();
        assertThat(failure.getError()).contains("history down");
    }

    @Test
    void getEventListenerStatus_returnsConfiguredSnapshot() {
        service.init();
        ReflectionTestUtils.setField(service, "activeNetwork", "mainnet");

        EventListenerResponse response = service.getEventListenerStatus();

        assertThat(response.isSuccess()).isTrue();
        assertThat(response.getContractAddress()).isEqualTo("0x2222222222222222222222222222222222222222");
        assertThat(response.getNetwork()).isEqualTo("mainnet");
        assertThat(response.getMessage()).contains("configured automatically");
    }

    @Test
    void getAvailableNetworks_andSwitchNetwork_publishExpectedState() {
        service.init();

        NetworkResponse before = service.getAvailableNetworks();

        assertThat(before.isSuccess()).isTrue();
        assertThat(before.getActiveNetwork()).isEqualTo("sepolia");
        assertThat(before.getNetworks()).hasSize(2);
        assertThat(before.getNetworks().get(0).getRpcUrl()).contains("https://main-a.example,https://main-b.example");

        NetworkResponse invalid = service.switchNetwork("invalid");
        assertThat(invalid.isSuccess()).isFalse();
        verifyNoInteractions(eventPublisher);

        NetworkResponse switched = service.switchNetwork("mainnet");

        assertThat(switched.isSuccess()).isTrue();
        assertThat(switched.getActiveNetwork()).isEqualTo("mainnet");
        ArgumentCaptor<NetworkSwitchEvent> captor = ArgumentCaptor.forClass(NetworkSwitchEvent.class);
        verify(eventPublisher).publishEvent(captor.capture());
        NetworkSwitchEvent event = captor.getValue();
        assertThat(event.getOldNetwork()).isEqualTo("sepolia");
        assertThat(event.getNewNetwork()).isEqualTo("mainnet");
    }

    @Test
    void contractViewMethods_decodeExpectedValues() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(
            web3j,
            ethCallResponse(encodeValues(new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(50)))),
            ethCallResponse(encodeValues(new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(3600)))),
            ethCallResponse(encodeValues(new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(9000)))),
            ethCallResponse(encodeValues(new Bool(true)))
        );

        assertThat(spyService.getInstitutionalUserLimit("0x1111111111111111111111111111111111111111"))
            .isEqualTo(BigInteger.valueOf(50));
        assertThat(spyService.getInstitutionalSpendingPeriod("0x1111111111111111111111111111111111111111"))
            .isEqualTo(BigInteger.valueOf(3600));
        assertThat(spyService.getInstitutionalBillingBalance("0x1111111111111111111111111111111111111111"))
            .isEqualTo(BigInteger.valueOf(9000));
        assertThat(spyService.isLabProvider("0x1111111111111111111111111111111111111111")).isTrue();
    }

    @Test
    void getTotalServiceCreditBalance_returnsZeroWhenRpcErrors() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstanceForNetwork(org.mockito.ArgumentMatchers.anyString());
        stubEthCalls(web3j, ethCallError("boom"));

        assertThat(spyService.getTotalServiceCreditBalance("0x1111111111111111111111111111111111111111"))
            .isEqualTo(BigInteger.ZERO);
    }

    @Test
    void institutionalFinancialViewsExposePeriodStartAndExactOnChainTotals() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(
            web3j,
            ethCallResponse(encodeValues(
                new Uint256(BigInteger.valueOf(125)),
                new Uint256(BigInteger.valueOf(9_000)),
                new Uint256(BigInteger.valueOf(10_000)),
                new Uint256(BigInteger.valueOf(1_000)),
                new Uint256(BigInteger.valueOf(1_700_000_000L)),
                new Uint256(BigInteger.valueOf(1_700_086_400L)),
                new Uint256(BigInteger.valueOf(86_400))
            )),
            ethCallResponse(encodeValues(new Uint256(BigInteger.ZERO), new Uint256(BigInteger.valueOf(1_700_000_000L))))
        );

        var stats = spyService.getInstitutionalUserFinancialStats(
            "0x1111111111111111111111111111111111111111", "student@example.edu"
        );
        assertThat(stats).isPresent();
        assertThat(stats.orElseThrow().getCurrentPeriodSpent()).isEqualTo(BigInteger.valueOf(125));
        assertThat(stats.orElseThrow().getTotalHistoricalSpent()).isEqualTo(BigInteger.valueOf(9_000));
        assertThat(stats.orElseThrow().getRemainingAllowance()).isEqualTo(BigInteger.valueOf(1_000));
        assertThat(stats.orElseThrow().getPeriodDuration()).isEqualTo(BigInteger.valueOf(86_400));
        assertThat(spyService.getInstitutionalCurrentPeriodStart(
            "0x1111111111111111111111111111111111111111"
        )).contains(BigInteger.valueOf(1_700_000_000L));
        assertThat(spyService.getInstitutionalCurrentPeriodStart(" ")).isEmpty();
    }

    @Test
    void defaultAdminAndInstitutionRoleChecksUseTheContractRoleAndRejectBlankAccounts() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        byte[] roleBytes = new byte[32];
        Arrays.fill(roleBytes, (byte) 0x2a);
        String roleHex = org.web3j.utils.Numeric.toHexString(roleBytes);
        stubEthCalls(
            web3j,
            ethCallResponse(encodeValues(new Bytes32(roleBytes))),
            ethCallResponse(encodeValues(new Bytes32(roleBytes))),
            ethCallResponse(encodeValues(new Bool(true))),
            ethCallResponse(encodeValues(new Bool(true))),
            ethCallResponse(encodeValues(new Bool(false)))
        );

        assertThat(spyService.getDefaultAdminRole()).contains(roleHex);
        assertThat(spyService.isDefaultAdmin("0x1111111111111111111111111111111111111111")).isTrue();
        assertThat(spyService.isInstitution("0x2222222222222222222222222222222222222222")).isTrue();
        assertThat(spyService.hasRole(" ", "0x3333333333333333333333333333333333333333")).isFalse();
        assertThat(spyService.isDefaultAdmin(" ")).isFalse();
        assertThat(spyService.isInstitution(null)).isFalse();
    }

    @Test
    void creditLedgerSnapshotDecodesAbiPagesAndPreservesRawUnitsAndOrder() throws Exception {
        String account = "0x" + "3".repeat(40);
        var ledger = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(ledger).getWeb3jInstance();
        BigInteger purchased = new BigInteger("188250001");
        BigInteger available = new BigInteger("100000007");
        BigInteger locked = new BigInteger("41000003");
        byte[] orderReference = new byte[32];
        Arrays.fill(orderReference, (byte) 0x53);

        var purchase = new Diamond.CreditLotStruct(
            new Uint256(842), new Bytes32(orderReference), new Uint256(purchased), new Uint256(available),
            new Uint256(1882), new Uint48(1_710_000_000), new Uint48(1_740_000_000), new Bool(false)
        );
        var expired = new Diamond.CreditLotStruct(
            new Uint256(791), new Bytes32(new byte[32]), new Uint256(250_000_000), Uint256.DEFAULT,
            new Uint256(2500), new Uint48(1_701_000_000), new Uint48(1_709_000_000), new Bool(true)
        );
        List<Diamond.CreditMovementStruct> movements = IntStream.rangeClosed(0, 6)
            .mapToObj(kind -> new Diamond.CreditMovementStruct(
                new Uint8(kind), new Uint256(10_000_000 + kind), new Uint256(available), new Uint256(locked),
                new Bytes32(orderReference), new Uint48(1_710_000_000 + kind)
            )).toList();

        stubEthCalls(web3j,
            ethCallResponse(encodeValues(new Uint256(available))),
            ethCallResponse(encodeValues(new Uint256(locked))),
            abiPage(new DynamicArray<>(Diamond.CreditLotStruct.class, List.of(purchase)), 2),
            abiPage(new DynamicArray<>(Diamond.CreditLotStruct.class, List.of(expired)), 2),
            abiPage(new DynamicArray<>(Diamond.CreditMovementStruct.class, movements.subList(0, 4)), 7),
            abiPage(new DynamicArray<>(Diamond.CreditMovementStruct.class, movements.subList(4, 7)), 7)
        );

        CreditLedgerSnapshot snapshot = ledger.getCreditLedgerSnapshot(account);

        assertThat(snapshot.available()).isEqualTo(available);
        assertThat(snapshot.locked()).isEqualTo(locked);
        assertThat(snapshot.lots()).containsExactly(
            new CreditLedgerSnapshot.Lot(0, BigInteger.valueOf(842), "0x" + "53".repeat(32), purchased,
                available, BigInteger.valueOf(1882), BigInteger.valueOf(1_710_000_000), BigInteger.valueOf(1_740_000_000), false),
            new CreditLedgerSnapshot.Lot(1, BigInteger.valueOf(791), "0x" + "00".repeat(32), BigInteger.valueOf(250_000_000),
                BigInteger.ZERO, BigInteger.valueOf(2500), BigInteger.valueOf(1_701_000_000), BigInteger.valueOf(1_709_000_000), true)
        );
        List<String> movementTypes = new ArrayList<>(snapshot.movements().size());
        for (var movement : snapshot.movements()) {
            movementTypes.add(movement.type());
        }
        assertThat(movementTypes).containsExactly("MINT", "LOCK", "CAPTURE", "RELEASE", "CANCEL", "EXPIRE", "ADJUST");
        assertThat(snapshot.movements().getLast()).isEqualTo(new CreditLedgerSnapshot.Movement(
            "ADJUST", BigInteger.valueOf(10_000_006), "0x" + "53".repeat(32), BigInteger.valueOf(1_710_000_006), 6
        ));

        ArgumentCaptor<Transaction> requests = ArgumentCaptor.forClass(Transaction.class);
        verify(web3j, times(6)).ethCall(requests.capture(), eq(DefaultBlockParameterName.LATEST));
        BigInteger pageSize = BigInteger.valueOf(50);
        List<String> requestData = new ArrayList<>(requests.getAllValues().size());
        for (Transaction request : requests.getAllValues()) {
            requestData.add(request.getData());
        }
        assertThat(requestData).containsExactly(
            FunctionEncoder.encode(Diamond.availableBalanceOfFunction(account)),
            FunctionEncoder.encode(Diamond.lockedBalanceOfFunction(account)),
            FunctionEncoder.encode(Diamond.getCreditLotsFunction(account, BigInteger.ZERO, pageSize)),
            FunctionEncoder.encode(Diamond.getCreditLotsFunction(account, BigInteger.ONE, pageSize)),
            FunctionEncoder.encode(Diamond.getCreditMovementsFunction(account, BigInteger.ZERO, pageSize)),
            FunctionEncoder.encode(Diamond.getCreditMovementsFunction(account, BigInteger.valueOf(4), pageSize))
        );
    }

    @Test
    void creditLedgerSnapshotRejectsAnUnknownMovementInsteadOfReturningAPartialLedger() throws Exception {
        var ledger = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(ledger).getWeb3jInstance();
        var unknownMovement = new Diamond.CreditMovementStruct(
            new Uint8(7), new Uint256(123), Uint256.DEFAULT, Uint256.DEFAULT,
            new Bytes32(new byte[32]), new Uint48(1_710_000_000)
        );
        stubEthCalls(web3j,
            ethCallResponse(encodeValues(new Uint256(317))),
            ethCallResponse(encodeValues(new Uint256(111))),
            abiPage(new DynamicArray<>(Diamond.CreditLotStruct.class, List.of()), 0),
            abiPage(new DynamicArray<>(Diamond.CreditMovementStruct.class, List.of(unknownMovement)), 1)
        );

        assertThatThrownBy(() -> ledger.getCreditLedgerSnapshot("0x" + "3".repeat(40)))
            .isInstanceOf(IllegalStateException.class).hasMessage("Service-credit ledger could not be read")
            .hasRootCauseMessage("Unknown on-chain credit movement kind: 7");
    }

    @Test
    void labPresenceDistinguishesAnOwnerOfRevertFromAnRpcFailureOrEmptyResult() throws Exception {
        var inventory = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(inventory).getWeb3jInstance();
        stubEthCalls(web3j,
            ethCallError("Upstream node unavailable"),
            ethCallResponse("0x"),
            ethCallError("execution reverted: ERC721 nonexistent token"),
            ethCallResponse(encodeValues(new Address("0x" + "3".repeat(40))))
        );

        assertThat(inventory.resolveLabPresence(BigInteger.ZERO)).isEqualTo(WalletService.LabPresence.UNKNOWN);
        BigInteger lab = BigInteger.valueOf(517);
        assertThat(inventory.resolveLabPresence(lab)).isEqualTo(WalletService.LabPresence.UNKNOWN);
        assertThat(inventory.resolveLabPresence(lab)).isEqualTo(WalletService.LabPresence.UNKNOWN);
        assertThat(inventory.resolveLabPresence(lab)).isEqualTo(WalletService.LabPresence.ABSENT);
        assertThat(inventory.resolveLabPresence(lab)).isEqualTo(WalletService.LabPresence.EXISTS);
    }

    @Test
    void labMetadataOriginsUseTheCurrentOwnerAndDeduplicateRegisteredHttpsBackends() throws Exception {
        String provider = "0x" + "5".repeat(40);
        BigInteger lab = BigInteger.valueOf(517);
        var inventory = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(inventory).getWeb3jInstance();
        stubEthCalls(web3j,
            ethCallResponse(encodeValues(new Address(provider))),
            ethCallResponse(encodeValues(new Bool(true))),
            ethCallError("ERC721 nonexistent token")
        );

        try (MockedStatic<Diamond> diamondStatic = org.mockito.Mockito.mockStatic(Diamond.class)) {
            Diamond diamond = mock(Diamond.class);
            diamondStatic.when(() -> Diamond.load(any(String.class), eq(web3j),
                any(TransactionManager.class), any(ContractGasProvider.class))).thenReturn(diamond);
            RemoteFunctionCall<String[]> organizations = mock(RemoteFunctionCall.class);
            when(diamond.getRegisteredSchacHomeOrganizations(provider)).thenReturn(organizations);
            when(organizations.send()).thenReturn(new String[]{
                "  physics.example  ", "engineering.example", "robotics.example", null, " ",
                "obsolete.example", "invalid.example", "offline.example"
            });
            stubMetadataBackend(diamond, "physics.example", " https://LABS.example:443/physics ");
            stubMetadataBackend(diamond, "engineering.example", "https://labs.example/engineering");
            stubMetadataBackend(diamond, "robotics.example", "https://robotics.example:8443/backend");
            stubMetadataBackend(diamond, "obsolete.example", "http://obsolete.example/backend");
            stubMetadataBackend(diamond, "invalid.example", "https://invalid.example/backend?mode=test");
            RemoteFunctionCall<String> offline = mock(RemoteFunctionCall.class);
            when(diamond.getSchacHomeOrganizationBackend("offline.example")).thenReturn(offline);
            when(offline.send()).thenThrow(new IllegalStateException("backend lookup unavailable"));

            assertThat(inventory.getLabMetadataOrigins(lab))
                .containsExactly("https://labs.example", "https://robotics.example:8443");
            assertThat(inventory.getLabMetadataOrigins(lab.add(BigInteger.ONE))).isEmpty();
            verify(diamond, times(1)).getRegisteredSchacHomeOrganizations(provider);
        }
    }

    @Test
    void providerAssociationAndTokenGuards_coverOwnershipAndValidation() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(web3j, ethCallResponse(encodeValues(new Address("0x1111111111111111111111111111111111111111"))));

        assertThat(spyService.isLabOwnedByProvider("0x1111111111111111111111111111111111111111", BigInteger.ONE)).isTrue();
        assertThat(spyService.isLabOwnedByProvider(" ", BigInteger.ONE)).isFalse();
        assertThat(spyService.isLabOwnedByProvider("0x1111111111111111111111111111111111111111", BigInteger.ZERO)).isFalse();
        assertThat(spyService.getLabTokenUri(BigInteger.ZERO)).isEqualTo(Optional.empty());
    }

    @Test
    void directBookingAuthorityAcceptsOwnerOrAuthorizedBackendOnly() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        String owner = "0x" + "5".repeat(40);
        String authorizedBackend = "0x" + "6".repeat(40);
        String unrelated = "0x" + "7".repeat(40);
        stubEthCalls(web3j, ethCallResponse("0x1"), ethCallResponse("0x1"), ethCallResponse("0x1"));

        try (
            MockedStatic<FunctionReturnDecoder> decoder = org.mockito.Mockito.mockStatic(FunctionReturnDecoder.class);
            MockedStatic<Diamond> diamondStatic = org.mockito.Mockito.mockStatic(Diamond.class)
        ) {
            decoder.when(() -> FunctionReturnDecoder.decode(any(String.class), any(List.class))).thenReturn(
                List.of(new Address(owner)), List.of(new Address(owner)), List.of(new Address(owner))
            );
            Diamond diamond = mock(Diamond.class);
            diamondStatic.when(() -> Diamond.load(any(String.class), eq(web3j),
                any(TransactionManager.class), any(ContractGasProvider.class))).thenReturn(diamond);
            RemoteFunctionCall<String> backendCall = mock(RemoteFunctionCall.class);
            when(diamond.getAuthorizedBackend(owner)).thenReturn(backendCall);
            when(backendCall.send()).thenReturn(authorizedBackend);

            assertThat(spyService.isLabOwnedByProviderOrAuthorizedBackend(owner, BigInteger.valueOf(7))).isTrue();
            assertThat(spyService.isLabOwnedByProviderOrAuthorizedBackend(authorizedBackend, BigInteger.valueOf(7))).isTrue();
            assertThat(spyService.isLabOwnedByProviderOrAuthorizedBackend(unrelated, BigInteger.valueOf(7))).isFalse();
            assertThat(spyService.isLabOwnedByProviderOrAuthorizedBackend(authorizedBackend, BigInteger.ZERO)).isFalse();
        }
    }

    @Test
    void onChainResourceTypeRequiresAValidLabAndAvailableStructField() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();

        try (MockedStatic<Diamond> diamondStatic = org.mockito.Mockito.mockStatic(Diamond.class)) {
            Diamond diamond = mock(Diamond.class);
            diamondStatic.when(() -> Diamond.load(any(String.class), eq(web3j),
                any(TransactionManager.class), any(ContractGasProvider.class))).thenReturn(diamond);
            RemoteFunctionCall<Diamond.Lab> labCall = mock(RemoteFunctionCall.class);
            when(diamond.getLab(BigInteger.valueOf(7))).thenReturn(labCall);
            when(labCall.send()).thenReturn(new Diamond.Lab(
                BigInteger.valueOf(7), new Diamond.LabBase("uri", BigInteger.ONE, "", "", BigInteger.ONE, BigInteger.TWO)
            ));

            assertThat(spyService.getLabResourceType(BigInteger.valueOf(7))).isEqualTo(BigInteger.TWO);
            assertThatThrownBy(() -> spyService.getLabResourceType(BigInteger.ZERO))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("labId is invalid");

            when(labCall.send()).thenReturn(null);
            assertThatThrownBy(() -> spyService.getLabResourceType(BigInteger.valueOf(7)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("Unable to read on-chain resource type for lab 7")
                .hasRootCauseMessage("On-chain resource type is unavailable");
        }
    }

    @Test
    void bytes32NormalizationPadsShortValuesAndKeepsTheRightmostBytes() {
        byte[] empty = ReflectionTestUtils.invokeMethod(service, "toBytes32", (String) null);
        byte[] shortValue = ReflectionTestUtils.invokeMethod(service, "toBytes32", "0x1234");
        byte[] longValue = ReflectionTestUtils.invokeMethod(service, "toBytes32", "0x01" + "22".repeat(32));

        assertThat(empty).hasSize(32).containsOnly((byte) 0);
        assertThat(org.web3j.utils.Numeric.toHexString(shortValue)).isEqualTo("0x" + "00".repeat(30) + "1234");
        assertThat(org.web3j.utils.Numeric.toHexString(longValue)).isEqualTo("0x" + "22".repeat(32));
    }

    @Test
    void payoutRevertDecoderExtractsSolidityErrorString() {
        String reason = "credit balance is locked";
        String revertData = FunctionEncoder.encode(new org.web3j.abi.datatypes.Function(
            "Error", List.of(new Utf8String(reason)), List.of()
        ));

        assertThat(revertData).startsWith("0x08c379a0");
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "decodeRevertReason", revertData))
            .isEqualTo(reason);
    }

    @Test
    void getLabsOwnedByProvider_returnsOnlyDirectOwnership() throws Exception {
        WalletService spyService = spy(service);
        String provider = "0x1111111111111111111111111111111111111111";
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(
            web3j,
            ethCallResponse("0x1"),
            ethCallResponse("0x2"),
            ethCallResponse("0x3"),
            ethCallResponse("0x4")
        );

        try (MockedStatic<FunctionReturnDecoder> decoder = org.mockito.Mockito.mockStatic(FunctionReturnDecoder.class)) {
            decoder.when(() -> FunctionReturnDecoder.decode(any(String.class), any(List.class))).thenReturn(
                List.of(
                    new DynamicArray<>(org.web3j.abi.datatypes.generated.Uint256.class, List.of(
                        new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(3)),
                        new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ONE),
                        new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(2))
                    )),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(3))
                ),
                List.of(new Address(provider)),
                List.of(new Address(provider)),
                List.of(new Address("0x9999999999999999999999999999999999999999"))
            );

            assertThat(spyService.getLabsOwnedByProvider(provider))
                .containsExactly(BigInteger.ONE, BigInteger.valueOf(2));
        }
    }

    @Test
    void isLabOwnedByProvider_returnsFalseWhenOwnerDoesNotMatch() throws Exception {
        WalletService spyService = spy(service);
        String provider = "0x1111111111111111111111111111111111111111";
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(web3j, ethCallResponse("0x1"));

        try (MockedStatic<FunctionReturnDecoder> decoder = org.mockito.Mockito.mockStatic(FunctionReturnDecoder.class)) {
            decoder.when(() -> FunctionReturnDecoder.decode(any(String.class), any(List.class)))
                .thenReturn(List.of(new Address("0x9999999999999999999999999999999999999999")));

            assertThat(spyService.isLabOwnedByProvider(provider, BigInteger.valueOf(7))).isFalse();
        }
    }

    @Test
    void getLabTokenUri_prefersTokenUriAndFallsBackToDiamondBaseUri() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(web3j, ethCallResponse("0x1"), ethCallError("tokenURI failed"));

        try (
            MockedStatic<FunctionReturnDecoder> decoder = org.mockito.Mockito.mockStatic(FunctionReturnDecoder.class);
            MockedStatic<Diamond> diamondStatic = org.mockito.Mockito.mockStatic(Diamond.class)
        ) {
            Diamond diamond = mock(Diamond.class);
            RemoteFunctionCall<Diamond.Lab> remoteCall = mock(RemoteFunctionCall.class);
            diamondStatic.when(() -> Diamond.load(
                any(String.class),
                eq(web3j),
                any(TransactionManager.class),
                any(ContractGasProvider.class)
            )).thenReturn(diamond);
            when(diamond.getLab(BigInteger.valueOf(2))).thenReturn(remoteCall);
            when(remoteCall.send()).thenReturn(
                new Diamond.Lab(
                    BigInteger.valueOf(2),
                    new Diamond.LabBase("  ipfs://fallback-uri  ", BigInteger.ZERO, "", "", BigInteger.ZERO, BigInteger.ZERO)
                )
            );
            decoder.when(() -> FunctionReturnDecoder.decode(any(String.class), any(List.class))).thenReturn(
                List.of(new Utf8String("ipfs://token-uri"))
            );

            assertThat(spyService.getLabTokenUri(BigInteger.ONE)).contains("ipfs://token-uri");
            assertThat(spyService.getLabTokenUri(BigInteger.valueOf(2))).contains("ipfs://fallback-uri");
        }
    }

    @Test
    void payoutSimulationAndStats_coverSuccessAndGuards() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(
            web3j,
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ONE),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.TWO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(3)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(4)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(5)),
                    new Bool(false)
                )
            ),
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(21)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(22)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(23)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(24)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(25)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(26)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(27)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(28))
                )
            ),
            ethCallResponse("0x"),
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(11)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(12)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(13)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(14)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(15)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(16)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(17))
                )
            )
        );

        var receivableStatus = spyService.getProviderReceivableStatus(BigInteger.ONE);
        PayoutRequestSimulationResult collect = spyService.simulateProviderPayoutRequest(
            "0x1111111111111111111111111111111111111111",
            BigInteger.ONE,
            BigInteger.TEN
        );
        var stakeInfo = spyService.getStakeInfo("0x1111111111111111111111111111111111111111");
        var financialStats = spyService.getInstitutionalUserFinancialStats(
            "0x1111111111111111111111111111111111111111",
            "PUC-1"
        );

        assertThat(receivableStatus).isPresent();
        assertThat(receivableStatus.get().providerReceivable()).isEqualTo(BigInteger.valueOf(7));
        assertThat(receivableStatus.get().attestedSessionPayout()).isEqualTo(BigInteger.ONE);
        assertThat(receivableStatus.get().potentialNoShowFee()).isEqualTo(BigInteger.TWO);
        assertThat(receivableStatus.get().pendingGraceReservationCount()).isEqualTo(BigInteger.valueOf(3));
        assertThat(receivableStatus.get().existingAccruedReceivable()).isEqualTo(BigInteger.valueOf(4));
        assertThat(receivableStatus.get().accruedReceivable()).isEqualTo(BigInteger.valueOf(21));
        assertThat(receivableStatus.get().settlementQueued()).isEqualTo(BigInteger.valueOf(22));
        assertThat(receivableStatus.get().invoicedReceivable()).isEqualTo(BigInteger.valueOf(23));
        assertThat(receivableStatus.get().approvedReceivable()).isEqualTo(BigInteger.valueOf(24));
        assertThat(receivableStatus.get().paidReceivable()).isEqualTo(BigInteger.valueOf(25));
        assertThat(receivableStatus.get().reversedReceivable()).isEqualTo(BigInteger.valueOf(26));
        assertThat(receivableStatus.get().disputedReceivable()).isEqualTo(BigInteger.valueOf(27));
        assertThat(receivableStatus.get().lastAccruedAt()).isEqualTo(BigInteger.valueOf(28));
        assertThat(collect.canRequestPayout()).isTrue();
        assertThat(stakeInfo.getStakedAmount()).isEqualTo(BigInteger.ZERO);
        assertThat(stakeInfo.isCanUnstake()).isFalse();
        assertThat(financialStats).isPresent();
        assertThat(financialStats.get().getRemainingAllowance()).isEqualTo(BigInteger.valueOf(14));
        assertThat(spyService.simulateProviderPayoutRequest(" ", BigInteger.ONE, BigInteger.TEN).canRequestPayout()).isFalse();
    }

    @Test
    void getProviderReceivableStatus_aggregatesBoundedPages() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        spyService.setMeterRegistry(meterRegistry);
        stubEthCalls(
            web3j,
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ONE),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.TWO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(3)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(4)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(1000)),
                    new Bool(true)
                )
            ),
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.TEN),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(20)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(30)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ZERO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(1001)),
                    new Bool(false)
                )
            ),
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(21)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(22)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(23)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(24)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(25)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(26)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(27)),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(28))
                )
            )
        );

        var status = spyService.getProviderReceivableStatus(BigInteger.ONE);

        assertThat(status).isPresent();
        assertThat(status.get().providerReceivable()).isEqualTo(BigInteger.valueOf(37));
        assertThat(status.get().attestedSessionPayout()).isEqualTo(BigInteger.valueOf(11));
        assertThat(status.get().potentialNoShowFee()).isEqualTo(BigInteger.valueOf(22));
        assertThat(status.get().pendingGraceReservationCount()).isEqualTo(BigInteger.valueOf(33));
        assertThat(status.get().existingAccruedReceivable()).isEqualTo(BigInteger.valueOf(4));
        assertThat(meterRegistry.get("provider_receivable.paginated_reads").counter().count()).isEqualTo(1.0);
        assertThat(meterRegistry.get("provider_receivable.paginated_pages").counter().count()).isEqualTo(2.0);
    }

    @Test
    void getProviderReceivableStatus_rejectsNonAdvancingPages() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(
            web3j,
            ethCallResponse(
                encodeValues(
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ZERO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ZERO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ZERO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ZERO),
                    new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ZERO),
                    new Bool(true)
                )
            )
        );

        assertThat(spyService.getProviderReceivableStatus(BigInteger.ONE)).isEmpty();
    }

    @Test
    void getLatestProviderSettlementBatch_returnsNonZeroBytes32() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        byte[] batch = new byte[32];
        batch[31] = 1;
        stubEthCalls(web3j, ethCallResponse(
            encodeValues(new org.web3j.abi.datatypes.generated.Bytes32(batch))
        ));

        assertThat(spyService.getLatestProviderSettlementBatch(BigInteger.ONE))
            .contains("0x" + "0".repeat(62) + "01");
    }

    @Test
    void getLatestProviderSettlementBatchRemainingAmount_readsBatchStruct() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        byte[] batch = new byte[32];
        batch[31] = 2;
        stubEthCalls(
            web3j,
            ethCallResponse(encodeValues(new org.web3j.abi.datatypes.generated.Bytes32(batch))),
            ethCallResponse(encodeValues(
                new org.web3j.abi.datatypes.generated.Uint256(BigInteger.ONE),
                new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(500)),
                new org.web3j.abi.datatypes.generated.Uint256(BigInteger.valueOf(275)),
                new org.web3j.abi.datatypes.generated.Bytes32(new byte[32]),
                new org.web3j.abi.datatypes.generated.Uint64(BigInteger.ONE),
                new org.web3j.abi.datatypes.generated.Uint64(BigInteger.ZERO),
                new org.web3j.abi.datatypes.generated.Uint8(BigInteger.ONE)
            ))
        );

        assertThat(spyService.getLatestProviderSettlementBatchRemainingAmount(BigInteger.ONE))
            .contains(BigInteger.valueOf(275));
    }

    @Test
    void internalHelpers_coverSanitizationAndErrorFallbacks() throws Exception {
        WalletService spyService = spy(service);
        org.mockito.Mockito.doReturn(web3j).when(spyService).getWeb3jInstance();
        stubEthCalls(
            web3j,
            ethCallError("execution reverted: collect disabled"),
            ethCallError("boom"),
            ethCallError("boom"),
            ethCallError("boom")
        );

        assertThat((String) ReflectionTestUtils.invokeMethod(spyService, "sanitizeRpcMessage", (String) null))
            .isEqualTo("Payout request reverted");
        assertThat((String) ReflectionTestUtils.invokeMethod(spyService, "sanitizeRpcMessage", "execution reverted: denied"))
            .isEqualTo("denied");
        assertThat((String) ReflectionTestUtils.invokeMethod(spyService, "decodeRevertReason", "0x1234")).isNull();

        PayoutRequestSimulationResult failedCollect = spyService.simulateProviderPayoutRequest(
            "0x1111111111111111111111111111111111111111",
            BigInteger.ONE,
            BigInteger.ONE
        );
        assertThat(failedCollect.canRequestPayout()).isFalse();
        assertThat(failedCollect.reason()).isEqualTo("collect disabled");
        assertThat(spyService.getInstitutionalUserLimit("0x1111111111111111111111111111111111111111")).isNull();
        assertThat(spyService.getInstitutionalBillingBalance("0x1111111111111111111111111111111111111111")).isNull();
        assertThat(spyService.getStakeInfo("0x1111111111111111111111111111111111111111").getStakedAmount()).isEqualTo(BigInteger.ZERO);
        assertThat(spyService.getInstitutionalUserFinancialStats("0x1111111111111111111111111111111111111111", "PUC")).isEmpty();
    }

    @Test
    void getWeb3jInstanceWithFallback_switchesToHealthyFallbackAndUpdatesIndex() throws Exception {
        service.init();
        Map<String, Web3j> web3jInstances =
            (Map<String, Web3j>) ReflectionTestUtils.getField(service, "web3jInstances");
        Map<String, Integer> currentRpcIndex =
            (Map<String, Integer>) ReflectionTestUtils.getField(service, "currentRpcIndex");
        Web3j failing = mock(Web3j.class);
        Web3j healthy = mock(Web3j.class);
        web3jInstances.put("sepolia:0", failing);
        web3jInstances.put("sepolia:1", healthy);
        currentRpcIndex.put("sepolia", 0);
        stubBlockNumber(failing, new RuntimeException("rpc-0 down"));
        stubBlockNumber(healthy, 123L);

        Web3j result = ReflectionTestUtils.invokeMethod(service, "getWeb3jInstanceWithFallback", "sepolia");

        assertThat(result).isSameAs(healthy);
        assertThat(currentRpcIndex.get("sepolia")).isEqualTo(1);
        assertThat(web3jInstances).doesNotContainKey("sepolia:0");
    }

    @Test
    void getWeb3jInstanceWithFallback_throwsWhenAllEndpointsFail() throws Exception {
        service.init();
        Map<String, Web3j> web3jInstances =
            (Map<String, Web3j>) ReflectionTestUtils.getField(service, "web3jInstances");
        Web3j first = mock(Web3j.class);
        Web3j second = mock(Web3j.class);
        web3jInstances.put("sepolia:0", first);
        web3jInstances.put("sepolia:1", second);
        stubBlockNumber(first, new RuntimeException("rpc-0 down"));
        stubBlockNumber(second, new RuntimeException("rpc-1 down"));

        Throwable failure = catchThrowable(
            () -> ReflectionTestUtils.invokeMethod(service, "getWeb3jInstanceWithFallback", "sepolia")
        );

        assertThat(failure)
            .isInstanceOf(RuntimeException.class)
            .hasMessageContaining("All RPC endpoints failed for network: sepolia")
            .hasMessageContaining("Tried 2 endpoint(s)");
        assertThat(failure.getMessage())
            .doesNotContain("https://sep-a.example")
            .doesNotContain("https://sep-b.example");
    }

    @Test
    void getWeb3jInstanceWithFallback_doesNotLogTheRequestedNetworkValue() throws Exception {
        service.init();
        String maliciousNetwork = "sepolia\nforged-entry";
        Web3j healthy = mock(Web3j.class);
        stubBlockNumber(healthy, 123L);

        Logger logger = (Logger) LoggerFactory.getLogger(WalletService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            try (MockedStatic<Web3j> web3jStatic = org.mockito.Mockito.mockStatic(Web3j.class)) {
                web3jStatic.when(() -> Web3j.build(any(HttpService.class))).thenReturn(healthy);
                ReflectionTestUtils.invokeMethod(service, "getWeb3jInstanceWithFallback", maliciousNetwork);
            }
        } finally {
            logger.detachAppender(appender);
        }

        assertThat(appender.list)
            .extracting((ILoggingEvent event) -> event.getFormattedMessage())
            .noneMatch(message -> message.contains("forged-entry"));
    }

    @SuppressWarnings("rawtypes")
    private void stubGetBalance(String address, BigInteger balance) throws Exception {
        Request request = mock(Request.class);
        EthGetBalance response = new EthGetBalance();
        response.setResult("0x" + balance.toString(16));
        when(web3j.ethGetBalance(address, DefaultBlockParameterName.LATEST)).thenReturn(request);
        when(request.send()).thenReturn(response);
    }

    @SuppressWarnings("rawtypes")
    private void stubTransactionCount(String address, BigInteger count) throws Exception {
        Request request = mock(Request.class);
        EthGetTransactionCount response = new EthGetTransactionCount();
        response.setResult("0x" + count.toString(16));
        when(web3j.ethGetTransactionCount(address, DefaultBlockParameterName.LATEST)).thenReturn(request);
        when(request.send()).thenReturn(response);
    }

    @SuppressWarnings("rawtypes")
    private void stubBlockNumber(Web3j target, long blockNumber) throws Exception {
        Request request = mock(Request.class);
        EthBlockNumber response = new EthBlockNumber();
        response.setResult("0x" + Long.toHexString(blockNumber));
        when(target.ethBlockNumber()).thenReturn(request);
        when(request.send()).thenReturn(response);
    }

    @SuppressWarnings("rawtypes")
    private void stubBlockNumber(Web3j target, RuntimeException error) throws Exception {
        Request request = mock(Request.class);
        when(target.ethBlockNumber()).thenReturn(request);
        when(request.send()).thenThrow(error);
    }

    private void stubEthCalls(Web3j target, EthCall... responses) throws Exception {
        Request<?, EthCall>[] requests = new Request[responses.length];
        for (int i = 0; i < responses.length; i++) {
            requests[i] = (Request<?, EthCall>) mock(Request.class);
            when(requests[i].send()).thenReturn(responses[i]);
        }
        AtomicInteger index = new AtomicInteger();
        when(target.ethCall(any(org.web3j.protocol.core.methods.request.Transaction.class), eq(DefaultBlockParameterName.LATEST)))
            .thenAnswer(invocation -> {
                int currentIndex = index.getAndIncrement();
                if (currentIndex >= requests.length) {
                    throw new AssertionError("Unexpected extra ethCall invocation at index " + currentIndex
                        + " (stubbed responses: " + requests.length + ")");
                }
                return requests[currentIndex];
            });
    }

    private EthCall ethCallResponse(String value) {
        EthCall response = new EthCall();
        response.setResult(value);
        return response;
    }

    private EthCall ethCallError(String message) {
        EthCall response = new EthCall();
        response.setError(new Response.Error(1, message));
        return response;
    }

    private EthCall abiPage(DynamicArray<?> page, long total) {
        return ethCallResponse("0x" + FunctionEncoder.encodeConstructor(List.of(page, new Uint256(total))));
    }

    private void stubMetadataBackend(Diamond diamond, String organization, String url) throws Exception {
        RemoteFunctionCall<String> request = mock(RemoteFunctionCall.class);
        when(diamond.getSchacHomeOrganizationBackend(organization)).thenReturn(request);
        when(request.send()).thenReturn(url);
    }

    private String encodeValues(Type<?>... types) {
        return "0x" + Arrays.stream(types).map(TypeEncoder::encode).collect(Collectors.joining());
    }
}
