package decentralabs.blockchain.service.intent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.intent.ActionIntentPayload;
import decentralabs.blockchain.dto.intent.ReservationIntentPayload;
import decentralabs.blockchain.service.labadmin.LabContentRetentionService;
import decentralabs.blockchain.service.wallet.InstitutionalTxManagerProvider;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.ECKeyPair;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.Web3jService;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.Response;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthCall;
import org.web3j.protocol.core.methods.response.EthGasPrice;
import org.web3j.protocol.core.methods.response.EthGetTransactionReceipt;
import org.web3j.protocol.core.methods.response.EthSendTransaction;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.tx.TransactionManager;
import org.web3j.utils.Numeric;

class IntentTransactionIntegrationTest {
    private static final String CONTRACT = "0x" + "ab".repeat(20);
    private static final String PROVIDER = "0x" + "cd".repeat(20);
    private static final String REQUEST_ID = word(3);
    private static final String TRANSACTION_HASH = word(4);
    private static final String OPERATION = "intent:" + REQUEST_ID;
    private static final BigInteger GAS_LIMIT = BigInteger.valueOf(300_000);
    private static final BigInteger DIRECT_BOOKING_GAS_LIMIT = BigInteger.valueOf(2_000_000);
    private static final BigInteger BASE_GAS = BigInteger.valueOf(2_000_000_000);
    private static final BigInteger DEFAULT_GAS = BigInteger.valueOf(1_000_000_000);
    private static final BigInteger LAB = BigInteger.valueOf(42);
    private static final String URI = "https://gateway.example/lab-content/content/lab-42/metadata.json";
    private static final Credentials SIGNER = Credentials.create(ECKeyPair.create(BigInteger.valueOf(123456)));
    private static final String TRANSFER = Hash.sha3String("Transfer(address,address,uint256)");

    private final Web3jService rpc = mock(Web3jService.class);
    private final Web3j web3j = Web3j.build(rpc);
    private final WalletService wallet = mock(WalletService.class);
    private final InstitutionalWalletService institutionalWallet = mock(InstitutionalWalletService.class);
    private final InstitutionalTxManagerProvider txProvider = mock(InstitutionalTxManagerProvider.class);
    private final TransactionManager transactions = mock(TransactionManager.class);
    private final LabContentRetentionService retention = mock(LabContentRetentionService.class);
    private final Eip712IntentVerifier verifier = new Eip712IntentVerifier("", "DecentraLabsIntent", "1", 11155111, CONTRACT);
    private IntentOnChainExecutor executor;

    @BeforeEach
    void setUp() throws IOException {
        executor = new IntentOnChainExecutor(wallet, institutionalWallet, CONTRACT, GAS_LIMIT,
            DIRECT_BOOKING_GAS_LIMIT, BigInteger.ONE, new BigDecimal("1.2"), BigDecimal.ONE,
            txProvider, verifier, retention);
        ReflectionTestUtils.setField(executor, "executionNetwork", "sepolia");
        when(institutionalWallet.getInstitutionalCredentials()).thenReturn(SIGNER);
        when(wallet.getWeb3jInstanceForNetwork("sepolia")).thenReturn(web3j);
        when(txProvider.get(web3j, OPERATION)).thenReturn(transactions);
        EthCall success = new EthCall();
        success.setResult("0x");
        when(rpc.send(any(Request.class), eq(EthCall.class))).thenReturn(success);
    }

    @AfterEach
    void closeResources() {
        ReflectionTestUtils.invokeMethod(executor, "shutdownCleanupExecutor");
        web3j.shutdown();
    }

    @Test
    void retriesAnUnderpricedMintWithTheSameOperationAndUsesTheMintedTokenFromTheReceipt() throws Exception {
        IntentRecord record = intent("LAB_ADD", BigInteger.ZERO);
        EthGasPrice gas = new EthGasPrice();
        gas.setResult(Numeric.encodeQuantity(BASE_GAS));
        when(rpc.send(any(Request.class), eq(EthGasPrice.class))).thenReturn(gas);
        BigInteger marketPrice = BigInteger.valueOf(2_400_000_000L);
        BigInteger bumpedPrice = BigInteger.valueOf(2_880_000_000L);
        EthSendTransaction rejection = new EthSendTransaction();
        rejection.setError(new Response.Error(-32000, "replacement transaction underpriced"));
        when(transactions.sendTransaction(eq(marketPrice), eq(GAS_LIMIT), eq(CONTRACT), any(), eq(BigInteger.ZERO)))
            .thenReturn(rejection);
        when(transactions.sendTransaction(eq(bumpedPrice), eq(GAS_LIMIT), eq(CONTRACT), any(), eq(BigInteger.ZERO)))
            .thenReturn(broadcast());
        TransactionReceipt receipt = receipt("0x1");
        receipt.setLogs(List.of(
            log(List.of()), log(List.of(word(2), word(0), word(7), word(1))),
            log(List.of(TRANSFER, word(5), word(7), word(99))), log(List.of(TRANSFER, word(0), word(7), word(0))),
            log(List.of(TRANSFER, word(0), word(7), word(42)))
        ));
        rpcReceipt(receipt);

        var outcome = executor.execute(record);

        assertThat(outcome).isEqualTo(new IntentOnChainExecutor.ExecutionResult(true, TRANSACTION_HASH, 128L, "42", null, null));
        var order = inOrder(txProvider, rpc, transactions);
        order.verify(txProvider).get(web3j, OPERATION);
        ArgumentCaptor<Request<?, ?>> preflight = ArgumentCaptor.captor();
        order.verify(rpc).send(preflight.capture(), eq(EthCall.class));
        Transaction simulation = (Transaction) preflight.getValue().getParams().getFirst();
        assertThat(simulation.getFrom()).isEqualToIgnoringCase(SIGNER.getAddress());
        assertThat(simulation.getGas()).isEqualTo(Numeric.encodeQuantity(GAS_LIMIT));
        assertThat(simulation.getValue()).isEqualTo("0x0");
        assertThat(preflight.getValue().getParams().get(1)).isEqualTo(DefaultBlockParameterName.LATEST);
        order.verify(transactions).sendTransaction(marketPrice, GAS_LIMIT, CONTRACT, simulation.getData(), BigInteger.ZERO);
        order.verify(transactions).sendTransaction(bumpedPrice, GAS_LIMIT, CONTRACT, simulation.getData(), BigInteger.ZERO);
        order.verify(rpc).send(any(Request.class), eq(EthGetTransactionReceipt.class));
        order.verifyNoMoreInteractions();
    }

    @ParameterizedTest
    @ValueSource(strings = {"confirmed", "reverted", "receipt-unavailable"})
    void labDeletionHandsOffOnlyConclusiveOutcomesToContentRetention(String scenario) throws Exception {
        IntentRecord record = intent("LAB_DELETE", LAB);
        when(wallet.getLabTokenUri(LAB)).thenReturn(Optional.of(URI));
        when(rpc.send(any(Request.class), eq(EthGasPrice.class))).thenThrow(new IOException("gas estimate offline"));
        when(transactions.sendTransaction(eq(DEFAULT_GAS), eq(GAS_LIMIT), eq(CONTRACT), any(), eq(BigInteger.ZERO)))
            .thenReturn(broadcast());
        switch (scenario) {
            case "confirmed" -> {
                rpcReceipt(receipt("0x1"));
                doThrow(new IOException("filesystem offline")).when(retention).completeDeletion(LAB, URI, TRANSACTION_HASH);
            }
            case "reverted" -> rpcReceipt(receipt("0x0"));
            case "receipt-unavailable" -> when(rpc.send(any(Request.class), eq(EthGetTransactionReceipt.class)))
                .thenThrow(new IOException("receipt RPC interrupted"));
            default -> throw new AssertionError(scenario);
        }

        var result = executor.execute(record);

        var order = inOrder(retention, transactions);
        order.verify(retention).prepareDeletion(LAB, URI, OPERATION);
        order.verify(transactions).sendTransaction(eq(DEFAULT_GAS), eq(GAS_LIMIT), eq(CONTRACT), any(), eq(BigInteger.ZERO));
        assertThat(result.txHash()).isEqualTo(TRANSACTION_HASH);
        switch (scenario) {
            case "confirmed" -> {
                assertThat(result.success()).isTrue();
                order.verify(retention).completeDeletion(LAB, URI, TRANSACTION_HASH);
            }
            case "reverted" -> {
                assertThat(result.success()).isFalse();
                assertThat(result.reason()).isEqualTo("tx_reverted_status_0x0");
                order.verify(retention).cancelPreparedDeletion(LAB);
            }
            case "receipt-unavailable" -> {
                assertThat(result.success()).isFalse();
                assertThat(result.reason()).startsWith("receipt_error:").contains("receipt RPC interrupted");
                order.verify(retention).markBroadcastUnknown(LAB, OPERATION, result.reason());
            }
            default -> throw new AssertionError(scenario);
        }
        order.verifyNoMoreInteractions();
    }

    @ParameterizedTest
    @MethodSource("preflightFailures")
    void preflightPreservesDistinctRevertReasonsAndPreventsBroadcast(EthCall response, String reason) throws Exception {
        when(rpc.send(any(Request.class), eq(EthCall.class))).thenReturn(response);
        var result = executor.execute(intent("LAB_LIST", LAB));
        assertThat(result.success()).isFalse();
        assertThat(result.reason()).isEqualTo(reason);
        assertThat(result.txHash()).isNull();
        verifyNoInteractions(transactions, retention);
    }

    @Test
    void changingAnInputAfterHashingIsDetectedBeforeAnyChainCall() throws Exception {
        IntentRecord record = intent("LAB_UPDATE", LAB);
        record.getActionPayload().setPrice(BigInteger.valueOf(101));
        var result = executor.execute(record);
        assertThat(result.success()).isFalse();
        assertThat(result.reason()).startsWith("payload_hash_mismatch:");
        verifyNoInteractions(rpc, txProvider, transactions);
    }

    @Test
    void directBookingUsesItsDedicatedGasCapAndReleasesNearCapacityExpiredReservations() throws Exception {
        IntentRecord record = directBookingIntent();
        EthCall preflight = new EthCall();
        preflight.setResult("0x");
        EthCall activeCount = new EthCall();
        activeCount.setResult(Numeric.toHexStringWithPrefixZeroPadded(BigInteger.valueOf(8), 64));
        org.mockito.Mockito.doReturn(preflight, activeCount).when(rpc).send(any(Request.class), eq(EthCall.class));

        EthGasPrice gas = new EthGasPrice();
        gas.setResult(Numeric.encodeQuantity(BASE_GAS));
        when(rpc.send(any(Request.class), eq(EthGasPrice.class))).thenReturn(gas);
        when(txProvider.get(web3j, "intent-postflight:" + REQUEST_ID)).thenReturn(transactions);
        when(transactions.sendTransaction(any(), any(), eq(CONTRACT), any(), eq(BigInteger.ZERO)))
            .thenReturn(broadcast());
        rpcReceipt(receipt("0x1"));

        var outcome = executor.execute(record);

        assertThat(outcome.success()).isTrue();
        ArgumentCaptor<BigInteger> gasLimits = ArgumentCaptor.forClass(BigInteger.class);
        org.mockito.Mockito.verify(transactions, org.mockito.Mockito.timeout(3_000).times(2))
            .sendTransaction(any(), gasLimits.capture(), eq(CONTRACT), any(), eq(BigInteger.ZERO));
        assertThat(gasLimits.getAllValues()).containsExactly(DIRECT_BOOKING_GAS_LIMIT, GAS_LIMIT);
        org.mockito.Mockito.verify(txProvider, org.mockito.Mockito.timeout(3_000))
            .get(web3j, "intent-postflight:" + REQUEST_ID);
    }

    private static Stream<Arguments> preflightFailures() {
        String reason = "provider paused";
        String encodedReason = "08c379a0" + Numeric.cleanHexPrefix(word(32)) + Numeric.cleanHexPrefix(word(reason.length()))
            + Numeric.toHexStringNoPrefix(reason.getBytes(StandardCharsets.UTF_8));
        EthCall registration = new EthCall();
        Response.Error error = new Response.Error(-32000, "execution reverted");
        error.setData("0x07f50c04");
        registration.setError(error);
        return Stream.of(
            Arguments.of(registration, "preflight_intent_not_registered"),
            Arguments.of(revert("0x" + encodedReason), "preflight_revert: " + reason),
            Arguments.of(revert("0x08c379a0"), "preflight_revert_error_string_decode_failed"),
            Arguments.of(revert("0x4e487b71" + Numeric.cleanHexPrefix(word(0x11))), "preflight_panic: 0x11"),
            Arguments.of(revert("0x12345678"), "preflight_custom_error_selector=0x12345678")
        );
    }

    private IntentRecord intent(String action, BigInteger labId) {
        IntentRecord record = new IntentRecord(REQUEST_ID, action, PROVIDER);
        ActionIntentPayload payload = new ActionIntentPayload();
        payload.setExecutor(SIGNER.getAddress());
        payload.setLabId(labId);
        payload.setPucHash(word(5));
        payload.setUri(URI);
        payload.setPrice(BigInteger.valueOf(50));
        record.setActionPayload(payload);
        record.setPayloadHash(verifier.computeActionPayloadHash(payload));
        return record;
    }

    private IntentRecord directBookingIntent() {
        ReservationIntentPayload payload = new ReservationIntentPayload();
        payload.setExecutor(SIGNER.getAddress());
        payload.setSchacHomeOrganization("example.edu");
        payload.setLabId(LAB);
        payload.setStart(1_800_000_000L);
        payload.setEnd(1_800_003_600L);
        payload.setPrice(BigInteger.valueOf(50));
        payload.setPucHash(word(5));
        payload.setAssertionHash(word(6));
        payload.setReservationKey(word(7));

        IntentRecord record = new IntentRecord(REQUEST_ID, "DIRECT_BOOKING", PROVIDER);
        record.setReservationPayload(payload);
        record.setPayloadHash(verifier.computeReservationPayloadHash(payload));
        return record;
    }

    private void rpcReceipt(TransactionReceipt receipt) throws IOException {
        EthGetTransactionReceipt response = new EthGetTransactionReceipt();
        response.setResult(receipt);
        when(rpc.send(any(Request.class), eq(EthGetTransactionReceipt.class))).thenReturn(response);
    }

    private static TransactionReceipt receipt(String status) {
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setTransactionHash(TRANSACTION_HASH);
        receipt.setBlockNumber("0x80");
        receipt.setGasUsed("0xa00");
        receipt.setStatus(status);
        return receipt;
    }

    private static EthCall revert(String data) {
        EthCall response = new EthCall();
        response.setResult(data);
        return response;
    }

    private static EthSendTransaction broadcast() {
        EthSendTransaction response = new EthSendTransaction();
        response.setResult(TRANSACTION_HASH);
        return response;
    }

    private static Log log(List<String> topics) {
        Log log = new Log();
        log.setTopics(topics);
        return log;
    }

    private static String word(long value) {
        return Numeric.toHexStringWithPrefixZeroPadded(BigInteger.valueOf(value), 64);
    }
}
