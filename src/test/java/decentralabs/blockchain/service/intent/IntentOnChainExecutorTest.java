package decentralabs.blockchain.service.intent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

import java.math.BigDecimal;
import java.math.BigInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.ECKeyPair;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.EthCall;
import org.web3j.protocol.core.methods.response.EthGasPrice;
import org.web3j.protocol.core.methods.response.EthSendTransaction;
import org.web3j.protocol.core.methods.response.EthGetTransactionReceipt;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.tx.TransactionManager;

import decentralabs.blockchain.dto.intent.ActionIntentPayload;
import decentralabs.blockchain.dto.intent.ReservationIntentPayload;
import decentralabs.blockchain.service.intent.IntentOnChainExecutor.ExecutionResult;
import decentralabs.blockchain.service.wallet.InstitutionalTxManagerProvider;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import decentralabs.blockchain.service.labadmin.LabContentRetentionService;

@ExtendWith(MockitoExtension.class)
@DisplayName("IntentOnChainExecutor Tests")
@SuppressWarnings({"rawtypes","unchecked"})
class IntentOnChainExecutorTest {

    @Mock
    private WalletService walletService;

    @Mock
    private InstitutionalWalletService institutionalWalletService;

    @Mock
    private InstitutionalTxManagerProvider txManagerProvider;

    @Mock
    private Eip712IntentVerifier intentVerifier;

    @Mock
    private Web3j web3j;

    @Mock
    private Request<?, EthChainId> chainIdRequest;

    private IntentOnChainExecutor executor;

    private static final String CONTRACT_ADDRESS = "0x1234567890123456789012345678901234567890";
    private static final BigInteger GAS_LIMIT = BigInteger.valueOf(300000);
    private static final BigInteger DIRECT_BOOKING_GAS_LIMIT = BigInteger.valueOf(2000000);
    private static final BigInteger GAS_PRICE_GWEI = BigInteger.ONE;
    private static final BigDecimal GAS_PRICE_MULTIPLIER = new BigDecimal("1.2");
    private static final BigDecimal GAS_PRICE_MIN_GWEI = BigDecimal.ONE;

    // Test credentials - generated from a known private key for testing
    private static final String TEST_PRIVATE_KEY = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    private Credentials testCredentials;

    @BeforeEach
    void setUp() {
        executor = new IntentOnChainExecutor(
            walletService,
            institutionalWalletService,
            CONTRACT_ADDRESS,
            GAS_LIMIT,
            DIRECT_BOOKING_GAS_LIMIT,
            GAS_PRICE_GWEI,
            GAS_PRICE_MULTIPLIER,
            GAS_PRICE_MIN_GWEI,
            txManagerProvider,
            intentVerifier,
            mock(LabContentRetentionService.class)
        );
        org.springframework.test.util.ReflectionTestUtils.setField(executor, "executionNetwork", "sepolia");

        // Create test credentials
        ECKeyPair keyPair = ECKeyPair.create(new BigInteger(TEST_PRIVATE_KEY.substring(2), 16));
        testCredentials = Credentials.create(keyPair);
    }

    @Nested
    @DisplayName("Action Routing Tests")
    class ActionRoutingTests {

        @Test
        @DisplayName("Each supported action reaches its own payload preflight before any wallet send")
        void everySupportedActionRoutesToMissingPayloadPreflight() throws Exception {
            for (String action : java.util.List.of(
                "LAB_ADD", "LAB_ADD_AND_LIST", "LAB_UPDATE", "LAB_LIST", "LAB_UNLIST", "LAB_DELETE",
                "LAB_SET_URI", "CANCEL_RESERVATION_REQUEST", "RESERVATION_REQUEST", "DIRECT_BOOKING", "CANCEL_BOOKING"
            )) {
                IntentRecord record = new IntentRecord("req-" + action, action, "0xprovider");

                ExecutionResult result = executor.execute(record);

                assertThat(result.success()).as(action).isFalse();
                assertThat(result.reason()).as(action).isEqualTo("missing_parameters");
            }
            verify(institutionalWalletService, times(11)).getInstitutionalCredentials();
            verifyNoInteractions(txManagerProvider, web3j);
        }

        @Test
        @DisplayName("Reservation status avoids chain reads when the action or key cannot support one")
        void reservationStatusFailsClosedForIrrelevantOrMalformedIdentity() {
            assertThat(executor.resolveReservationStatus(null)).isNull();

            IntentRecord labAction = new IntentRecord("req-lab", "LAB_LIST", "0xprovider");
            labAction.setReservationKey("0x" + "12".repeat(32));
            assertThat(executor.resolveReservationStatus(labAction)).isNull();

            IntentRecord reservationAction = new IntentRecord("req-reservation", "RESERVATION_REQUEST", "0xprovider");
            assertThat(executor.resolveReservationStatus(reservationAction)).isEqualTo("unknown");
            reservationAction.setReservationKey("0xnot-a-bytes32-key");
            assertThat(executor.resolveReservationStatus(reservationAction)).isEqualTo("unknown");

            verifyNoInteractions(walletService, web3j);
        }

        @Test
        @DisplayName("A payload whose digest differs from the signed record never reaches transaction submission")
        void executeRejectsPayloadHashMismatchBeforeResolvingRpcOrTransactionManager() throws Exception {
            IntentRecord record = new IntentRecord("req-integrity", "LAB_LIST", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setLabId(BigInteger.valueOf(42));
            payload.setExecutor("0x1111111111111111111111111111111111111111");
            record.setActionPayload(payload);
            record.setPayloadHash("0x" + "00".repeat(32));
            when(intentVerifier.computeActionPayloadHash(payload)).thenReturn("0x" + "11".repeat(32));

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).startsWith("payload_hash_mismatch");
            verifyNoInteractions(walletService, txManagerProvider, web3j);
        }

        @Test
        @DisplayName("Valid lab publication is preflighted, submitted, and resolved from its mint receipt")
        void executeSubmitsValidLabPublicationAndExtractsMintedTokenId() throws Exception {
            String txHash = "0x" + "91".repeat(32);
            String provider = testCredentials.getAddress();
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor(provider);
            payload.setPucHash("0x" + "12".repeat(32));
            payload.setAssertionHash("0x" + "34".repeat(32));
            payload.setLabId(BigInteger.valueOf(42));
            payload.setUri("https://metadata.example/lab.json");
            payload.setPrice(BigInteger.valueOf(5));
            IntentRecord record = new IntentRecord("req-add", "LAB_ADD", provider);
            record.setActionPayload(payload);
            record.setPayloadHash("0x" + "56".repeat(32));
            when(intentVerifier.computeActionPayloadHash(payload)).thenReturn(record.getPayloadHash());
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);
            when(walletService.getWeb3jInstanceForNetwork("sepolia")).thenReturn(web3j);

            TransactionManager transactionManager = mock(TransactionManager.class);
            when(txManagerProvider.get(web3j, "intent:req-add")).thenReturn(transactionManager);
            Request<?, EthCall> ethCallRequest = (Request<?, EthCall>) mock(Request.class);
            EthCall preflight = new EthCall();
            preflight.setResult("0x");
            doReturn(ethCallRequest).when(web3j).ethCall(any(), any());
            when(ethCallRequest.send()).thenReturn(preflight);
            Request<?, EthGasPrice> gasPriceRequest = (Request<?, EthGasPrice>) mock(Request.class);
            EthGasPrice gasPrice = new EthGasPrice();
            gasPrice.setResult("0x3b9aca00");
            doReturn(gasPriceRequest).when(web3j).ethGasPrice();
            when(gasPriceRequest.send()).thenReturn(gasPrice);
            EthSendTransaction broadcast = new EthSendTransaction();
            broadcast.setResult(txHash);
            when(transactionManager.sendTransaction(any(), any(), eq(CONTRACT_ADDRESS), any(), eq(BigInteger.ZERO)))
                .thenReturn(broadcast);

            TransactionReceipt receipt = new TransactionReceipt();
            receipt.setStatus("0x1");
            receipt.setBlockNumber("0x4d");
            receipt.setTransactionHash(txHash);
            Log mint = new Log();
            mint.setTopics(java.util.List.of(
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x" + "0".repeat(64),
                org.web3j.utils.Numeric.toHexStringWithPrefixZeroPadded(
                    org.web3j.utils.Numeric.toBigInt(provider), 64
                ),
                org.web3j.utils.Numeric.toHexStringWithPrefixZeroPadded(BigInteger.valueOf(42), 64)
            ));
            receipt.setLogs(java.util.List.of(mint));
            Request<?, EthGetTransactionReceipt> receiptRequest = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
            EthGetTransactionReceipt receiptResponse = new EthGetTransactionReceipt();
            receiptResponse.setResult(receipt);
            doReturn(receiptRequest).when(web3j).ethGetTransactionReceipt(txHash);
            when(receiptRequest.send()).thenReturn(receiptResponse);

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isTrue();
            assertThat(result.txHash()).isEqualTo(txHash);
            assertThat(result.blockNumber()).isEqualTo(77L);
            assertThat(result.labId()).isEqualTo("42");
            verify(web3j).ethCall(any(), any());
            verify(transactionManager).sendTransaction(any(), eq(GAS_LIMIT), eq(CONTRACT_ADDRESS), any(), eq(BigInteger.ZERO));
        }

        @Test
        @DisplayName("Should return unsupported_action for unknown action")
        void shouldReturnUnsupportedActionForUnknownAction() throws Exception {
            IntentRecord record = new IntentRecord("req-123", "UNKNOWN_ACTION", "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("unsupported_action");
            assertThat(result.txHash()).isNull();
        }

        @Test
        @DisplayName("Should return unsupported_action for null action")
        void shouldReturnUnsupportedActionForNullAction() throws Exception {
            IntentRecord record = new IntentRecord("req-123", null, "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("unsupported_action");
        }

        @Test
        @DisplayName("Should handle action case insensitively")
        void shouldHandleActionCaseInsensitively() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            // Test with lowercase - should still match LAB_ADD
            IntentRecord record = new IntentRecord("req-123", "lab_add", "0xprovider");
            // No payload, so it should fail with missing_parameters, not unsupported_action

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("LAB_ADD Action Tests")
    class LabAddActionTests {

        @Test
        @DisplayName("Should return missing_parameters when payload is null")
        void shouldReturnMissingParametersWhenPayloadIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_ADD", "0xprovider");
            // No action payload set

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when URI is null")
        void shouldReturnMissingParametersWhenUriIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_ADD", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setPrice(BigInteger.valueOf(100));
            // URI is null
            record.setActionPayload(payload);

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when price is null")
        void shouldReturnMissingParametersWhenPriceIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_ADD", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setUri("ipfs://test");
            // Price is null
            record.setActionPayload(payload);

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("LAB_ADD_AND_LIST Action Tests")
    class LabAddAndListActionTests {

        @Test
        @DisplayName("Should return missing_parameters when payload is null")
        void shouldReturnMissingParametersWhenPayloadIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_ADD_AND_LIST", "0xprovider");
            // No action payload set

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when URI is null")
        void shouldReturnMissingParametersWhenUriIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_ADD_AND_LIST", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setPrice(BigInteger.valueOf(100));
            // URI is null
            record.setActionPayload(payload);

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when price is null")
        void shouldReturnMissingParametersWhenPriceIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_ADD_AND_LIST", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setUri("ipfs://test");
            // Price is null
            record.setActionPayload(payload);

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should build addAndList Function with correct struct")
        void shouldBuildAddAndListFunction() throws Exception {
            IntentRecord record = new IntentRecord("req-abc", "LAB_ADD_AND_LIST", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x1111111111111111111111111111111111111111");
            payload.setSchacHomeOrganization("org-example");
            payload.setPucHash("0x" + "1".repeat(64));
            payload.setAssertionHash("0x0000000000000000000000000000000000000000000000000000000000000000");
            payload.setLabId(BigInteger.ZERO);
            payload.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");
            payload.setUri("ipfs://test");
            payload.setPrice(BigInteger.valueOf(100));
            payload.setMaxBatch(BigInteger.ONE);
            payload.setAccessURI("access://");
            payload.setAccessKey("key");
            payload.setTokenURI("token://");
            record.setActionPayload(payload);

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildAddAndList", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("addAndListLabWithIntent");
            assertThat(f.getInputParameters()).hasSize(2);

            org.web3j.abi.datatypes.DynamicStruct ds = (org.web3j.abi.datatypes.DynamicStruct) f.getInputParameters().get(1);
            java.util.List<org.web3j.abi.datatypes.Type> values = ds.getValue();
            // executor
            org.web3j.abi.datatypes.Address addr = (org.web3j.abi.datatypes.Address) values.get(0);
            assertThat(addr.toString()).isEqualTo(payload.getExecutor());
            // uri
            org.web3j.abi.datatypes.Utf8String uri = (org.web3j.abi.datatypes.Utf8String) values.get(6);
            assertThat(uri.getValue()).isEqualTo(payload.getUri());
            // price
            org.web3j.abi.datatypes.generated.Uint96 price = (org.web3j.abi.datatypes.generated.Uint96) values.get(7);
            assertThat(price.getValue()).isEqualTo(payload.getPrice());
        }
    }

    @Nested
    @DisplayName("LAB_UPDATE Action Tests")
    class LabUpdateActionTests {

        @Test
        @DisplayName("Should return missing_parameters when payload is null for LAB_UPDATE")
        void shouldReturnMissingParametersWhenPayloadIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_UPDATE", "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when labId is null for LAB_UPDATE")
        void shouldReturnMissingParametersWhenLabIdIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_UPDATE", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setUri("ipfs://updated");
            record.setActionPayload(payload);
            // labId is null

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("Simple Actions Tests (LIST, UNLIST, DELETE)")
    class SimpleActionsTests {

        @Test
        @DisplayName("Should return missing_parameters for LAB_LIST without labId")
        void shouldReturnMissingParametersForLabListWithoutLabId() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_LIST", "0xprovider");
            // No labId set

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters for LAB_UNLIST without labId")
        void shouldReturnMissingParametersForLabUnlistWithoutLabId() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_UNLIST", "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters for LAB_DELETE without labId")
        void shouldReturnMissingParametersForLabDeleteWithoutLabId() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_DELETE", "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("LAB_SET_URI Action Tests")
    class LabSetUriActionTests {

        @Test
        @DisplayName("Should return missing_parameters when payload is null for LAB_SET_URI")
        void shouldReturnMissingParametersWhenPayloadIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "LAB_SET_URI", "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("CANCEL_RESERVATION_REQUEST Action Tests")
    class CancelReservationRequestTests {

        @Test
        @DisplayName("Should return missing_parameters when reservationKey is null")
        void shouldReturnMissingParametersWhenReservationKeyIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "CANCEL_RESERVATION_REQUEST", "0xprovider");
            // No reservationKey set

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when reservationKey is not 32 bytes")
        void shouldReturnMissingParametersWhenReservationKeyInvalidLength() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "CANCEL_RESERVATION_REQUEST", "0xprovider");
            record.setReservationKey("0x1234"); // Too short

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("RESERVATION_REQUEST Action Tests")
    class ReservationRequestTests {

        @Test
        @DisplayName("Should return missing_parameters when reservationPayload is null")
        void shouldReturnMissingParametersWhenReservationPayloadIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "RESERVATION_REQUEST", "0xprovider");
            // No reservation payload

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when labId is null in reservation")
        void shouldReturnMissingParametersWhenLabIdIsNullInReservation() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "RESERVATION_REQUEST", "0xprovider");
            ReservationIntentPayload payload = new ReservationIntentPayload();
            payload.setStart(1000L);
            payload.setEnd(4600L);
            // labId is null
            record.setReservationPayload(payload);

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("CANCEL_BOOKING Action Tests")
    class CancelBookingTests {

        @Test
        @DisplayName("Should return missing_parameters when reservationKey is null for CANCEL_BOOKING")
        void shouldReturnMissingParametersWhenReservationKeyIsNull() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "CANCEL_BOOKING", "0xprovider");

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }

        @Test
        @DisplayName("Should return missing_parameters when reservationKey is invalid length")
        void shouldReturnMissingParametersWhenReservationKeyInvalidLength() throws Exception {
            when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(testCredentials);

            IntentRecord record = new IntentRecord("req-123", "CANCEL_BOOKING", "0xprovider");
            record.setReservationKey("0xabc"); // Invalid length

            ExecutionResult result = executor.execute(record);

            assertThat(result.success()).isFalse();
            assertThat(result.reason()).isEqualTo("missing_parameters");
        }
    }

    @Nested
    @DisplayName("Builders Positive Tests")
    class BuildersPositiveTests {

        @Test
        @DisplayName("buildAdd builds addLabWithIntent function")
        void buildAddBuildsAddLab() throws Exception {
            IntentRecord record = new IntentRecord("req-add", "LAB_ADD", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x1111111111111111111111111111111111111111");
            payload.setPucHash("0x" + "1".repeat(64));
            payload.setUri("ipfs://add");
            payload.setPrice(BigInteger.valueOf(50));
            payload.setLabId(BigInteger.ZERO);
            record.setActionPayload(payload);

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildAddLab", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("addLabWithIntent");
            org.web3j.abi.datatypes.DynamicStruct ds = (org.web3j.abi.datatypes.DynamicStruct) f.getInputParameters().get(1);
            java.util.List<org.web3j.abi.datatypes.Type> values = ds.getValue();
            org.web3j.abi.datatypes.Utf8String uri = (org.web3j.abi.datatypes.Utf8String) values.get(6);
            org.web3j.abi.datatypes.generated.Uint96 price = (org.web3j.abi.datatypes.generated.Uint96) values.get(7);
            assertThat(uri.getValue()).isEqualTo(payload.getUri());
            assertThat(price.getValue()).isEqualTo(payload.getPrice());
        }

        @Test
        @DisplayName("buildAdd rejects resourceType outside uint8 range")
        void buildAddRejectsResourceTypeOutOfUint8Range() throws Exception {
            IntentRecord record = new IntentRecord("req-add-invalid-rt", "LAB_ADD", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x1111111111111111111111111111111111111111");
            payload.setPucHash("0x" + "1".repeat(64));
            payload.setUri("ipfs://add");
            payload.setPrice(BigInteger.valueOf(50));
            payload.setLabId(BigInteger.ZERO);
            payload.setResourceType(BigInteger.valueOf(256));
            record.setActionPayload(payload);

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildAddLab", IntentRecord.class);
            m.setAccessible(true);

            assertThatThrownBy(() -> m.invoke(executor, record))
                .hasRootCauseInstanceOf(IllegalArgumentException.class)
                .hasRootCauseMessage("resourceType out of uint8 range: 256");
        }

        @Test
        @DisplayName("buildUpdate builds updateLabWithIntent function")
        void buildUpdateBuildsUpdateLab() throws Exception {
            IntentRecord record = new IntentRecord("req-upd", "LAB_UPDATE", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x2222222222222222222222222222222222222222");
            payload.setLabId(BigInteger.valueOf(42));
            payload.setUri("ipfs://upd");
            payload.setPrice(BigInteger.valueOf(75));
            record.setActionPayload(payload);

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildUpdateLab", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("updateLabWithIntent");
            org.web3j.abi.datatypes.DynamicStruct ds = (org.web3j.abi.datatypes.DynamicStruct) f.getInputParameters().get(1);
            java.util.List<org.web3j.abi.datatypes.Type> values = ds.getValue();
            org.web3j.abi.datatypes.generated.Uint256 labId = (org.web3j.abi.datatypes.generated.Uint256) values.get(4);
            org.web3j.abi.datatypes.Utf8String uri = (org.web3j.abi.datatypes.Utf8String) values.get(6);
            assertThat(labId.getValue()).isEqualTo(payload.getLabId());
            assertThat(uri.getValue()).isEqualTo(payload.getUri());
        }

        @Test
        @DisplayName("buildSimple builds list/unlist/delete functions")
        void buildSimpleBuildsListUnlistDelete() throws Exception {
            IntentRecord record = new IntentRecord("req-simple", "LAB_LIST", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x3333333333333333333333333333333333333333");
            payload.setLabId(BigInteger.valueOf(7));
            record.setActionPayload(payload);

            Class<?> fnClass = Class.forName("decentralabs.blockchain.service.intent.IntentOnChainExecutor$FunctionName").asSubclass(Enum.class);
            Object listConst = java.lang.Enum.valueOf((Class) fnClass, "LIST_TOKEN");
            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildSimple", fnClass, IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, listConst, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("listLabWithIntent");

            Object unlistConst = java.lang.Enum.valueOf((Class) fnClass, "UNLIST_TOKEN");
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe2 = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, unlistConst, record);
            assertThat(maybe2).isPresent();
            assertThat(maybe2.get().getName()).isEqualTo("unlistLabWithIntent");

            Object deleteConst = java.lang.Enum.valueOf((Class) fnClass, "DELETE_LAB");
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe3 = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, deleteConst, record);
            assertThat(maybe3).isPresent();
            assertThat(maybe3.get().getName()).isEqualTo("deleteLabWithIntent");
        }

        @Test
        @DisplayName("buildSetTokenURI builds setTokenURIWithIntent")
        void buildSetTokenURI() throws Exception {
            IntentRecord record = new IntentRecord("req-token", "LAB_SET_URI", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x4444444444444444444444444444444444444444");
            payload.setLabId(BigInteger.valueOf(9));
            payload.setTokenURI("token://1");
            record.setActionPayload(payload);

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildSetTokenURI", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("setTokenURIWithIntent");
            org.web3j.abi.datatypes.DynamicStruct ds = (org.web3j.abi.datatypes.DynamicStruct) f.getInputParameters().get(1);
            java.util.List<org.web3j.abi.datatypes.Type> values = ds.getValue();
            org.web3j.abi.datatypes.Utf8String tokenUri = (org.web3j.abi.datatypes.Utf8String) values.get(11);
            assertThat(tokenUri.getValue()).isEqualTo(payload.getTokenURI());
        }

        @Test
        @DisplayName("buildReservationRequest builds institutionalReservationRequestWithIntent")
        void buildReservationRequest() throws Exception {
            IntentRecord record = new IntentRecord("req-res", "RESERVATION_REQUEST", "0xprovider");
            ReservationIntentPayload payload = new ReservationIntentPayload();
            payload.setExecutor("0x6666666666666666666666666666666666666666");
            payload.setLabId(BigInteger.valueOf(13));
            payload.setStart(1000L);
            payload.setEnd(2000L);
            payload.setPrice(BigInteger.valueOf(10));
            payload.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");
            record.setReservationPayload(payload);

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildReservationRequest", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("institutionalReservationRequestWithIntent");
            org.web3j.abi.datatypes.DynamicStruct ds = (org.web3j.abi.datatypes.DynamicStruct) f.getInputParameters().get(1);
            java.util.List<org.web3j.abi.datatypes.Type> values = ds.getValue();
            org.web3j.abi.datatypes.generated.Uint32 start = (org.web3j.abi.datatypes.generated.Uint32) values.get(5);
            org.web3j.abi.datatypes.generated.Uint32 end = (org.web3j.abi.datatypes.generated.Uint32) values.get(6);
            assertThat(start.getValue().longValue()).isEqualTo(1000L);
            assertThat(end.getValue().longValue()).isEqualTo(2000L);
        }

        @Test
        @DisplayName("buildCancelReservation builds cancelInstitutionalReservationRequestWithIntent")
        void buildCancelReservation() throws Exception {
            IntentRecord record = new IntentRecord("req-cancel-res", "CANCEL_RESERVATION_REQUEST", "0xprovider");
            ReservationIntentPayload payload = new ReservationIntentPayload();
            payload.setExecutor("0x7777777777777777777777777777777777777777");
            payload.setLabId(BigInteger.valueOf(15));
            payload.setStart(3000L);
            payload.setEnd(4000L);
            payload.setPrice(BigInteger.valueOf(20));
            payload.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");
            record.setReservationPayload(payload);
            record.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildCancelReservation", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("cancelInstitutionalReservationRequestWithIntent");
        }

        @Test
        @DisplayName("buildCancelBooking builds cancelInstitutionalBookingWithIntent")
        void buildCancelBooking() throws Exception {
            IntentRecord record = new IntentRecord("req-cancel-book", "CANCEL_BOOKING", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x8888888888888888888888888888888888888888");
            payload.setPucHash("0x" + "1".repeat(64));
            payload.setLabId(BigInteger.valueOf(17));
            payload.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");
            payload.setPrice(BigInteger.valueOf(5));
            record.setActionPayload(payload);
            record.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildCancelBooking", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);
            assertThat(maybe).isPresent();
            org.web3j.abi.datatypes.Function f = maybe.get();
            assertThat(f.getName()).isEqualTo("cancelInstitutionalBookingWithIntent");
            assertThat(f.getInputParameters()).hasSize(2);
        }

        @Test
        @DisplayName("buildCancelBooking requires PUC hash for contract refund path")
        void buildCancelBookingRequiresPucHash() throws Exception {
            IntentRecord record = new IntentRecord("req-cancel-book-missing-puchash", "CANCEL_BOOKING", "0xprovider");
            ActionIntentPayload payload = new ActionIntentPayload();
            payload.setExecutor("0x8888888888888888888888888888888888888888");
            payload.setLabId(BigInteger.valueOf(17));
            payload.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");
            payload.setPrice(BigInteger.valueOf(5));
            record.setActionPayload(payload);
            record.setReservationKey("0x0000000000000000000000000000000000000000000000000000000000000000");

            java.lang.reflect.Method m = IntentOnChainExecutor.class.getDeclaredMethod("buildCancelBooking", IntentRecord.class);
            m.setAccessible(true);
            java.util.Optional<org.web3j.abi.datatypes.Function> maybe = (java.util.Optional<org.web3j.abi.datatypes.Function>) m.invoke(executor, record);

            assertThat(maybe).isEmpty();
        }
    }

    @Nested
    @DisplayName("ExecutionResult Record Tests")
    class ExecutionResultTests {

        @Test
        @DisplayName("Should create ExecutionResult with all fields")
        void shouldCreateExecutionResultWithAllFields() {
            ExecutionResult result = new ExecutionResult(
                true,
                "0xtxhash",
                12345L,
                "lab-1",
                "0xreservationkey",
                null,
                "pending"
            );

            assertThat(result.success()).isTrue();
            assertThat(result.txHash()).isEqualTo("0xtxhash");
            assertThat(result.blockNumber()).isEqualTo(12345L);
            assertThat(result.labId()).isEqualTo("lab-1");
            assertThat(result.reservationKey()).isEqualTo("0xreservationkey");
            assertThat(result.reason()).isNull();
            assertThat(result.reservationStatus()).isEqualTo("pending");
        }

        @Test
        @DisplayName("Should create failed ExecutionResult with reason")
        void shouldCreateFailedExecutionResultWithReason() {
            ExecutionResult result = new ExecutionResult(
                false,
                null,
                null,
                null,
                null,
                "contract_reverted"
            );

            assertThat(result.success()).isFalse();
            assertThat(result.txHash()).isNull();
            assertThat(result.reason()).isEqualTo("contract_reverted");
        }
    }
}
