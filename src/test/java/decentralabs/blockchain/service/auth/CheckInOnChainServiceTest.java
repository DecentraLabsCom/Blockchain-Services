package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.auth.CheckInRequest;
import decentralabs.blockchain.dto.auth.CheckInResponse;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.PendingNonceFastRawTransactionManager;
import decentralabs.blockchain.service.wallet.WalletService;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.EthGetTransactionCount;
import org.web3j.protocol.core.methods.response.EthGetTransactionReceipt;
import org.web3j.protocol.core.methods.response.EthTransaction;
import org.web3j.protocol.core.methods.response.EthSendTransaction;
import org.web3j.utils.Numeric;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class CheckInOnChainServiceTest {

    @Mock
    private CheckInAuthService checkInAuthService;

    @Mock
    private WalletService walletService;

    @Mock
    private InstitutionalWalletService institutionalWalletService;

    @Mock
    private Web3j web3j;

    @InjectMocks
    private CheckInOnChainService service;

    private Credentials credentials;

    @BeforeEach
    void setUp() {
        credentials = Credentials.create("4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f7f8f2f0d9f7d4c001");
        ReflectionTestUtils.setField(service, "contractAddress", "0x2222222222222222222222222222222222222222");
        ReflectionTestUtils.setField(service, "gasLimit", BigInteger.valueOf(300000));
        ReflectionTestUtils.setField(service, "gasPriceGwei", BigInteger.valueOf(2));
        ReflectionTestUtils.setField(service, "receiptMaxAttempts", 3);
        ReflectionTestUtils.setField(service, "receiptPollIntervalMs", 1L);
    }

    @Test
    void verifyAndSubmit_buildsTransactionAndReturnsTxHash() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);
        stubChainId(11155111L);

        EthSendTransaction sendTransaction = mock(EthSendTransaction.class);
        when(sendTransaction.getTransactionHash()).thenReturn("0xtx123");
        when(sendTransaction.hasError()).thenReturn(false);

        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(
                         eq(toWei(BigInteger.valueOf(2))),
                         eq(BigInteger.valueOf(300000)),
                         eq("0x2222222222222222222222222222222222222222"),
                         any(String.class),
                         eq(BigInteger.ZERO)
                     )).thenReturn(sendTransaction))) {

            CheckInResponse response = service.verifyAndSubmit(request);

            assertThat(response).isSameAs(authResponse);
            assertThat(response.getTxHash()).isEqualTo("0xtx123");
            verify(checkInAuthService).verifyCheckIn(request);
        }
    }

    @Test
    void verifyAndSubmit_returnsAfterSubmissionWithoutWaitingForFailedReceipt() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);
        stubChainId(11155111L);

        EthSendTransaction sendTransaction = mock(EthSendTransaction.class);
        when(sendTransaction.getTransactionHash()).thenReturn("0xtxfailed");
        when(sendTransaction.hasError()).thenReturn(false);
        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sendTransaction))) {

            assertThat(service.verifyAndSubmit(request).getTxHash()).isEqualTo("0xtxfailed");
        }
    }

    @Test
    void verifyAndSubmit_returnsAfterSubmissionWhenReceiptIsStillPending() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);
        stubChainId(11155111L);

        EthSendTransaction sendTransaction = mock(EthSendTransaction.class);
        when(sendTransaction.getTransactionHash()).thenReturn("0xtimeout");
        when(sendTransaction.hasError()).thenReturn(false);
        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sendTransaction))) {

            assertThat(service.verifyAndSubmit(request).getTxHash()).isEqualTo("0xtimeout");
        }
    }

    @Test
    void verifyAndSubmit_allowsPendingNonceCollision() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.valueOf(3), BigInteger.ONE);

        EthSendTransaction sendTransaction = mock(EthSendTransaction.class);
        when(sendTransaction.getTransactionHash()).thenReturn("0xpending-nonce");
        when(sendTransaction.hasError()).thenReturn(false);
        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sendTransaction))) {
            assertThat(service.verifyAndSubmit(request).getTxHash()).isEqualTo("0xpending-nonce");
        }
    }

    @Test
    void verifyAndSubmit_ignoresNonceLookupErrorsAndFallsBackToChainIdZero() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);

        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionCount> pendingRequest = (Request<?, EthGetTransactionCount>) mock(Request.class);
        when(web3j.ethGetTransactionCount(credentials.getAddress(), DefaultBlockParameterName.PENDING))
            .thenAnswer(invocation -> pendingRequest);
        when(pendingRequest.send()).thenThrow(new RuntimeException("rpc timeout"));

        @SuppressWarnings("unchecked")
        Request<?, EthChainId> chainIdRequest = (Request<?, EthChainId>) mock(Request.class);
        when(web3j.ethChainId()).thenAnswer(invocation -> chainIdRequest);
        when(chainIdRequest.send()).thenThrow(new IOException("chain unavailable"));

        EthSendTransaction sendTransaction = mock(EthSendTransaction.class);
        when(sendTransaction.getTransactionHash()).thenReturn("0xtx123");
        when(sendTransaction.hasError()).thenReturn(false);

        try (MockedConstruction<PendingNonceFastRawTransactionManager> construction =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sendTransaction))) {

            CheckInResponse response = service.verifyAndSubmit(request);

            assertThat(response.getTxHash()).isEqualTo("0xtx123");
            assertThat(construction.constructed()).hasSize(1);
            assertThat(construction.constructed()).first().isNotNull();
        }
    }

    @Test
    void verifyAndSubmit_wrapsIoFailureFromSendTransaction() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);
        stubChainId(1L);

        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any()))
                         .thenThrow(new IOException("rpc write failed")))) {

            assertThatThrownBy(() -> service.verifyAndSubmit(request))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed to send check-in transaction");
        }
    }

    @Test
    void verifyAndSubmit_rejectsMissingTxHashOrRpcError() throws Exception {
        CheckInRequest request = validRequest();
        CheckInResponse authResponse = new CheckInResponse();
        authResponse.setValid(true);
        authResponse.setSigner(credentials.getAddress());
        authResponse.setReservationKey("0xabc");
        authResponse.setTimestamp(1234L);

        when(checkInAuthService.verifyCheckIn(request)).thenReturn(authResponse);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);
        stubChainId(1L);

        EthSendTransaction sendTransaction = mock(EthSendTransaction.class);
        when(sendTransaction.getTransactionHash()).thenReturn("0xtx123");
        when(sendTransaction.hasError()).thenReturn(true);
        org.web3j.protocol.core.Response.Error error = new org.web3j.protocol.core.Response.Error(1, "execution reverted");
        when(sendTransaction.getError()).thenReturn(error);

        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sendTransaction))) {

            assertThatThrownBy(() -> service.verifyAndSubmit(request))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Check-in transaction failed: execution reverted");
        }
    }

    @Test
    void rawBroadcastTreatsAnAlreadyKnownTransactionAsAcceptedAndReturnsItsDeterministicHash() throws Exception {
        String rawTransaction = "0x01";
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        @SuppressWarnings("unchecked")
        Request<?, EthSendTransaction> request = (Request<?, EthSendTransaction>) mock(Request.class);
        org.mockito.Mockito.doReturn(request).when(web3j).ethSendRawTransaction(rawTransaction);
        EthSendTransaction response = mock(EthSendTransaction.class);
        org.web3j.protocol.core.Response.Error alreadyKnown = mock(org.web3j.protocol.core.Response.Error.class);
        when(request.send()).thenReturn(response);
        when(response.hasError()).thenReturn(true);
        when(response.getError()).thenReturn(alreadyKnown);
        when(alreadyKnown.getMessage()).thenReturn("already known");
        when(response.getTransactionHash()).thenReturn(null);

        assertThat(service.broadcastSignedRawTransaction(rawTransaction)).isEqualTo(Hash.sha3(rawTransaction));
    }

    @Test
    void rawBroadcastRejectsNodeHashMismatchAndWrapsIoFailure() throws Exception {
        String rawTransaction = "0x0203";
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        @SuppressWarnings("unchecked")
        Request<?, EthSendTransaction> request = (Request<?, EthSendTransaction>) mock(Request.class);
        org.mockito.Mockito.doReturn(request).when(web3j).ethSendRawTransaction(rawTransaction);
        EthSendTransaction response = mock(EthSendTransaction.class);
        when(request.send()).thenReturn(response);
        when(response.hasError()).thenReturn(false);
        when(response.getTransactionHash()).thenReturn("0x" + "11".repeat(32));
        assertThatThrownBy(() -> service.broadcastSignedRawTransaction(rawTransaction))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("different from the signed transaction");

        when(request.send()).thenThrow(new IOException("rpc unavailable"));
        assertThatThrownBy(() -> service.broadcastSignedRawTransaction(rawTransaction))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Failed to broadcast signed check-in transaction");
    }

    @Test
    void walletAndChainDiagnosticsReturnValidatedRpcState() throws Exception {
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubNonceChecks(BigInteger.valueOf(11), BigInteger.valueOf(9));
        stubChainId(11155111L);
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);

        assertThat(service.pendingNonce(credentials.getAddress())).isEqualTo(BigInteger.valueOf(11));
        assertThat(service.connectedChainId()).isEqualTo(BigInteger.valueOf(11155111));
        assertThat(service.activeWalletAddress()).isEqualTo(credentials.getAddress());
    }

    @Test
    void helpers_coverBytes32HashAndGweiConversions() {
        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(service, "toWei", BigInteger.valueOf(2)))
            .isEqualTo(new BigInteger("2000000000"));
        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(service, "toWei", new Object[] { null }))
            .isEqualTo(BigInteger.ZERO);

        String normalized = (String) ReflectionTestUtils.invokeMethod(service, "normalizeBytes32", "0xabc");
        assertThat(normalized).hasSize(66).endsWith("0abc");

        String zeroHash = (String) ReflectionTestUtils.invokeMethod(service, "computePucHash", " ");
        assertThat(zeroHash).isEqualTo("0x" + "0".repeat(64));

        String pucHash = (String) ReflectionTestUtils.invokeMethod(service, "computePucHash", "puc-123");
        assertThat(pucHash).isEqualTo(normalizeBytes32(Numeric.toHexString(Hash.sha3("puc-123".getBytes(StandardCharsets.UTF_8)))));

    }

    @Test
    void replacementGasUsesTheDurableCurrentPrice() throws Exception {
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubChainId(11155111L);
        ReflectionTestUtils.setField(service, "nonceReplacementGasBumpPercent", 15);

        BigInteger originalGasPrice = BigInteger.valueOf(2_000_000_000L);
        BigInteger currentGasPrice = BigInteger.valueOf(2_500_000_000L);
        InstitutionalWalletTransactionDispatcher.PreparedTransaction prepared =
            service.prepareSignedCheckIn(
                credentials.getAddress(),
                "0x" + "1".repeat(64),
                "0x" + "2".repeat(64),
                1234L,
                "0x" + "00".repeat(65),
                BigInteger.valueOf(7),
                originalGasPrice,
                currentGasPrice,
                1
            );

        assertThat(prepared.gasPrice()).isEqualTo(BigInteger.valueOf(2_875_000_000L));
    }

    @Test
    void strictReceiptInspectionRejectsJsonRpcErrors() throws Exception {
        String hash = "0x" + "1".repeat(64);
        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionReceipt> request = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
        EthGetTransactionReceipt response = mock(EthGetTransactionReceipt.class);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        org.mockito.Mockito.doReturn(request).when(web3j).ethGetTransactionReceipt(hash);
        when(request.send()).thenReturn(response);
        when(response.hasError()).thenReturn(true);
        when(response.getError()).thenReturn(new org.web3j.protocol.core.Response.Error(1, "upstream unavailable"));

        assertThatThrownBy(() -> service.transactionStateStrict(hash))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Failed to inspect access authorization transaction")
            .hasRootCauseMessage("RPC returned an error while reading transaction receipt: upstream unavailable");
    }

    @Test
    void strictVisibilityInspectionRejectsJsonRpcErrors() throws Exception {
        String hash = "0x" + "2".repeat(64);
        @SuppressWarnings("unchecked")
        Request<?, EthTransaction> request = (Request<?, EthTransaction>) mock(Request.class);
        EthTransaction response = mock(EthTransaction.class);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        org.mockito.Mockito.doReturn(request).when(web3j).ethGetTransactionByHash(hash);
        when(request.send()).thenReturn(response);
        when(response.hasError()).thenReturn(true);
        when(response.getError()).thenReturn(new org.web3j.protocol.core.Response.Error(1, "upstream unavailable"));

        assertThatThrownBy(() -> service.transactionVisible(hash))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Failed to inspect access authorization transaction visibility")
            .hasRootCauseMessage("RPC returned an error while reading transaction visibility: upstream unavailable");
    }

    @Test
    void synchronousSubmissionStopsAfterConfiguredReceiptPollsWhenTransactionStaysPending() throws Exception {
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubChainId(11155111L);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);

        EthSendTransaction sent = mock(EthSendTransaction.class);
        when(sent.getTransactionHash()).thenReturn("0xnever-mined");
        when(sent.hasError()).thenReturn(false);
        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionReceipt> receiptRequest = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
        EthGetTransactionReceipt pendingReceipt = mock(EthGetTransactionReceipt.class);
        org.mockito.Mockito.doReturn(receiptRequest).when(web3j).ethGetTransactionReceipt("0xnever-mined");
        when(receiptRequest.send()).thenReturn(pendingReceipt);
        when(pendingReceipt.getTransactionReceipt()).thenReturn(java.util.Optional.empty());

        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sent))) {
            assertThatThrownBy(() -> service.submitSignedCheckIn(
                credentials.getAddress(), "0xabc", "0xdef", 1234L, "0x00"
            )).isInstanceOf(IllegalStateException.class).hasMessageContaining("not confirmed after 3 receipt poll attempts");
        }

        verify(web3j, org.mockito.Mockito.times(3)).ethGetTransactionReceipt("0xnever-mined");
    }

    @Test
    void synchronousSubmissionRejectsMinedRevertAndReceiptRpcFailure() throws Exception {
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        stubChainId(11155111L);
        stubNonceChecks(BigInteger.ONE, BigInteger.ONE);

        EthSendTransaction sent = mock(EthSendTransaction.class);
        when(sent.getTransactionHash()).thenReturn("0xmined-revert");
        when(sent.hasError()).thenReturn(false);
        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionReceipt> receiptRequest = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
        EthGetTransactionReceipt minedResponse = mock(EthGetTransactionReceipt.class);
        org.web3j.protocol.core.methods.response.TransactionReceipt reverted =
            mock(org.web3j.protocol.core.methods.response.TransactionReceipt.class);
        org.mockito.Mockito.doReturn(receiptRequest).when(web3j).ethGetTransactionReceipt("0xmined-revert");
        when(receiptRequest.send()).thenReturn(minedResponse);
        when(minedResponse.getTransactionReceipt()).thenReturn(java.util.Optional.of(reverted));
        when(reverted.isStatusOK()).thenReturn(false);
        when(reverted.getStatus()).thenReturn("0x0");

        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sent))) {
            assertThatThrownBy(() -> service.submitSignedCheckIn(
                credentials.getAddress(), "0xabc", "0xdef", 1234L, "0x00"
            )).isInstanceOf(IllegalStateException.class).hasMessageContaining("mined but failed. Status: 0x0");
        }

        when(receiptRequest.send()).thenThrow(new IOException("receipt rpc unavailable"));
        try (MockedConstruction<PendingNonceFastRawTransactionManager> ignored =
                 mockConstruction(PendingNonceFastRawTransactionManager.class, (mock, context) ->
                     when(mock.sendTransaction(any(), any(), any(), any(), any())).thenReturn(sent))) {
            assertThatThrownBy(() -> service.submitSignedCheckIn(
                credentials.getAddress(), "0xabc", "0xdef", 1234L, "0x00"
            )).isInstanceOf(IllegalStateException.class).hasMessageContaining("Failed to confirm check-in transaction");
        }
    }

    @Test
    void bestEffortTransactionInspectionDefaultsToPendingForMalformedHash() {
        assertThat(service.transactionState("not-a-hash"))
            .isEqualTo(CheckInOnChainService.TransactionState.PENDING);
        assertThatThrownBy(() -> service.transactionStateStrict("not-a-hash"))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Invalid access authorization transaction hash");
    }

    @Test
    void strictChainDiagnosticsClassifyReceiptAndMempoolStates() throws Exception {
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        String pendingHash = "0x" + "1".repeat(64);
        String successHash = "0x" + "2".repeat(64);
        String failedHash = "0x" + "3".repeat(64);

        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionReceipt> pendingRequest = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
        EthGetTransactionReceipt pendingResponse = mock(EthGetTransactionReceipt.class);
        org.mockito.Mockito.doReturn(pendingRequest).when(web3j).ethGetTransactionReceipt(pendingHash);
        when(pendingRequest.send()).thenReturn(pendingResponse);
        when(pendingResponse.getTransactionReceipt()).thenReturn(java.util.Optional.empty());

        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionReceipt> successRequest = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
        EthGetTransactionReceipt successResponse = mock(EthGetTransactionReceipt.class);
        org.web3j.protocol.core.methods.response.TransactionReceipt successReceipt =
            mock(org.web3j.protocol.core.methods.response.TransactionReceipt.class);
        org.mockito.Mockito.doReturn(successRequest).when(web3j).ethGetTransactionReceipt(successHash);
        when(successRequest.send()).thenReturn(successResponse);
        when(successResponse.getTransactionReceipt()).thenReturn(java.util.Optional.of(successReceipt));
        when(successReceipt.isStatusOK()).thenReturn(true);

        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionReceipt> failedRequest = (Request<?, EthGetTransactionReceipt>) mock(Request.class);
        EthGetTransactionReceipt failedResponse = mock(EthGetTransactionReceipt.class);
        org.web3j.protocol.core.methods.response.TransactionReceipt failedReceipt =
            mock(org.web3j.protocol.core.methods.response.TransactionReceipt.class);
        org.mockito.Mockito.doReturn(failedRequest).when(web3j).ethGetTransactionReceipt(failedHash);
        when(failedRequest.send()).thenReturn(failedResponse);
        when(failedResponse.getTransactionReceipt()).thenReturn(java.util.Optional.of(failedReceipt));
        when(failedReceipt.isStatusOK()).thenReturn(false);

        assertThat(service.transactionStateStrict(pendingHash)).isEqualTo(CheckInOnChainService.TransactionState.PENDING);
        assertThat(service.transactionStateStrict(successHash)).isEqualTo(CheckInOnChainService.TransactionState.SUCCEEDED);
        assertThat(service.transactionStateStrict(failedHash)).isEqualTo(CheckInOnChainService.TransactionState.FAILED);

        String visibleHash = "0x" + "4".repeat(64);
        @SuppressWarnings("unchecked")
        Request<?, EthTransaction> visibleRequest = (Request<?, EthTransaction>) mock(Request.class);
        EthTransaction visibleResponse = mock(EthTransaction.class);
        org.mockito.Mockito.doReturn(visibleRequest).when(web3j).ethGetTransactionByHash(visibleHash);
        when(visibleRequest.send()).thenReturn(visibleResponse);
        when(visibleResponse.getTransaction()).thenReturn(java.util.Optional.of(mock(org.web3j.protocol.core.methods.response.Transaction.class)));

        assertThat(service.transactionVisible(visibleHash)).isTrue();
    }

    @Test
    void walletDiagnosticsFailClearlyWhenRpcOmitsNonceChainOrSigner() throws Exception {
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionCount> nonceRequest = (Request<?, EthGetTransactionCount>) mock(Request.class);
        EthGetTransactionCount nonceWithoutValue = mock(EthGetTransactionCount.class);
        org.mockito.Mockito.doReturn(nonceRequest).when(web3j).ethGetTransactionCount(
            "0xwallet", DefaultBlockParameterName.PENDING
        );
        when(nonceRequest.send()).thenReturn(nonceWithoutValue);
        when(nonceWithoutValue.getTransactionCount()).thenReturn(null);

        @SuppressWarnings("unchecked")
        Request<?, EthChainId> chainIdRequest = (Request<?, EthChainId>) mock(Request.class);
        EthChainId chainWithoutValue = mock(EthChainId.class);
        org.mockito.Mockito.doReturn(chainIdRequest).when(web3j).ethChainId();
        when(chainIdRequest.send()).thenReturn(chainWithoutValue);
        when(chainWithoutValue.getChainId()).thenReturn(null);

        assertThatThrownBy(() -> service.pendingNonce("0xwallet"))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("Failed to read pending nonce");
        assertThatThrownBy(service::connectedChainId)
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("Failed to resolve check-in publication chainId");
        assertThatThrownBy(service::activeWalletAddress)
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("wallet is not available");
    }

    private void stubNonceChecks(BigInteger pendingNonce, BigInteger latestNonce) throws Exception {
        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionCount> pendingRequest = (Request<?, EthGetTransactionCount>) mock(Request.class);
        @SuppressWarnings("unchecked")
        Request<?, EthGetTransactionCount> latestRequest = (Request<?, EthGetTransactionCount>) mock(Request.class);
        EthGetTransactionCount pendingResponse = mock(EthGetTransactionCount.class);
        EthGetTransactionCount latestResponse = mock(EthGetTransactionCount.class);

        when(web3j.ethGetTransactionCount(credentials.getAddress(), DefaultBlockParameterName.PENDING))
            .thenAnswer(invocation -> pendingRequest);
        when(web3j.ethGetTransactionCount(credentials.getAddress(), DefaultBlockParameterName.LATEST))
            .thenAnswer(invocation -> latestRequest);
        when(pendingRequest.send()).thenReturn(pendingResponse);
        when(latestRequest.send()).thenReturn(latestResponse);
        when(pendingResponse.getTransactionCount()).thenReturn(pendingNonce);
        when(latestResponse.getTransactionCount()).thenReturn(latestNonce);
    }

    private void stubChainId(long chainId) throws Exception {
        @SuppressWarnings("unchecked")
        Request<?, EthChainId> request = (Request<?, EthChainId>) mock(Request.class);
        EthChainId response = mock(EthChainId.class);
        when(web3j.ethChainId()).thenAnswer(invocation -> request);
        when(request.send()).thenReturn(response);
        when(response.getChainId()).thenReturn(BigInteger.valueOf(chainId));
    }

    private CheckInRequest validRequest() {
        CheckInRequest request = new CheckInRequest();
        request.setReservationKey("0xabc");
        request.setSigner(credentials.getAddress());
        request.setSignature("0xsig");
        request.setTimestamp(1234L);
        request.setPuc("puc-123");
        return request;
    }

    private BigInteger toWei(BigInteger gwei) {
        return org.web3j.utils.Convert.toWei(gwei.toString(), org.web3j.utils.Convert.Unit.GWEI).toBigInteger();
    }

    private static String normalizeBytes32(String value) {
        String clean = Numeric.cleanHexPrefix(value == null ? "" : value);
        if (clean.length() > 64) {
            clean = clean.substring(clean.length() - 64);
        }
        if (clean.length() < 64) {
            clean = "0".repeat(64 - clean.length()) + clean;
        }
        return "0x" + clean;
    }
}
