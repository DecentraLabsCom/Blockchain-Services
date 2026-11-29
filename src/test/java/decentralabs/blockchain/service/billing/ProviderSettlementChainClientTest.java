package decentralabs.blockchain.service.billing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.contract.Diamond;
import decentralabs.blockchain.service.wallet.InstitutionalTxManagerProvider;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.ProviderSettlementSigner;
import decentralabs.blockchain.service.wallet.WalletService;
import java.math.BigDecimal;
import java.math.BigInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.crypto.Credentials;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.response.EthGasPrice;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;

@ExtendWith(MockitoExtension.class)
class ProviderSettlementChainClientTest {
    private static final String CONTRACT = "0x0000000000000000000000000000000000000007";
    private static final byte[] CLAIM_ID = new byte[32];

    @Mock private InstitutionalTxManagerProvider txManagerProvider;
    @Mock private InstitutionalWalletService institutionalWalletService;
    @Mock private WalletService walletService;
    @Mock private ProviderSettlementSigner settlementSigner;
    @Mock private Web3j web3j;
    @Mock private Diamond diamond;

    private ProviderSettlementChainClient client;

    @BeforeEach
    void setUp() {
        client = new ProviderSettlementChainClient(
            txManagerProvider, institutionalWalletService, walletService, settlementSigner
        );
        ReflectionTestUtils.setField(client, "contractAddress", CONTRACT);
        ReflectionTestUtils.setField(client, "defaultGasPriceGwei", BigDecimal.valueOf(3));
        ReflectionTestUtils.setField(client, "gasPriceStrategy", "network");
        ReflectionTestUtils.setField(client, "contractGasLimit", BigInteger.valueOf(420_000));
        org.mockito.Mockito.lenient().when(walletService.getWeb3jInstance()).thenReturn(web3j);
    }

    @Test
    void readsLabOwnerClaimAndApprovalReferenceFromTheReadonlyContract() throws Exception {
        String owner = "0x00000000000000000000000000000000000000ab";
        RemoteFunctionCall<String> ownerCall = mockRemoteCall();
        RemoteFunctionCall<Diamond.ProviderSettlementClaim> claimCall = mockRemoteCall();
        RemoteFunctionCall<byte[]> referenceCall = mockRemoteCall();
        Diamond.ProviderSettlementClaim claim = mock(Diamond.ProviderSettlementClaim.class);
        byte[] reference = new byte[32];
        when(diamond.ownerOf(BigInteger.valueOf(8))).thenReturn(ownerCall);
        when(ownerCall.send()).thenReturn(owner);
        when(diamond.getProviderSettlementClaim(CLAIM_ID)).thenReturn(claimCall);
        when(claimCall.send()).thenReturn(claim);
        when(diamond.getProviderSettlementClaimApprovalReferenceHash(CLAIM_ID)).thenReturn(referenceCall);
        when(referenceCall.send()).thenReturn(reference);

        try (MockedStatic<Diamond> loader = mockDiamondLoader()) {
            assertThat(client.readLabOwner(BigInteger.valueOf(8))).isEqualTo(owner);
            assertThat(client.readClaim(CLAIM_ID)).isSameAs(claim);
            assertThat(client.readApprovalReferenceHash(CLAIM_ID)).isSameAs(reference);
            verify(diamond).ownerOf(BigInteger.valueOf(8));
        }
    }

    @Test
    void submissionUsesInstitutionalManagerNetworkGasAndReturnsCanonicalReceipt() throws Exception {
        Credentials institutional = Credentials.create("4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f7f8f2f0d9f7d4c001");
        TransactionManager transactionManager = mock(TransactionManager.class);
        RemoteFunctionCall<TransactionReceipt> submitCall = mockRemoteCall();
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(institutional);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(institutional.getAddress().toUpperCase());
        when(txManagerProvider.get(web3j, "settlement-submit-1", institutional)).thenReturn(transactionManager);
        when(diamond.submitProviderSettlementClaim(CLAIM_ID, BigInteger.valueOf(8), BigInteger.valueOf(900), CLAIM_ID, CLAIM_ID))
            .thenReturn(submitCall);
        when(submitCall.send()).thenReturn(receipt("0xsubmit", "0x2a", "0x" + "ab".repeat(32)));
        @SuppressWarnings("unchecked")
        Request<?, EthGasPrice> gasRequest = (Request<?, EthGasPrice>) mock(Request.class);
        EthGasPrice gasPrice = mock(EthGasPrice.class);
        org.mockito.Mockito.doReturn(gasRequest).when(web3j).ethGasPrice();
        when(gasRequest.send()).thenReturn(gasPrice);
        when(gasPrice.getGasPrice()).thenReturn(BigInteger.valueOf(7_000_000_000L));

        try (MockedStatic<Diamond> loader = mockDiamondLoader()) {
            var receipt = client.submit(CLAIM_ID, BigInteger.valueOf(8), BigInteger.valueOf(900),
                CLAIM_ID, CLAIM_ID, "settlement-submit-1");

            assertThat(receipt.transactionHash()).isEqualTo("0xsubmit");
            assertThat(receipt.blockNumber()).isEqualTo(BigInteger.valueOf(42));
            assertThat(receipt.actor()).isEqualTo(institutional.getAddress());
            loader.verify(() -> Diamond.load(eq(CONTRACT), eq(web3j), any(TransactionManager.class),
                org.mockito.ArgumentMatchers.argThat(gas -> gas.getGasPrice()
                    .equals(BigInteger.valueOf(7_000_000_000L)))));
        }
    }

    @Test
    void approvalAndPaymentUseTheirSeparateConfiguredSettlementSigners() throws Exception {
        Credentials approver = Credentials.create("1c0de56a8d1f37c9c71f72e3a2d07e4d739441e7335a61d0a9c047b53f8c4f3a");
        Credentials payer = Credentials.create("2c0de56a8d1f37c9c71f72e3a2d07e4d739441e7335a61d0a9c047b53f8c4f3a");
        TransactionManager approverManager = mock(TransactionManager.class);
        TransactionManager payerManager = mock(TransactionManager.class);
        RemoteFunctionCall<TransactionReceipt> approveCall = mockRemoteCall();
        RemoteFunctionCall<TransactionReceipt> payCall = mockRemoteCall();
        when(settlementSigner.approverCredentials()).thenReturn(approver);
        when(settlementSigner.payerCredentials()).thenReturn(payer);
        when(txManagerProvider.get(web3j, "settlement-approve-1", approver)).thenReturn(approverManager);
        when(txManagerProvider.get(web3j, "settlement-pay-1", payer)).thenReturn(payerManager);
        when(diamond.approveProviderSettlementClaim(CLAIM_ID, CLAIM_ID)).thenReturn(approveCall);
        when(approveCall.send()).thenReturn(receipt("0xapprove", "0x2b", "0x" + "cd".repeat(32)));
        when(diamond.recordProviderSettlementClaimPayment(CLAIM_ID, CLAIM_ID, CLAIM_ID)).thenReturn(payCall);
        when(payCall.send()).thenReturn(receipt("0xpay", "0x2c", "0x" + "ef".repeat(32)));

        try (MockedStatic<Diamond> ignored = mockDiamondLoader()) {
            assertThat(client.approve(CLAIM_ID, CLAIM_ID, "settlement-approve-1").actor()).isEqualTo(approver.getAddress());
            assertThat(client.pay(CLAIM_ID, CLAIM_ID, CLAIM_ID, "settlement-pay-1").actor()).isEqualTo(payer.getAddress());
        }
        verify(settlementSigner, org.mockito.Mockito.times(2)).requireDistinctSigners();
        verify(diamond).approveProviderSettlementClaim(CLAIM_ID, CLAIM_ID);
        verify(diamond).recordProviderSettlementClaimPayment(CLAIM_ID, CLAIM_ID, CLAIM_ID);
    }

    @Test
    void duplicateConfiguredSettlementSignersAreRejectedBeforeSubmission() {
        org.mockito.Mockito.doThrow(new IllegalStateException("settlement signers must be distinct"))
            .when(settlementSigner).requireDistinctSigners();
        assertThatThrownBy(() -> client.approve(CLAIM_ID, CLAIM_ID, "approve-duplicate"))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("must be distinct");
    }

    @Test
    void failedSubmissionReceiptIsRejected() throws Exception {
        Credentials institutional = Credentials.create("4f3edf983ac636a65a842ce7c78d9aa706d3b113bce036f7f8f2f0d9f7d4c001");
        when(institutionalWalletService.getInstitutionalCredentials()).thenReturn(institutional);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(institutional.getAddress());
        when(txManagerProvider.get(eq(web3j), eq("reverted"), eq(institutional))).thenReturn(mock(TransactionManager.class));
        RemoteFunctionCall<TransactionReceipt> submitCall = mockRemoteCall();
        when(diamond.submitProviderSettlementClaim(CLAIM_ID, BigInteger.ONE, BigInteger.TEN, CLAIM_ID, CLAIM_ID))
            .thenReturn(submitCall);
        TransactionReceipt reverted = new TransactionReceipt();
        reverted.setStatus("0x0");
        when(submitCall.send()).thenReturn(reverted);

        try (MockedStatic<Diamond> ignored = mockDiamondLoader()) {
            assertThatThrownBy(() -> client.submit(CLAIM_ID, BigInteger.ONE, BigInteger.TEN, CLAIM_ID, CLAIM_ID, "reverted"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("not mined successfully");
        }
    }

    private MockedStatic<Diamond> mockDiamondLoader() {
        MockedStatic<Diamond> loader = mockStatic(Diamond.class);
        loader.when(() -> Diamond.load(eq(CONTRACT), eq(web3j), any(TransactionManager.class), any(ContractGasProvider.class)))
            .thenReturn(diamond);
        return loader;
    }

    private TransactionReceipt receipt(String hash, String block, String blockHash) {
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setStatus("0x1");
        receipt.setTransactionHash(hash);
        receipt.setBlockNumber(block);
        receipt.setBlockHash(blockHash);
        return receipt;
    }

    @SuppressWarnings("unchecked")
    private static <T> RemoteFunctionCall<T> mockRemoteCall() {
        return (RemoteFunctionCall<T>) mock(RemoteFunctionCall.class);
    }
}
