package decentralabs.blockchain.controller.billing;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.math.BigInteger;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import decentralabs.blockchain.config.BackendOperatingMode;
import decentralabs.blockchain.config.BackendOperatingModeConfiguration;
import decentralabs.blockchain.dto.billing.InstitutionalUserFinancialStats;
import decentralabs.blockchain.dto.wallet.NetworkInfo;
import decentralabs.blockchain.dto.wallet.NetworkResponse;
import decentralabs.blockchain.dto.wallet.PayoutRequestSimulationResult;
import decentralabs.blockchain.dto.wallet.ProviderReceivableStatus;
import decentralabs.blockchain.security.AdminNetworkAccessPolicy;
import decentralabs.blockchain.service.billing.OnChainAdminTransactionService;
import decentralabs.blockchain.service.health.LabMetadataService;
import decentralabs.blockchain.service.billing.InstitutionalAnalyticsService;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;

/**
 * Unit tests for AdminDashboardController.
 * Tests administrative dashboard endpoints with localhost-only access control.
 */
@ExtendWith(MockitoExtension.class)
class AdminDashboardControllerTest {

    @Mock
    private InstitutionalWalletService institutionalWalletService;

    @Mock
    private WalletService walletService;

    @Mock
    private InstitutionalAnalyticsService institutionalAnalyticsService;

    @Mock
    private LabMetadataService labMetadataService;

    @Mock
    private AdminNetworkAccessPolicy adminNetworkAccessPolicy;

    @Mock
    private OnChainAdminTransactionService onChainAdminTransactionService;

    @Mock
    private BackendOperatingModeConfiguration operatingMode;

    @InjectMocks
    private AdminDashboardController adminDashboardController;

    private MockMvc mockMvc;

    private static final String VALID_ADDRESS = "0x1234567890abcdef1234567890abcdef12345678";

    @BeforeEach
    void setUp() {
        lenient().when(adminNetworkAccessPolicy.isRequestAllowed(any(), any())).thenReturn(true);
        lenient().when(adminNetworkAccessPolicy.isLocalOnly()).thenReturn(false);
        lenient().when(adminNetworkAccessPolicy.isPrivateAccessEnabled()).thenReturn(true);
        lenient().when(adminNetworkAccessPolicy.getConfiguredCidrs()).thenReturn(Collections.emptyList());
        lenient().when(operatingMode.operatingMode()).thenReturn(BackendOperatingMode.PROVIDER_CONSUMER);
        lenient().when(onChainAdminTransactionService.getRecentTransactions(any(), anyInt()))
            .thenReturn(Collections.emptyList());
        ReflectionTestUtils.setField(adminDashboardController, "contractAddress", VALID_ADDRESS);
        ReflectionTestUtils.setField(adminDashboardController, "marketplaceUrl", "https://marketplace.example.com");
        ReflectionTestUtils.setField(adminDashboardController, "collectMaxBatch", 50);
        ReflectionTestUtils.setField(adminDashboardController, "providerLabsCacheTtlMs", 15_000L);
        ReflectionTestUtils.setField(adminDashboardController, "recentTransactionsCacheTtlMs", 10_000L);
        ReflectionTestUtils.setField(adminDashboardController, "providerLabsDefaultPageSize", 20);
        ReflectionTestUtils.setField(adminDashboardController, "providerLabsMaxPageSize", 100);
        mockMvc = MockMvcBuilders.standaloneSetup(adminDashboardController).build();
    }

    @Nested
    @DisplayName("System Status Endpoint Tests")
    class SystemStatusTests {

        @Test
        @DisplayName("Should get system status successfully with configured wallet")
        void shouldGetSystemStatusWithWallet() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.getAvailableNetworks()).thenReturn(createNetworkResponse());

            mockMvc.perform(get("/billing/admin/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.walletConfigured").value(true))
                .andExpect(jsonPath("$.institutionalWalletAddress").value(VALID_ADDRESS));
        }

        @Test
        @DisplayName("Should get system status when wallet not configured")
        void shouldGetSystemStatusWithoutWallet() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(null);
            when(walletService.getAvailableNetworks()).thenReturn(createNetworkResponse());

            mockMvc.perform(get("/billing/admin/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.walletConfigured").value(false))
                .andExpect(jsonPath("$.institutionalWalletAddress").isEmpty());
        }

        @Test
        @DisplayName("Should handle error getting system status")
        void shouldHandleErrorGettingStatus() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress())
                .thenThrow(new RuntimeException("Database error"));

            mockMvc.perform(get("/billing/admin/status"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").exists());
        }
    }

    @Nested
    @DisplayName("Balance Endpoint Tests")
    class BalanceTests {

        @Test
        @DisplayName("Should get balance when wallet is configured")
        void shouldGetBalanceWithWallet() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.getAvailableNetworks()).thenReturn(createNetworkResponse());

            mockMvc.perform(get("/billing/admin/balance"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
        }

        @Test
        @DisplayName("Should return zeros when wallet not configured")
        void shouldReturnZerosWhenNoWallet() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(null);

            mockMvc.perform(get("/billing/admin/balance"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.walletConfigured").value(false))
                .andExpect(jsonPath("$.ethBalance").value("0"));
        }

        @Test
        @DisplayName("Should get balance for specific chain")
        void shouldGetBalanceForSpecificChain() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.getBalance(VALID_ADDRESS, "sepolia")).thenReturn(
                decentralabs.blockchain.dto.wallet.BalanceResponse.builder()
                    .success(true)
                    .address(VALID_ADDRESS)
                    .balanceWei("1000000000000000000")
                    .balanceEth("1.0")
                    .network("sepolia")
                    .build()
            );

            mockMvc.perform(get("/billing/admin/balance")
                    .param("chainId", "11155111"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
        }
    }

    @Nested
    @DisplayName("Transactions Endpoint Tests")
    class TransactionsTests {

        @Test
        @DisplayName("Should get transactions successfully")
        void shouldGetTransactionsSuccessfully() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(institutionalAnalyticsService.getRecentTransactions(any(), anyInt()))
                .thenReturn(Collections.emptyList());

            mockMvc.perform(get("/billing/admin/transactions"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.transactions").isArray());
        }

        @Test
        @DisplayName("Should respect limit parameter")
        void shouldRespectLimitParameter() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(institutionalAnalyticsService.getRecentTransactions(VALID_ADDRESS, 25))
                .thenReturn(Collections.emptyList());

            mockMvc.perform(get("/billing/admin/transactions")
                    .param("limit", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
        }

        @Test
        @DisplayName("Should reuse cached merged transactions for the same limit")
        void shouldReuseCachedTransactionsForSameLimit() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(institutionalAnalyticsService.getRecentTransactions(VALID_ADDRESS, 15))
                .thenReturn(Collections.emptyList());

            mockMvc.perform(get("/billing/admin/transactions").param("limit", "10"))
                .andExpect(status().isOk());
            mockMvc.perform(get("/billing/admin/transactions").param("limit", "10"))
                .andExpect(status().isOk());

            verify(onChainAdminTransactionService, times(1)).getRecentTransactions(VALID_ADDRESS, 15);
            verify(institutionalAnalyticsService, times(1)).getRecentTransactions(VALID_ADDRESS, 15);
        }

        @Test
        @DisplayName("Should reject when wallet not configured")
        void shouldRejectWhenNoWallet() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(null);

            mockMvc.perform(get("/billing/admin/transactions"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("Institutional wallet not configured"));
        }

        @Test
        void shouldMergeOnChainAndLocalTransactionsOnceThenSortAndPaginateTheCombinedHistory() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            var shared = new InstitutionalAnalyticsService.TransactionRecord(
                "0xshared", "ADMIN", "On-chain source", "3", 90, "success"
            );
            when(onChainAdminTransactionService.getRecentTransactions(VALID_ADDRESS, 7))
                .thenReturn(List.of(shared, new InstitutionalAnalyticsService.TransactionRecord(
                    "0xonchain", "MINT", "Credit issue", "9", 70, "success"
                )));
            when(institutionalAnalyticsService.getRecentTransactions(VALID_ADDRESS, 7))
                .thenReturn(List.of(
                    new InstitutionalAnalyticsService.TransactionRecord(
                        "0xshared", "ADMIN", "Local duplicate", "99", 100, "success"
                    ),
                    new InstitutionalAnalyticsService.TransactionRecord(
                        "0xlocal-newest", "PAYOUT", "Provider payout", "5", 110, "success"
                    ),
                    new InstitutionalAnalyticsService.TransactionRecord(
                        "0xlocal-oldest", "ADMIN", "Old record", "1", 20, "success"
                    )
                ));

            mockMvc.perform(get("/billing/admin/transactions").param("limit", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.provider").value(VALID_ADDRESS))
                .andExpect(jsonPath("$.hasMore").value(true))
                .andExpect(jsonPath("$.transactions.length()").value(2))
                .andExpect(jsonPath("$.transactions[0].hash").value("0xlocal-newest"))
                .andExpect(jsonPath("$.transactions[1].description").value("On-chain source"));

            mockMvc.perform(get("/billing/admin/transactions").param("limit", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transactions.length()").value(2));
            verify(onChainAdminTransactionService, times(1)).getRecentTransactions(VALID_ADDRESS, 7);
            verify(institutionalAnalyticsService, times(1)).getRecentTransactions(VALID_ADDRESS, 7);
        }

        @Test
        void shouldClampTransactionLimitsAndHonorDisabledCache() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(onChainAdminTransactionService.getRecentTransactions(VALID_ADDRESS, 50))
                .thenReturn(Collections.emptyList());
            when(institutionalAnalyticsService.getRecentTransactions(VALID_ADDRESS, 50))
                .thenReturn(Collections.emptyList());
            ReflectionTestUtils.setField(adminDashboardController, "recentTransactionsCacheTtlMs", 0L);

            mockMvc.perform(get("/billing/admin/transactions").param("limit", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasMore").value(false))
                .andExpect(jsonPath("$.note").exists());
            mockMvc.perform(get("/billing/admin/transactions").param("limit", "500"))
                .andExpect(status().isOk());
            verify(onChainAdminTransactionService, times(2)).getRecentTransactions(VALID_ADDRESS, 50);
            verify(institutionalAnalyticsService, times(2)).getRecentTransactions(VALID_ADDRESS, 50);
        }
    }

    @Nested
    @DisplayName("Contract Info Endpoint Tests")
    class ContractInfoTests {

        @Test
        @DisplayName("Should get contract info successfully")
        void shouldGetContractInfoSuccessfully() throws Exception {
            when(walletService.getAvailableNetworks()).thenReturn(createNetworkResponse());

            mockMvc.perform(get("/billing/admin/contract-info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.contractAddress").exists());
        }

        @Test
        @DisplayName("Should handle error getting contract info")
        void shouldHandleErrorGettingContractInfo() throws Exception {
            when(walletService.getAvailableNetworks())
                .thenThrow(new RuntimeException("Network error"));

            mockMvc.perform(get("/billing/admin/contract-info"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.success").value(false));
        }
    }

    @Nested
    @DisplayName("Access Control Tests")
    class AccessControlTests {

        @BeforeEach
        void setUpAccess() {
            ReflectionTestUtils.setField(adminDashboardController, "accessToken", "test-token");
            ReflectionTestUtils.setField(adminDashboardController, "accessTokenHeader", "X-Access-Token");
            ReflectionTestUtils.setField(adminDashboardController, "accessTokenCookie", "access_token");
            ReflectionTestUtils.setField(adminDashboardController, "accessTokenRequired", true);
            mockMvc = MockMvcBuilders.standaloneSetup(adminDashboardController).build();
        }

        @Test
        @DisplayName("Should reject private network without access token")
        void shouldRejectPrivateNetworkWithoutToken() throws Exception {
            when(adminNetworkAccessPolicy.isRequestAllowed(any(), any())).thenReturn(false);
            mockMvc.perform(get("/billing/admin/status")
                    .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.success").value(false));
        }

        @Test
        @DisplayName("Should allow private network with valid access token")
        void shouldAllowPrivateNetworkWithToken() throws Exception {
            when(walletService.getAvailableNetworks()).thenReturn(createNetworkResponse());
            when(adminNetworkAccessPolicy.isRequestAllowed(any(), any())).thenReturn(true);

            mockMvc.perform(get("/billing/admin/status")
                    .header("X-Access-Token", "test-token")
                    .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; }))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
        }

        @Test
        @DisplayName("Should allow IPv6-mapped loopback without access token")
        void shouldAllowIpv6MappedLoopback() throws Exception {
            when(walletService.getAvailableNetworks()).thenReturn(createNetworkResponse());
            when(adminNetworkAccessPolicy.isRequestAllowed(any(), any())).thenReturn(true);

            mockMvc.perform(get("/billing/admin/status")
                    .with(req -> { req.setRemoteAddr("::ffff:127.0.0.1"); return req; }))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
        }
    }

    @Nested
    @DisplayName("Collect Endpoints Tests")
    class CollectEndpointsTests {

        @Test
        @DisplayName("Should list provider labs with payout info")
        void shouldListProviderLabs() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.isLabProvider(VALID_ADDRESS)).thenReturn(true);
            when(walletService.getLabsOwnedByProvider(VALID_ADDRESS)).thenReturn(List.of(BigInteger.valueOf(3)));
            when(labMetadataService.getLabDisplayNameForLab(BigInteger.valueOf(3))).thenReturn("Quantum Lab");
            when(walletService.getProviderReceivableStatus(BigInteger.valueOf(3))).thenReturn(
                Optional.of(new ProviderReceivableStatus(
                    BigInteger.valueOf(100_000_000),
                    BigInteger.valueOf(100_000_000),
                    BigInteger.valueOf(2),
                    BigInteger.valueOf(25_000_000),
                    BigInteger.valueOf(30_000_000),
                    BigInteger.valueOf(20_000_000),
                    BigInteger.valueOf(15_000_000),
                    BigInteger.valueOf(10_000_000),
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.valueOf(1_700_000_000L)
                ))
            );

            mockMvc.perform(get("/billing/admin/provider-labs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.labs[0].labId").value("3"))
                .andExpect(jsonPath("$.labs[0].label").value("Quantum Lab"))
                .andExpect(jsonPath("$.labs[0].eligibleReservationCount").value("2"))
                .andExpect(jsonPath("$.labs[0].doubleAttestedReservationCount").value("2"))
                .andExpect(jsonPath("$.labs[0].settlementEligibilityRule").value("SESSION_STARTED_OR_FINALIZABLE_NO_SHOW"))
                .andExpect(jsonPath("$.labs[0].totalReceivableLab").value("10"))
                .andExpect(jsonPath("$.labs[0].accruedReceivableLab").value("2.5"))
                .andExpect(jsonPath("$.labs[0].settlementQueuedLab").value("3"))
                .andExpect(jsonPath("$.labs[0].invoicedReceivableLab").value("2"))
                .andExpect(jsonPath("$.labs[0].approvedReceivableLab").value("1.5"))
                .andExpect(jsonPath("$.labs[0].paidReceivableLab").value("1"));
        }

        @Test
        @DisplayName("Should reject lab payout status when lab is not owned")
        void shouldRejectProviderReceivableStatusWhenLabIsNotOwned() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.isLabOwnedByProvider(VALID_ADDRESS, BigInteger.valueOf(3))).thenReturn(false);

            mockMvc.perform(get("/billing/admin/provider-receivable-status").param("labId", "3"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("Selected lab is not associated with this institutional provider"));
        }

        @Test
        @DisplayName("Should reject lab payout status with invalid labId")
        void shouldRejectProviderReceivableStatusWithInvalidLabId() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);

            mockMvc.perform(get("/billing/admin/provider-receivable-status").param("labId", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("labId must be greater than zero"));
        }

        @Test
        @DisplayName("Should return lab payout status when collect is available")
        void shouldReturnProviderReceivableStatus() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.isLabOwnedByProvider(VALID_ADDRESS, BigInteger.valueOf(3))).thenReturn(true);
            when(walletService.getProviderReceivableStatus(BigInteger.valueOf(3))).thenReturn(
                Optional.of(new ProviderReceivableStatus(
                    BigInteger.valueOf(200_000_000),
                    BigInteger.valueOf(200_000_000),
                    BigInteger.ZERO,
                    BigInteger.valueOf(50_000_000),
                    BigInteger.valueOf(75_000_000),
                    BigInteger.valueOf(25_000_000),
                    BigInteger.valueOf(50_000_000),
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.valueOf(1_700_000_000L)
                ))
            );
            when(walletService.getLatestProviderSettlementBatch(BigInteger.valueOf(3)))
                .thenReturn(Optional.of("0x" + "0".repeat(63) + "1"));
            when(walletService.getProviderSettlementBatchRemainingAmount("0x" + "0".repeat(63) + "1"))
                .thenReturn(Optional.of(BigInteger.valueOf(75_000_000)));
            when(walletService.simulateProviderPayoutRequest(VALID_ADDRESS, BigInteger.valueOf(3), BigInteger.valueOf(50)))
                .thenReturn(new PayoutRequestSimulationResult(true, null));

            mockMvc.perform(get("/billing/admin/provider-receivable-status").param("labId", "3"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.labId").value("3"))
                .andExpect(jsonPath("$.canRequestPayout").value(true))
                .andExpect(jsonPath("$.eligibleReservationCount").value("0"))
                .andExpect(jsonPath("$.doubleAttestedReservationCount").value("0"))
                .andExpect(jsonPath("$.settlementEligibilityRule").value("SESSION_STARTED_OR_FINALIZABLE_NO_SHOW"))
                .andExpect(jsonPath("$.totalReceivableLab").value("20"))
                .andExpect(jsonPath("$.accruedReceivableLab").value("5"))
                .andExpect(jsonPath("$.settlementQueuedLab").value("7.5"))
                .andExpect(jsonPath("$.invoicedReceivableLab").value("2.5"))
                .andExpect(jsonPath("$.approvedReceivableLab").value("5"))
                .andExpect(jsonPath("$.latestSettlementBatchId").value("0x" + "0".repeat(63) + "1"))
                .andExpect(jsonPath("$.latestSettlementBatchRemainingLab").value("7.5"))
                .andExpect(jsonPath("$.lastAccruedAt").value("1700000000"));
        }

        @Test
        @DisplayName("Should expose the payout preview breakdown")
        void shouldExposePayoutPreviewBreakdown() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.isLabOwnedByProvider(VALID_ADDRESS, BigInteger.valueOf(3))).thenReturn(true);
            when(walletService.getProviderReceivableStatus(BigInteger.valueOf(3))).thenReturn(
                Optional.of(new ProviderReceivableStatus(
                    BigInteger.valueOf(112_500_000),
                    BigInteger.valueOf(112_500_000),
                    BigInteger.ZERO,
                    BigInteger.valueOf(50_000_000),
                    BigInteger.valueOf(7_500_000),
                    BigInteger.ONE,
                    BigInteger.valueOf(55_000_000),
                    BigInteger.valueOf(5_000_000),
                    BigInteger.valueOf(10_000_000),
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO
                ))
            );
            when(walletService.getLatestProviderSettlementBatch(BigInteger.valueOf(3)))
                .thenReturn(Optional.of("0x" + "0".repeat(63) + "1"));
            when(walletService.simulateProviderPayoutRequest(VALID_ADDRESS, BigInteger.valueOf(3), BigInteger.valueOf(50)))
                .thenReturn(new PayoutRequestSimulationResult(true, null));

            mockMvc.perform(get("/billing/admin/provider-receivable-status").param("labId", "3"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attestedSessionPayoutRaw").value("50000000"))
                .andExpect(jsonPath("$.potentialNoShowFeeRaw").value("7500000"))
                .andExpect(jsonPath("$.pendingGraceReservationCount").value("1"))
                .andExpect(jsonPath("$.existingAccruedReceivableRaw").value("55000000"))
                .andExpect(jsonPath("$.totalReceivableRaw").value("112500000"));
        }

        @Test
        @DisplayName("Should paginate provider labs and return summary")
        void shouldPaginateProviderLabsAndReturnSummary() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.isLabProvider(VALID_ADDRESS)).thenReturn(true);
            when(walletService.isDefaultAdmin(VALID_ADDRESS)).thenReturn(false);
            when(walletService.getLabsOwnedByProvider(VALID_ADDRESS))
                .thenReturn(List.of(BigInteger.ONE, BigInteger.TWO));

            when(walletService.isLabOwnedByProvider(VALID_ADDRESS, BigInteger.TWO)).thenReturn(true);
            when(labMetadataService.getLabDisplayNameForLab(BigInteger.valueOf(2))).thenReturn("Lab Two");
            when(walletService.getProviderReceivableStatus(BigInteger.ONE)).thenReturn(
                Optional.of(new ProviderReceivableStatus(
                    BigInteger.valueOf(10_000_000),
                    BigInteger.valueOf(10_000_000),
                    BigInteger.ONE,
                    BigInteger.valueOf(10_000_000),
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO
                ))
            );
            when(walletService.getProviderReceivableStatus(BigInteger.TWO)).thenReturn(
                Optional.of(new ProviderReceivableStatus(
                    BigInteger.valueOf(20_000_000),
                    BigInteger.valueOf(20_000_000),
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.valueOf(5_000_000),
                    BigInteger.ZERO,
                    BigInteger.valueOf(15_000_000),
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO,
                    BigInteger.ZERO
                ))
            );

            mockMvc.perform(get("/billing/admin/provider-labs")
                    .param("offset", "1")
                    .param("limit", "1")
                    .param("includeSummary", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.loadedCount").value(1))
                .andExpect(jsonPath("$.totalLabs").value(2))
                .andExpect(jsonPath("$.hasMore").value(false))
                .andExpect(jsonPath("$.labs[0].labId").value("2"))
                .andExpect(jsonPath("$.labs[0].name").value("Lab Two"))
                .andExpect(jsonPath("$.labs[0].label").value("Lab Two"))
                .andExpect(jsonPath("$.summary.pendingLab").value("1"))
                .andExpect(jsonPath("$.summary.claimedLab").value("2"))
                .andExpect(jsonPath("$.summary.doubleAttestedReservationCount").value("1"))
                .andExpect(jsonPath("$.summary.settlementEligibilityRule").value("SESSION_STARTED_OR_FINALIZABLE_NO_SHOW"))
                .andExpect(jsonPath("$.summary.labCount").value(2));
        }
    }

    @Nested
    @DisplayName("Billing Info Endpoint Tests")
    class BillingInfoEndpointTests {

        @Test
        @DisplayName("Should include service credit balance in billing info")
        void shouldIncludeServiceCreditBalanceInBillingInfo() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(walletService.getInstitutionalUserLimit(VALID_ADDRESS)).thenReturn(BigInteger.valueOf(100_000_000));
            when(walletService.getInstitutionalSpendingPeriod(VALID_ADDRESS)).thenReturn(BigInteger.valueOf(86_400));
            when(walletService.getInstitutionalCurrentPeriodStart(VALID_ADDRESS))
                .thenReturn(Optional.of(BigInteger.valueOf(1_700_000_000L)));
            when(walletService.getInstitutionalBillingBalance(VALID_ADDRESS)).thenReturn(BigInteger.valueOf(25_000_000));
            when(walletService.getTotalServiceCreditBalance(VALID_ADDRESS)).thenReturn(BigInteger.valueOf(75_000_000));
            when(walletService.isLabProvider(VALID_ADDRESS)).thenReturn(false);

            mockMvc.perform(get("/billing/admin/billing-info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.walletConfigured").value(true))
                .andExpect(jsonPath("$.serviceCreditBalance").value("75000000"))
                .andExpect(jsonPath("$.serviceCreditBalanceFormatted").value("7.5"))
                .andExpect(jsonPath("$.billingBalance").value("25000000"))
                .andExpect(jsonPath("$.billingBalanceFormatted").value("2.5"))
                .andExpect(jsonPath("$.periodStart").value(1_700_000_000L))
                .andExpect(jsonPath("$.periodEnd").value(1_700_086_400L));
        }

        @Test
        void shouldUseContractDefaultsWithoutWalletAndOmitProviderOnlyFieldsInLiteMode() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn("  ");
            mockMvc.perform(get("/billing/admin/billing-info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.walletConfigured").value(false))
                .andExpect(jsonPath("$.periodDuration").value(10_368_000L))
                .andExpect(jsonPath("$.periodStart").isEmpty())
                .andExpect(jsonPath("$.billingBalance").value("0"));

            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(operatingMode.operatingMode()).thenReturn(BackendOperatingMode.CONSUMER_ONLY);
            when(walletService.getInstitutionalUserLimit(VALID_ADDRESS)).thenReturn(BigInteger.ZERO);
            when(walletService.getInstitutionalSpendingPeriod(VALID_ADDRESS)).thenReturn(BigInteger.ZERO);
            when(walletService.getTotalServiceCreditBalance(VALID_ADDRESS)).thenReturn(BigInteger.valueOf(2_500_000));

            mockMvc.perform(get("/billing/admin/billing-info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.walletConfigured").value(true))
                .andExpect(jsonPath("$.userLimit").value("100000000"))
                .andExpect(jsonPath("$.periodDuration").value(10_368_000L))
                .andExpect(jsonPath("$.serviceCreditBalanceFormatted").value("0.25"))
                .andExpect(jsonPath("$.billingBalance").doesNotExist());
            verify(walletService, times(1)).getTotalServiceCreditBalance(VALID_ADDRESS);
        }
    }

    @Nested
    @DisplayName("Top Spenders Endpoint Tests")
    class TopSpendersEndpointTests {

        @Test
        void shouldSortByRawSpendAndApplyTheRequestedLimitAfterFilteringMissingStats() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(institutionalAnalyticsService.getKnownUsers(VALID_ADDRESS, 50)).thenReturn(List.of(
                new InstitutionalAnalyticsService.UserActivity("small-spend", 200),
                new InstitutionalAnalyticsService.UserActivity("not-recorded", 300),
                new InstitutionalAnalyticsService.UserActivity("large-spend", 100)
            ));
            when(walletService.getInstitutionalUserFinancialStats(VALID_ADDRESS, "small-spend"))
                .thenReturn(Optional.of(financialStats(90_000_001L, 75_000_000L, 100_000_000L)));
            when(walletService.getInstitutionalUserFinancialStats(VALID_ADDRESS, "not-recorded"))
                .thenReturn(Optional.empty());
            when(walletService.getInstitutionalUserFinancialStats(VALID_ADDRESS, "large-spend"))
                .thenReturn(Optional.of(financialStats(1_000_000_002L, 0L, 1_500_000_000L)));

            mockMvc.perform(get("/billing/admin/top-spenders").param("limit", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.provider").value(VALID_ADDRESS))
                .andExpect(jsonPath("$.spenders.length()").value(1))
                .andExpect(jsonPath("$.spenders[0].puc").value("large-spend"))
                .andExpect(jsonPath("$.spenders[0].amountRaw").value("1000000002"))
                .andExpect(jsonPath("$.spenders[0].amountLab").value("100.0000002"))
                .andExpect(jsonPath("$.spenders[0].periodEnd").value(20L));
        }

        @Test
        void shouldExplainBothKindsOfEmptySpendingHistory() throws Exception {
            when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(VALID_ADDRESS);
            when(institutionalAnalyticsService.getKnownUsers(VALID_ADDRESS, 50)).thenReturn(Collections.emptyList());
            mockMvc.perform(get("/billing/admin/top-spenders"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.spenders").isEmpty())
                .andExpect(jsonPath("$.note").value("No institutional users have interacted yet."));

            when(institutionalAnalyticsService.getKnownUsers(VALID_ADDRESS, 50))
                .thenReturn(List.of(new InstitutionalAnalyticsService.UserActivity("user-without-spend", 300)));
            when(walletService.getInstitutionalUserFinancialStats(VALID_ADDRESS, "user-without-spend"))
                .thenReturn(Optional.empty());
            mockMvc.perform(get("/billing/admin/top-spenders"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.spenders").isEmpty())
                .andExpect(jsonPath("$.note").value("Users recorded but no on-chain spending detected for current period."));
        }

        private InstitutionalUserFinancialStats financialStats(long spent, long remaining, long limit) {
            return InstitutionalUserFinancialStats.builder()
                .currentPeriodSpent(BigInteger.valueOf(spent))
                .remainingAllowance(BigInteger.valueOf(remaining))
                .spendingLimit(BigInteger.valueOf(limit))
                .periodStart(BigInteger.TEN)
                .periodEnd(BigInteger.valueOf(20))
                .build();
        }
    }

    private NetworkResponse createNetworkResponse() {
        NetworkInfo sepolia = NetworkInfo.builder()
            .id("sepolia")
            .name("Sepolia")
            .chainId(11155111)
            .rpcUrl("https://sepolia.infura.io/v3/xxx")
            .build();
        NetworkInfo mainnet = NetworkInfo.builder()
            .id("mainnet")
            .name("Mainnet")
            .chainId(1)
            .rpcUrl("https://mainnet.infura.io/v3/xxx")
            .build();
        return NetworkResponse.builder()
            .success(true)
            .activeNetwork("sepolia")
            .networks(List.of(sepolia, mainnet))
            .build();
    }
}
