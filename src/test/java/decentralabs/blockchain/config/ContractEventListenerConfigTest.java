package decentralabs.blockchain.config;

import decentralabs.blockchain.dto.health.LabMetadata;
import decentralabs.blockchain.notification.ReservationNotificationService;
import decentralabs.blockchain.service.health.LabMetadataService;
import decentralabs.blockchain.service.auth.FmuSessionTicketService;
import decentralabs.blockchain.service.intent.IntentPersistenceService;
import decentralabs.blockchain.service.intent.IntentService;
import decentralabs.blockchain.service.labadmin.LabContentRetentionService;
import decentralabs.blockchain.service.persistence.ReservationPersistenceService;
import decentralabs.blockchain.service.persistence.ProviderSettlementPersistenceService;
import decentralabs.blockchain.domain.ProviderInvoiceRecord;
import decentralabs.blockchain.domain.ProviderSettlementOperation;
import decentralabs.blockchain.service.billing.ProviderIncomeAccountingService;
import decentralabs.blockchain.service.provider.StationCapacityService;
import decentralabs.blockchain.service.wallet.InstitutionalTxManagerProvider;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import decentralabs.blockchain.service.provider.DistributedReservationAvailabilityLockService;
import decentralabs.blockchain.contract.Diamond;
import decentralabs.blockchain.event.NetworkSwitchEvent;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.abi.EventEncoder;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.datatypes.Address;
import org.web3j.abi.datatypes.generated.Bytes32;
import org.web3j.abi.datatypes.Event;
import org.web3j.abi.datatypes.Bool;
import org.web3j.abi.datatypes.Utf8String;
import org.web3j.abi.datatypes.generated.Uint256;
import org.web3j.abi.datatypes.generated.Uint8;
import org.web3j.abi.datatypes.generated.Uint96;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.utils.Numeric;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ContractEventListenerConfigTest {

    @Mock
    private EventPollingFallbackService eventPollingFallbackService;

    @Mock
    private WalletService walletService;

    @Mock
    private LabMetadataService labMetadataService;

    @Mock
    private InstitutionalWalletService institutionalWalletService;

    @Mock
    private DistributedReservationAvailabilityLockService reservationAvailabilityLockService;

    @Mock
    private StationCapacityService stationCapacityService;

    @Mock
    private InstitutionalTxManagerProvider txManagerProvider;

    @Mock
    private ReservationNotificationService reservationNotificationService;

    @Mock
    private ReservationPersistenceService reservationPersistenceService;

    @Mock
    private IntentPersistenceService intentPersistenceService;

    @Mock
    private IntentService intentService;

    @Mock
    private ProviderSettlementPersistenceService providerSettlementPersistenceService;

    @Mock
    private ProviderIncomeAccountingService providerIncomeAccountingService;

    @Mock
    private LabContentRetentionService contentRetentionService;

    @Mock
    private FmuSessionTicketService fmuSessionTicketService;

    @Mock
    private Web3j web3j;

    private ContractEventListenerConfig config;

    @BeforeEach
    void setUp() throws Exception {
        config = new ContractEventListenerConfig(
            eventPollingFallbackService,
            txManagerProvider,
            institutionalWalletService,
            reservationAvailabilityLockService,
            stationCapacityService,
            walletService,
            labMetadataService,
            reservationNotificationService,
            reservationPersistenceService,
            intentPersistenceService,
            intentService,
            providerSettlementPersistenceService,
            providerIncomeAccountingService,
            contentRetentionService,
            fmuSessionTicketService
        );
        ReflectionTestUtils.setField(config, "diamondContractAddress", "0x1234567890abcdef");
        ReflectionTestUtils.setField(config, "startBlock", "latest");
        lenient().when(walletService.getWeb3jInstance()).thenReturn(web3j);
        lenient().when(stationCapacityService.requireCapacity()).thenReturn(Integer.MAX_VALUE);
        @SuppressWarnings("unchecked")
        Request<?, EthChainId> chainIdRequest = (Request<?, EthChainId>) mock(Request.class);
        EthChainId chainIdResponse = mock(EthChainId.class);
        lenient().doReturn(chainIdRequest).when(web3j).ethChainId();
        lenient().when(chainIdRequest.send()).thenReturn(chainIdResponse);
        lenient().when(chainIdResponse.getChainId()).thenReturn(BigInteger.valueOf(11155111));

        lenient().doAnswer(invocation -> {
            DistributedReservationAvailabilityLockService.LockAction<?> action = invocation.getArgument(1);
            try {
                action.run();
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
            return null;
        }).when(reservationAvailabilityLockService).withLock(any(), any());
    }

    @Test
    void labDeletedEventRepairsDurableContentDeletionHandoff() throws Exception {
        BigInteger labId = BigInteger.valueOf(42);
        Event event = getSupportedEvents().get("LabDeleted");
        String signature = EventEncoder.encode(event);
        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, encodeUintTopic(labId)));
        eventLog.setData("0x");
        eventLog.setTransactionHash("0xlab-deleted");
        eventLog.setBlockNumber("0x2a");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "LabDeleted", event, eventLog);

        verify(contentRetentionService).reconcileLabDeleted(labId, "0xlab-deleted");
    }

    @Test
    void shouldConfigureEventListenersForSupportedEvents() {
        ReflectionTestUtils.setField(config, "eventsToListen", "ReservationRequested,ReservationConfirmed");
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        when(walletService.getWeb3jInstance()).thenReturn(web3j);

        config.configureContractEventListeners();

        verify(walletService).getWeb3jInstance();
        verify(eventPollingFallbackService).initialize(web3j, "0x1234567890abcdef");
        verify(eventPollingFallbackService).start();
    }

    @Test
    void shouldSkipConfigurationWhenDisabled() {
        ReflectionTestUtils.setField(config, "eventsToListen", "ReservationRequested");
        ReflectionTestUtils.setField(config, "eventListeningEnabled", false);

        config.configureContractEventListeners();

        verifyNoInteractions(walletService, labMetadataService, eventPollingFallbackService);
    }

    @Test
    void networkSwitchClearsNetworkBoundContractCachesAndRestartsPolling() {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "cachedDiamond", mock(Diamond.class));
        ReflectionTestUtils.setField(config, "writableDiamond", mock(Diamond.class));

        config.onNetworkSwitch(new NetworkSwitchEvent(this, "sepolia", "polygon"));

        assertThat(ReflectionTestUtils.getField(config, "cachedDiamond")).isNull();
        assertThat(ReflectionTestUtils.getField(config, "writableDiamond")).isNull();
        verify(providerIncomeAccountingService).resetNetworkContext();
        verify(walletService).getWeb3jInstance();
        verify(eventPollingFallbackService).resetForNetworkSwitch(web3j, "0x1234567890abcdef");
    }

    @Test
    void networkSwitchDoesNothingWhenEventListeningIsDisabled() {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", false);
        Diamond cached = mock(Diamond.class);
        ReflectionTestUtils.setField(config, "cachedDiamond", cached);

        config.onNetworkSwitch(new NetworkSwitchEvent(this, "sepolia", "polygon"));

        assertThat(ReflectionTestUtils.getField(config, "cachedDiamond")).isSameAs(cached);
        verifyNoInteractions(walletService, providerIncomeAccountingService, eventPollingFallbackService);
    }

    @Test
    void shouldFilterUnsupportedEventsDuringParsing() {
        ReflectionTestUtils.setField(config, "eventsToListen", "ReservationRequested, UnknownEvent ,ReservationConfirmed");

        List<String> events = ReflectionTestUtils.invokeMethod(config, "parseConfiguredEvents");

        assertThat(events).containsExactly(
            "ReservationRequested",
            "ReservationConfirmed",
            "LabDeleted",
            "ReservationConfirmedByGeneration",
            "ProviderReceivableAccrued",
            "ProviderSettlementBatchCreated",
            "ProviderSettlementScopeReferenced",
            "ProviderSettlementClaimSubmitted",
            "ProviderSettlementClaimApproved",
            "ProviderSettlementClaimPaid",
            "ProviderSettlementBatchInvalidated",
            "ProviderSettlementClaimInvalidated"
        );
    }

    @Test
    void decodesSettlementLifecycleLogsBeforeProjectingAccountingAndPersistence() {
        String claimId = "0x" + "11".repeat(32);
        String batchId = "0x" + "22".repeat(32);
        String invoiceHash = "0x" + "33".repeat(32);
        String scopeRoot = "0x" + "44".repeat(32);
        String reservationId = "0x" + "55".repeat(32);
        String actor = "0x00000000000000000000000000000000000000aa";
        String recipient = "0x00000000000000000000000000000000000000bb";
        BigInteger labId = BigInteger.valueOf(19);
        BigInteger amount = BigInteger.valueOf(987_654_321);
        String blockHash = "0x" + "ab".repeat(32);

        Log submitted = providerEvent(
            "ProviderSettlementClaimSubmitted",
            new String[] {encodeBytes32Word(claimId), encodeUintTopic(labId), encodeAddressTopic(actor)},
            encodeUintData(amount), encodeBytes32Word(batchId), encodeBytes32Word(invoiceHash)
        );
        submitted.setTransactionHash("0xsubmit");
        submitted.setBlockNumber("0x2a");
        submitted.setBlockHash(blockHash);
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementClaimSubmitted",
            getSupportedEvents().get("ProviderSettlementClaimSubmitted"), submitted);

        Log approved = providerEvent(
            "ProviderSettlementClaimApproved",
            new String[] {encodeBytes32Word(claimId), encodeAddressTopic(actor)},
            encodeBytes32Word(invoiceHash)
        );
        approved.setTransactionHash("0xapprove");
        approved.setBlockNumber("0x2b");
        approved.setBlockHash(blockHash);
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementClaimApproved",
            getSupportedEvents().get("ProviderSettlementClaimApproved"), approved);

        Log paid = providerEvent(
            "ProviderSettlementClaimPaid",
            new String[] {encodeBytes32Word(claimId), encodeBytes32Word(invoiceHash), encodeAddressTopic(actor)},
            encodeBytes32Word(scopeRoot)
        );
        paid.setTransactionHash("0xpaid");
        paid.setBlockNumber("0x2c");
        paid.setBlockHash(blockHash);
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementClaimPaid",
            getSupportedEvents().get("ProviderSettlementClaimPaid"), paid);

        Log batchCreated = providerEvent(
            "ProviderSettlementBatchCreated",
            new String[] {encodeBytes32Word(batchId), encodeUintTopic(labId), encodeAddressTopic(actor)},
            encodeUintData(amount), encodeBytes32Word(scopeRoot)
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementBatchCreated",
            getSupportedEvents().get("ProviderSettlementBatchCreated"), batchCreated);

        Log scopeReferenced = providerEvent(
            "ProviderSettlementScopeReferenced",
            new String[] {encodeBytes32Word(batchId), encodeUintTopic(labId), encodeBytes32Word(claimId)},
            encodeUintData(amount), encodeBytes32Word(scopeRoot)
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementScopeReferenced",
            getSupportedEvents().get("ProviderSettlementScopeReferenced"), scopeReferenced);

        Log accrued = providerEvent(
            "ProviderReceivableAccrued",
            new String[] {encodeUintTopic(labId), encodeBytes32Word(reservationId)},
            encodeUintData(amount)
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderReceivableAccrued",
            getSupportedEvents().get("ProviderReceivableAccrued"), accrued);

        Log batchInvalidated = providerEvent(
            "ProviderSettlementBatchInvalidated",
            new String[] {encodeBytes32Word(batchId), encodeUintTopic(labId), encodeAddressTopic(actor)},
            encodeUintData(amount), encodeUintData(BigInteger.ONE), encodeUintData(BigInteger.valueOf(4)),
            encodeBytes32Word(scopeRoot), encodeUintData(BigInteger.valueOf(1_700_000_000L))
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementBatchInvalidated",
            getSupportedEvents().get("ProviderSettlementBatchInvalidated"), batchInvalidated);

        Log disputedClaim = providerEvent(
            "ProviderSettlementClaimInvalidated",
            new String[] {encodeBytes32Word(claimId), encodeBytes32Word(batchId), encodeUintTopic(labId)},
            encodeUintData(amount), encodeUintData(BigInteger.ONE), encodeUintData(BigInteger.valueOf(4)),
            encodeBytes32Word(scopeRoot), encodeAddressTopic(recipient), encodeUintData(BigInteger.valueOf(1_700_000_001L))
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementClaimInvalidated",
            getSupportedEvents().get("ProviderSettlementClaimInvalidated"), disputedClaim);

        Log reversedClaim = providerEvent(
            "ProviderSettlementClaimInvalidated",
            new String[] {encodeBytes32Word(invoiceHash), encodeBytes32Word(batchId), encodeUintTopic(labId)},
            encodeUintData(amount), encodeUintData(BigInteger.ONE), encodeUintData(BigInteger.valueOf(2)),
            encodeBytes32Word(scopeRoot), encodeAddressTopic(recipient), encodeUintData(BigInteger.valueOf(1_700_000_002L))
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ProviderSettlementClaimInvalidated",
            getSupportedEvents().get("ProviderSettlementClaimInvalidated"), reversedClaim);

        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("CLAIM_SUBMITTED"), eq(batchId), eq(claimId), eq(labId), eq(amount), eq(null), eq(null), eq(submitted)
        );
        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("CLAIM_APPROVED"), eq(null), eq(claimId), eq(null), eq(null), eq(null), eq(null), eq(approved)
        );
        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("CLAIM_PAID"), eq(null), eq(claimId), eq(null), eq(null), eq(null), eq(null), eq(paid)
        );
        verify(providerIncomeAccountingService).recordBatchCreated(batchId, labId, amount, scopeRoot, batchCreated);
        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("SCOPE_REFERENCED"), eq(batchId), eq(claimId), eq(labId), eq(amount), eq(scopeRoot), eq(null), eq(scopeReferenced)
        );
        verify(providerIncomeAccountingService).recordAccrual(labId, reservationId, amount, accrued);
        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("BATCH_INVALIDATED"), eq(batchId), eq(null), eq(labId), eq(amount), eq(null), eq(4), eq(batchInvalidated)
        );
        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("CLAIM_INVALIDATED"), eq(batchId), eq(claimId), eq(labId), eq(amount), eq(null), eq(4), eq(disputedClaim)
        );
        verify(providerIncomeAccountingService).recordSettlementActivity(
            eq("CLAIM_INVALIDATED"), eq(batchId), eq(invoiceHash), eq(labId), eq(amount), eq(null), eq(2), eq(reversedClaim)
        );
        verify(providerSettlementPersistenceService).markSettlementEvent(
            ProviderSettlementOperation.Action.SUBMIT, claimId, invoiceHash, "0xsubmit", BigInteger.valueOf(42), blockHash, actor
        );
        verify(providerSettlementPersistenceService).markSettlementEvent(
            ProviderSettlementOperation.Action.APPROVE, claimId, invoiceHash, "0xapprove", BigInteger.valueOf(43), blockHash, actor
        );
        verify(providerSettlementPersistenceService).markSettlementEvent(
            ProviderSettlementOperation.Action.PAY, claimId, invoiceHash, "0xpaid", BigInteger.valueOf(44), blockHash, actor
        );
        verify(providerSettlementPersistenceService).markSettlementBatchInvalidated(batchId);
        verify(providerSettlementPersistenceService).markSettlementClaimInvalidated(
            claimId, ProviderInvoiceRecord.Status.DISPUTED
        );
        verify(providerSettlementPersistenceService).markSettlementClaimInvalidated(
            invoiceHash, ProviderInvoiceRecord.Status.REVERSED
        );
    }

    @Test
    void decodesIntentOutcomeEventsAndKeepsFailureAndReservationIdentityFields() {
        String labRequestId = "0x" + "61".repeat(32);
        String reservationRequestId = "0x" + "62".repeat(32);
        String reservationKey = "0x" + "63".repeat(32);
        String pucHash = "0x" + "64".repeat(32);
        BigInteger labId = BigInteger.valueOf(26);
        String actor = "0x00000000000000000000000000000000000000ba";

        Log labFailed = eventWithData(
            "LabIntentProcessed",
            new String[] {encodeBytes32Word(labRequestId)},
            FunctionEncoder.encodeConstructor(List.of(
                new Uint256(labId), new Utf8String("lab.add"), new Address(actor),
                new Bool(false), new Utf8String("on-chain validation failed")
            ))
        );
        labFailed.setTransactionHash("0xlab-failed");
        labFailed.setBlockNumber("0x101");
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "LabIntentProcessed",
            getSupportedEvents().get("LabIntentProcessed"), labFailed);

        Log reservationFailed = eventWithData(
            "ReservationIntentProcessed",
            new String[] {encodeBytes32Word(reservationRequestId)},
            FunctionEncoder.encodeConstructor(List.of(
                new Bytes32(Numeric.hexStringToByteArray(reservationKey)),
                new Utf8String("reservation.request"),
                new Bytes32(Numeric.hexStringToByteArray(pucHash)),
                new Address(actor), new Bool(false), new Utf8String("booking rejected")
            ))
        );
        reservationFailed.setTransactionHash("0xreservation-failed");
        reservationFailed.setBlockNumber("0x102");
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationIntentProcessed",
            getSupportedEvents().get("ReservationIntentProcessed"), reservationFailed);

        Log reservationSucceeded = eventWithData(
            "ReservationIntentProcessed",
            new String[] {encodeBytes32Word("0x" + "65".repeat(32))},
            FunctionEncoder.encodeConstructor(List.of(
                new Bytes32(Numeric.hexStringToByteArray(reservationKey)),
                new Utf8String("reservation.cancel"),
                new Bytes32(Numeric.hexStringToByteArray(pucHash)),
                new Address(actor), new Bool(true), new Utf8String("")
            ))
        );
        reservationSucceeded.setTransactionHash("0xreservation-succeeded");
        reservationSucceeded.setBlockNumber("0x103");
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationIntentProcessed",
            getSupportedEvents().get("ReservationIntentProcessed"), reservationSucceeded);

        Log reservationConfirmed = providerEvent(
            "ReservationConfirmedByGeneration",
            new String[] {
                encodeBytes32Word(reservationRequestId), encodeBytes32Word(reservationKey), encodeUintTopic(labId)
            }
        );
        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationConfirmedByGeneration",
            getSupportedEvents().get("ReservationConfirmedByGeneration"), reservationConfirmed);

        verify(intentService).updateFromOnChain(
            labRequestId, "failed", "0xlab-failed", 257L, labId.toString(), null, "on-chain validation failed"
        );
        verify(intentService).updateFromOnChain(
            reservationRequestId, "failed", "0xreservation-failed", 258L, null,
            reservationKey, pucHash, null, "booking rejected"
        );
        verify(intentService).updateFromOnChain(
            "0x" + "65".repeat(32), "executed", "0xreservation-succeeded", 259L, null,
            reservationKey, pucHash, null, null
        );
        verify(providerIncomeAccountingService).recordConfirmedGeneration(
            reservationRequestId, reservationKey, labId, reservationConfirmed
        );
    }

    @Test
    void shouldRejectReservationKeysWithWrongLength() {
        assertThatThrownBy(() ->
            ReflectionTestUtils.invokeMethod(config, "reservationKeyToBytes", "0x1234")
        ).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void classifiesAutomaticDenialsWithoutCollapsingIntoManualDecision() {
        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(
            config,
            "classifyAutomaticDenialReason",
            new IllegalStateException("Unable to load lab metadata")
        )).isEqualTo(BigInteger.valueOf(7));

        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(
            config,
            "classifyAutomaticDenialReason",
            new IllegalArgumentException("Reservation time outside available hours")
        )).isEqualTo(BigInteger.valueOf(2));

        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(
            config,
            "classifyAutomaticDenialReason",
                new RuntimeException("RPC response could not be decoded")
        )).isEqualTo(BigInteger.valueOf(6));
    }

    @Test
    void separatesPolicyRejectionsFromInfrastructureAndRpcFailures() {
        var policy = ReflectionTestUtils.invokeMethod(
            config,
            "classifyReservationProcessingFailure",
            new IllegalArgumentException("Reservation time outside available hours")
        );
        var infrastructure = ReflectionTestUtils.invokeMethod(
            config,
            "classifyReservationProcessingFailure",
            new IllegalStateException("Unable to load lab metadata")
        );

        assertThat(((ReservationProcessingFailure) policy).type())
            .isEqualTo(ReservationProcessingFailure.Type.POLICY_REJECTION);
        assertThat(((ReservationProcessingFailure) infrastructure).type())
            .isEqualTo(ReservationProcessingFailure.Type.INFRASTRUCTURE_UNAVAILABLE);

        var rpc = ReflectionTestUtils.invokeMethod(
            config,
            "classifyReservationProcessingFailure",
            new IllegalStateException("Unable to read overlapping reservations for lab 16")
        );
        assertThat(((ReservationProcessingFailure) rpc).type())
            .isEqualTo(ReservationProcessingFailure.Type.TRANSIENT_RPC_FAILURE);

        var wrappedPolicy = ReflectionTestUtils.invokeMethod(
            config,
            "classifyReservationProcessingFailure",
            new RuntimeException(new IllegalArgumentException("Reservation time outside available hours"))
        );
        assertThat(((ReservationProcessingFailure) wrappedPolicy).type())
            .isEqualTo(ReservationProcessingFailure.Type.POLICY_REJECTION);
    }

    @Test
    void listenerRejectsMissingCapacityForOnChainFmu() {
        LabMetadata metadata = new LabMetadata();

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            config,
            "requireFmuCapacityDeclaration",
            metadata,
            BigInteger.ONE
        ))
            .isInstanceOf(ReservationProcessingFailure.class)
            .hasMessage("maxConcurrentUsers is required for FMU resources");
    }

    @Test
    void recordsReservationRetryAfterARecoverableProcessingFailure() {
        String reservationKey = "0x" + "11".repeat(32);

        assertThat((Boolean) ReflectionTestUtils.invokeMethod(
            config,
            "shouldAttemptReservationProcessing",
            reservationKey
        )).isTrue();

        ReflectionTestUtils.invokeMethod(
            config,
            "recordReservationFailure",
            reservationKey,
            "MySQL unavailable"
        );
        Object state = ((Map<?, ?>) ReflectionTestUtils.getField(config, "reservationProcessingGuard"))
            .get(reservationKey);
        ReflectionTestUtils.setField(state, "nextAllowedAtMs", 0L);

        assertThat((Boolean) ReflectionTestUtils.invokeMethod(
            config,
            "shouldAttemptReservationProcessing",
            reservationKey
        )).isTrue();
        verify(reservationAvailabilityLockService).recordReservationRetry();
    }

    @Test
    void shouldPersistRequestedReservationUsingIndexedKey() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(42),
            "0x00000000000000000000000000000000000000ab",
            BigInteger.ONE,
            "0x00000000000000000000000000000000000000cd",
            BigInteger.ONE,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0000000000000000000000000000000000000000",
            "0x0000000000000000000000000000000000000000",
            BigInteger.TEN
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "00".repeat(32));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic("0x00000000000000000000000000000000000000ab");
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(42));
        String reservationKey = "0x" + "11".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(1000))
            + encodeUintData(BigInteger.valueOf(2000));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xdeadbeef");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        ArgumentCaptor<String> keyCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> renterCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> labIdCaptor = ArgumentCaptor.forClass(String.class);
        verify(reservationPersistenceService).upsertReservation(
            keyCaptor.capture(),
            renterCaptor.capture(),
            labIdCaptor.capture(),
            any(),
            any(),
            eq("PENDING")
        );

        assertThat(keyCaptor.getValue()).isEqualTo("0x" + reservationKeyTopic);
        assertThat(renterCaptor.getValue()).isEqualTo("0x00000000000000000000000000000000000000ab");
        assertThat(labIdCaptor.getValue()).isEqualTo("42");
    }

    @Test
    void shouldPropagateEssentialLifecyclePersistenceFailureToJournal() {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        org.mockito.Mockito.doThrow(new IllegalStateException("database unavailable"))
            .when(reservationPersistenceService)
            .upsertReservation(any(), any(), any(), any(), any(), eq("PENDING"));

        Log eventLog = buildReservationRequestedLog(
            BigInteger.valueOf(42), "0x" + "11".repeat(32), "0xessential-persistence"
        );

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            config,
            "handleContractEvent",
            "ReservationRequested",
            getSupportedEvents().get("ReservationRequested"),
            eventLog
        )).hasMessage("database unavailable");
    }

    @Test
    void shouldPropagateEssentialDecisionFailureToJournal() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);
        when(institutionalWalletService.getInstitutionalWalletAddress())
            .thenReturn("0x00000000000000000000000000000000000000ee");

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(reservationCall.send()).thenReturn(new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(42),
            "0x00000000000000000000000000000000000000cc",
            BigInteger.ONE,
            "0x00000000000000000000000000000000000000dd",
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000cc",
            "0x00000000000000000000000000000000000000dd",
            BigInteger.ZERO
        ));
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "13".repeat(32));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);
        when(diamond.ownerOf(any(BigInteger.class)))
            .thenThrow(new IllegalStateException("rpc unavailable"));

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            config,
            "handleContractEvent",
            "ReservationRequested",
            getSupportedEvents().get("ReservationRequested"),
            buildReservationRequestedLog(BigInteger.valueOf(42), "0x" + "12".repeat(32), "0xessential-decision")
        )).hasRootCauseMessage("rpc unavailable");
    }

    @Test
    void shouldPersistConfirmedReservationLifecycle() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(7),
            "0x00000000000000000000000000000000000000ef",
            BigInteger.ONE,
            "0x00000000000000000000000000000000000000ab",
            BigInteger.ONE,
            BigInteger.valueOf(10),
            BigInteger.valueOf(20),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0",
            "0x0",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "00".repeat(32));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationConfirmed");
        String signature = EventEncoder.encode(eventDefinition);
        String reservationKey = "0x" + "22".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(7));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, "0x" + reservationKeyTopic, labIdTopic));
        eventLog.setData("0x");
        eventLog.setTransactionHash("0xbead");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationConfirmed", eventDefinition, eventLog);

        ArgumentCaptor<String> statusCaptor = ArgumentCaptor.forClass(String.class);
        verify(reservationPersistenceService).upsertReservationOrThrow(
            eq("0x" + reservationKeyTopic),
            eq("0x00000000000000000000000000000000000000ef"),
            eq("7"),
            any(),
            any(),
            statusCaptor.capture()
        );
        assertThat(statusCaptor.getValue()).isEqualTo("CONFIRMED");
    }

    @Test
    void deniedReservationEventProjectsCancellationWithChainDetails() throws Exception {
        BigInteger labId = BigInteger.valueOf(9);
        String reservationKey = "0x" + "51".repeat(32);
        String renter = "0x00000000000000000000000000000000000000ab";
        Diamond diamond = mock(Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<Diamond.Reservation>)
            mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new Diamond.Reservation(
            labId, "0x00000000000000000000000000000000000000ef", BigInteger.ONE, renter,
            BigInteger.valueOf(5), BigInteger.valueOf(100), BigInteger.valueOf(200),
            BigInteger.ZERO, BigInteger.ZERO, "0x0", "0x0", BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "00".repeat(32));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        String reservationKeyTopic = encodeUintTopic(Numeric.toBigInt(reservationKey));
        Log eventLog = eventWithData(
            "ReservationRequestDenied",
            new String[] { reservationKeyTopic, encodeUintTopic(labId) },
            "0x" + encodeUintData(BigInteger.valueOf(4))
        );

        ReflectionTestUtils.invokeMethod(
            config, "handleContractEvent", "ReservationRequestDenied",
            getSupportedEvents().get("ReservationRequestDenied"), eventLog
        );

        verify(reservationPersistenceService).upsertReservation(
            eq(reservationKey), eq("0x00000000000000000000000000000000000000ef"), eq("9"), eq(java.time.Instant.ofEpochSecond(100)),
            eq(java.time.Instant.ofEpochSecond(200)), eq("CANCELLED")
        );
    }

    @Test
    void ignoresLogsWhoseTopicDoesNotMatchTheRegisteredEvent() {
        Event denied = getSupportedEvents().get("ReservationRequestDenied");
        Log unrelated = eventWithData(
            "ReservationConfirmed", new String[] { encodeUintTopic(BigInteger.ONE), encodeUintTopic(BigInteger.TWO) }, "0x"
        );

        ReflectionTestUtils.invokeMethod(
            config, "handleLogIfMatches", "ReservationRequestDenied", denied,
            EventEncoder.encode(denied), unrelated
        );

        verifyNoInteractions(reservationPersistenceService, reservationNotificationService, intentService);
    }

    @Test
    void gasRetryClassifierOnlyRetriesNodeReplacementFailures() {
        assertThat((boolean) ReflectionTestUtils.invokeMethod(
            config, "shouldRetryWithHigherGas", new IllegalStateException("replacement transaction underpriced")
        )).isTrue();
        assertThat((boolean) ReflectionTestUtils.invokeMethod(
            config, "shouldRetryWithHigherGas", new IllegalStateException("nonce too low")
        )).isTrue();
        assertThat((boolean) ReflectionTestUtils.invokeMethod(
            config, "shouldRetryWithHigherGas", new IllegalStateException("execution reverted")
        )).isFalse();
        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(
            config, "bumpGasPrice", BigInteger.valueOf(100)
        )).isEqualTo(BigInteger.valueOf(120));
        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(config, "bumpGasPrice", new Object[] { null }))
            .isEqualTo(BigInteger.ZERO);
    }

    @Test
    void shouldPersistCanceledBooking() {
        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("BookingCanceled");
        String signature = EventEncoder.encode(eventDefinition);

        String reservationKey = "0x" + "33".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(9));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, "0x" + reservationKeyTopic, labIdTopic));
        eventLog.setData("0x");
        eventLog.setTransactionHash("0xca11ce");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "BookingCanceled", eventDefinition, eventLog);

        verify(reservationPersistenceService).upsertReservation(
            eq("0x" + reservationKeyTopic),
            any(),
            eq("9"),
            any(),
            any(),
            eq("CANCELLED")
        );
        verify(fmuSessionTicketService).revokeByReservationKey("0x" + reservationKeyTopic);
    }

    @Test
    void shouldPersistProviderCanceledBookingWithFullRefundAuditEvent() {
        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("BookingCanceledByProvider");
        String signature = EventEncoder.encode(eventDefinition);

        String reservationKey = "0x" + "44".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(12));
        String payer = "0x00000000000000000000000000000000000000ab";
        String payerTopic = Numeric.toHexStringNoPrefixZeroPadded(Numeric.toBigInt(payer), 64);
        String data = FunctionEncoder.encodeConstructor(List.of(
            new Address("0x00000000000000000000000000000000000000cd"),
            new Bytes32(new byte[32]),
            new Uint96(BigInteger.valueOf(1234)),
            new Uint8(7)
        ));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, "0x" + reservationKeyTopic, labIdTopic, "0x" + payerTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xprovider-cancel");

        ReflectionTestUtils.invokeMethod(
            config, "handleContractEvent", "BookingCanceledByProvider", eventDefinition, eventLog
        );

        verify(reservationPersistenceService).upsertReservation(
            eq("0x" + reservationKeyTopic),
            eq(payer),
            eq("12"),
            any(),
            any(),
            eq("CANCELLED")
        );
        verify(fmuSessionTicketService).revokeByReservationKey("0x" + reservationKeyTopic);
    }

    @Test
    void shouldIgnoreUnsupportedNonInstitutionalReservationWhenMetadataIsUnavailable() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(5),
            "0x00000000000000000000000000000000000000aa",
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000aa",
            BigInteger.ZERO, // PENDING
            BigInteger.valueOf(10),
            BigInteger.valueOf(20),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0",
            "0x0",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic("0x00000000000000000000000000000000000000aa");
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(5));
        String reservationKey = "0x" + "44".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(10))
            + encodeUintData(BigInteger.valueOf(20));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xdeadfeed");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verifyNoInteractions(writableDiamond);
    }

    private Map<String, Event> getSupportedEvents() {
        @SuppressWarnings("unchecked")
        Map<String, Event> events =
            (Map<String, Event>) ReflectionTestUtils.getField(ContractEventListenerConfig.class, "SUPPORTED_EVENTS");
        return events;
    }

    private String encodeAddressTopic(String address) {
        return Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(address),
            64
        );
    }

    private String encodeUintTopic(BigInteger value) {
        return Numeric.toHexStringNoPrefixZeroPadded(value, 64);
    }

    private String encodeUintData(BigInteger value) {
        return Numeric.toHexStringNoPrefixZeroPadded(value, 64);
    }

    private String encodeBytes32Word(String value) {
        return Numeric.toHexStringNoPrefixZeroPadded(Numeric.toBigInt(value), 64);
    }

    private Log providerEvent(String eventName, String[] indexedWords, String... dataWords) {
        return eventWithData(eventName, indexedWords, "0x" + String.join("", dataWords));
    }

    private Log eventWithData(String eventName, String[] indexedWords, String data) {
        List<String> topics = new java.util.ArrayList<>();
        topics.add(EventEncoder.encode(getSupportedEvents().get(eventName)));
        for (String word : indexedWords) topics.add("0x" + word);
        Log eventLog = new Log();
        eventLog.setTopics(topics);
        eventLog.setData(data);
        eventLog.setTransactionHash("0x" + eventName.toLowerCase());
        eventLog.setBlockNumber("0x1");
        eventLog.setBlockHash("0x" + "ab".repeat(32));
        return eventLog;
    }

    private void stubReservationPucHash(decentralabs.blockchain.contract.Diamond diamond, String hashHex) throws Exception {
        @SuppressWarnings("unchecked")
        var pucHashCall = (org.web3j.protocol.core.RemoteFunctionCall<byte[]>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(pucHashCall.send()).thenReturn(Numeric.hexStringToByteArray(hashHex));
        when(diamond.getReservationPucHash(any(byte[].class))).thenReturn(pucHashCall);
    }

    private void stubLabAccessUri(
        decentralabs.blockchain.contract.Diamond diamond,
        BigInteger labId,
        BigInteger blockNumber
    ) throws Exception {
        @SuppressWarnings("unchecked")
        var labCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Lab>)
            mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var lab = new decentralabs.blockchain.contract.Diamond.Lab(
            labId,
            new decentralabs.blockchain.contract.Diamond.LabBase(
                "", BigInteger.ZERO, "https://gateway.example", "", BigInteger.ZERO, BigInteger.ZERO
            )
        );
        when(labCall.send()).thenReturn(lab);
        when(diamond.getLabAtBlock(eq(labId), eq(blockNumber))).thenReturn(labCall);
    }

    @Test
    void shouldPersistReservationCanceledAndSendNotification() throws Exception {
        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        stubLabAccessUri(diamond, BigInteger.valueOf(11), BigInteger.valueOf(256));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);
        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequestCanceled");
        String signature = EventEncoder.encode(eventDefinition);

        String reservationKey = "0x" + "55".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(11));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, "0x" + reservationKeyTopic, labIdTopic));
        eventLog.setData("0x");
        eventLog.setTransactionHash("0xcanceled");
        eventLog.setBlockNumber("0x100");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequestCanceled", eventDefinition, eventLog);

        verify(reservationPersistenceService).upsertReservation(
            eq("0x" + reservationKeyTopic),
            any(),
            eq("11"),
            any(),
            any(),
            eq("CANCELLED")
        );

        verify(reservationNotificationService).notifyReservationCancelled(any());
    }

    @Test
    void shouldSendNotificationOnReservationConfirmed() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(8),
            "0x00000000000000000000000000000000000000ff",
            BigInteger.ONE,
            "0x00000000000000000000000000000000000000ab",
            BigInteger.ONE, // CONFIRMED
            BigInteger.valueOf(100),
            BigInteger.valueOf(200),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0",
            "0x0",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "00".repeat(32));
        stubLabAccessUri(diamond, BigInteger.valueOf(8), BigInteger.valueOf(512));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationConfirmed");
        String signature = EventEncoder.encode(eventDefinition);
        String reservationKey = "0x" + "66".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(8));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, "0x" + reservationKeyTopic, labIdTopic));
        eventLog.setData("0x");
        eventLog.setTransactionHash("0xconfirmed");
        eventLog.setBlockNumber("0x200");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationConfirmed", eventDefinition, eventLog);

        verify(reservationNotificationService).notifyReservationApproved(any());
        verify(reservationPersistenceService).upsertReservationOrThrow(
            eq("0x" + reservationKeyTopic),
            any(),
            eq("8"),
            any(),
            any(),
            eq("CONFIRMED")
        );
    }

    @Test
    void shouldIgnoreUnsupportedNonInstitutionalReservation() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(15),
            "0x00000000000000000000000000000000000000bb",
            BigInteger.ZERO, // status = PENDING
            "0x00000000000000000000000000000000000000bb",
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0",
            "0x0",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic("0x00000000000000000000000000000000000000bb");
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(15));
        String reservationKey = "0x" + "77".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(1000))
            + encodeUintData(BigInteger.valueOf(2000));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xautoapprove");
        eventLog.setBlockNumber("0x300");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verifyNoInteractions(writableDiamond);
    }

    @Test
    void shouldIgnoreUnsupportedNonInstitutionalReservationWithoutRaceHandling() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var pendingReservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(17),
            "0x00000000000000000000000000000000000000ee",
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000ee",
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0",
            "0x0",
            BigInteger.ZERO
        );
        var confirmedReservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(17),
            "0x00000000000000000000000000000000000000ee",
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000ee",
            BigInteger.ONE,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x0",
            "0x0",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(pendingReservation, confirmedReservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "00".repeat(32));

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic("0x00000000000000000000000000000000000000ee");
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(17));
        String reservationKey = "0x" + "99".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(1000))
            + encodeUintData(BigInteger.valueOf(2000));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xrace");
        eventLog.setBlockNumber("0x302");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verifyNoInteractions(writableDiamond);
    }

    @Test
    void shouldConfirmInstitutionalReservationWithProviderWalletAndStoredPucHash() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);
        when(institutionalWalletService.getInstitutionalWalletAddress())
            .thenReturn("0x00000000000000000000000000000000000000dd");
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        @SuppressWarnings("unchecked")
        Request<?, EthChainId> chainIdRequest = (Request<?, EthChainId>) mock(Request.class);
        EthChainId chainIdResponse = mock(EthChainId.class);
        org.mockito.Mockito.doReturn(chainIdRequest).when(web3j).ethChainId();
        when(chainIdRequest.send()).thenReturn(chainIdResponse);
        when(chainIdResponse.getChainId()).thenReturn(BigInteger.valueOf(11155111));

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(16),
            "0x00000000000000000000000000000000000000cc",
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000cc",
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000cc",
            "0x00000000000000000000000000000000000000dd",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        String storedPucHash = "0x" + "12".repeat(32);
        stubReservationPucHash(diamond, storedPucHash);

        @SuppressWarnings("unchecked")
        var labCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Lab>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        when(labCall.send()).thenReturn(new decentralabs.blockchain.contract.Diamond.Lab(
            BigInteger.valueOf(16),
            new decentralabs.blockchain.contract.Diamond.LabBase(
                "https://lab.example.edu/metadata.json",
                BigInteger.ZERO,
                "https://lab.example.edu/fmu",
                "BouncingBall.fmu",
                BigInteger.ZERO,
                BigInteger.ONE
            )
        ));
        when(diamond.getLab(eq(BigInteger.valueOf(16)))).thenReturn(labCall);

        @SuppressWarnings("unchecked")
        var ownerCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(ownerCall.send()).thenReturn("0x00000000000000000000000000000000000000dd");
        when(diamond.ownerOf(any(BigInteger.class))).thenReturn(ownerCall);

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);
        @SuppressWarnings("unchecked")
        var confirmCall = (org.web3j.protocol.core.RemoteFunctionCall<org.web3j.protocol.core.methods.response.TransactionReceipt>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(confirmCall.send()).thenReturn(new org.web3j.protocol.core.methods.response.TransactionReceipt());
        when(writableDiamond.confirmInstitutionalReservationRequestWithPucHash(any(), any(), any())).thenReturn(confirmCall);

        LabMetadata metadata = new LabMetadata();
        metadata.setName("Institutional Test Lab");
        metadata.setMaxConcurrentUsers(2);
        when(labMetadataService.getLabMetadataForLab(eq(BigInteger.valueOf(16))))
            .thenReturn(metadata);
        @SuppressWarnings("unchecked")
        var overlapCall = (org.web3j.protocol.core.RemoteFunctionCall<BigInteger>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        when(overlapCall.send()).thenReturn(BigInteger.ONE);
        when(diamond.getConcurrentReservationCount(eq(BigInteger.valueOf(16)), any(), any())).thenReturn(overlapCall);
        doNothing().when(labMetadataService).validateAvailability(any(), any(), any(), eq(2));

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic("0x00000000000000000000000000000000000000cc");
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(16));
        String reservationKey = "0x" + "88".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(1000))
            + encodeUintData(BigInteger.valueOf(2000));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xstoredpuchash");
        eventLog.setBlockNumber("0x301");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verify(writableDiamond).confirmInstitutionalReservationRequestWithPucHash(
            eq("0x00000000000000000000000000000000000000cc"),
            any(byte[].class),
            eq(storedPucHash)
        );
        verify(diamond).getConcurrentReservationCount(
            eq(BigInteger.valueOf(16)),
            eq(BigInteger.valueOf(1000)),
            eq(BigInteger.valueOf(2000))
        );
        verify(diamond).getLab(eq(BigInteger.valueOf(16)));
        verify(writableDiamond, never()).denyReservationRequest(any(byte[].class));
    }

    @Test
    void shouldNotConfirmCrossInstitutionalReservationWithPayerInstitution() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);
        when(institutionalWalletService.getInstitutionalWalletAddress())
            .thenReturn("0x00000000000000000000000000000000000000cc");

        String payerInstitution = "0x00000000000000000000000000000000000000cc";
        String providerInstitution = "0x00000000000000000000000000000000000000dd";

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(18),
            payerInstitution,
            BigInteger.valueOf(3600),
            providerInstitution,
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            payerInstitution,
            providerInstitution,
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        String storedPucHash = "0x" + "34".repeat(32);
        stubReservationPucHash(diamond, storedPucHash);

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);

        Map<String, Event> supported = getSupportedEvents();
        Event eventDefinition = supported.get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic(payerInstitution);
        String labIdTopic = encodeUintTopic(BigInteger.valueOf(18));
        String reservationKey = "0x" + "aa".repeat(32);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(1000))
            + encodeUintData(BigInteger.valueOf(2000));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash("0xcrossinstitutional");
        eventLog.setBlockNumber("0x401");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verify(diamond, never()).getLab(any(BigInteger.class));
        verify(writableDiamond, never()).confirmInstitutionalReservationRequestWithPucHash(any(), any(), any());
        verify(writableDiamond, never()).denyReservationRequest(any(byte[].class));
    }

    @Test
    void shouldKeepConsumerOnlyReservationListenerInformational() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", false);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(21),
            "0x00000000000000000000000000000000000000cc",
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000dd",
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000cc",
            "0x00000000000000000000000000000000000000dd",
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "57".repeat(32));
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);

        ReflectionTestUtils.invokeMethod(
            config,
            "handleContractEvent",
            "ReservationRequested",
            getSupportedEvents().get("ReservationRequested"),
            buildReservationRequestedLog(BigInteger.valueOf(21), "0x" + "dd".repeat(32), "0xconsumer-only")
        );

        verify(institutionalWalletService, never()).getInstitutionalWalletAddress();
        verify(diamond, never()).ownerOf(any(BigInteger.class));
        verify(diamond, never()).getLab(any(BigInteger.class));
        verifyNoInteractions(labMetadataService, writableDiamond);
    }

    @Test
    void shouldNotRunReservationReconciliationWhenProviderAutomationIsDisabled() {
        ReflectionTestUtils.setField(config, "reservationReconcileEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", false);

        config.reconcilePendingReservations();

        verifyNoInteractions(reservationPersistenceService, intentPersistenceService);
    }

    @Test
    void reconciliationDeduplicatesPersistedKeysAndSkipsReservationsThatCannotBeRehydratedOrAuthorized()
        throws Exception {
        String reservationKey = "0x" + "ab".repeat(32);
        ReflectionTestUtils.setField(config, "reservationReconcileEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);
        ReflectionTestUtils.setField(config, "reservationReconcileBatchSize", 10);
        Diamond diamond = mock(Diamond.class);
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);
        when(reservationPersistenceService.findPendingReservationKeys(any(), eq(10)))
            .thenReturn(List.of(reservationKey));
        when(intentPersistenceService.findExecutedReservationRequestKeys(any(), eq(9)))
            .thenReturn(List.of(reservationKey, "not-a-bytes32-key"));

        Diamond.Reservation reservation = new Diamond.Reservation(
            BigInteger.valueOf(19),
            "0x00000000000000000000000000000000000000bb",
            BigInteger.ONE,
            "0x00000000000000000000000000000000000000cc",
            BigInteger.ZERO,
            BigInteger.valueOf(1_800_000_000L),
            BigInteger.valueOf(1_800_003_600L),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x00000000000000000000000000000000000000dd",
            "0x00000000000000000000000000000000000000ee",
            BigInteger.ZERO
        );
        @SuppressWarnings("unchecked")
        org.web3j.protocol.core.RemoteFunctionCall<Diamond.Reservation> reservationCall =
            mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        when(reservationCall.send()).thenReturn(reservation);

        config.reconcilePendingReservations();

        verify(reservationPersistenceService).findPendingReservationKeys(any(), eq(10));
        verify(intentPersistenceService).findExecutedReservationRequestKeys(any(), eq(9));
        verify(diamond).getReservation(any(byte[].class));
        verifyNoInteractions(labMetadataService);
    }

    @Test
    void shouldSkipReservationProcessingWhenLocalWalletHasNoOnChainRole() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);
        when(institutionalWalletService.getInstitutionalWalletAddress())
            .thenReturn("0x00000000000000000000000000000000000000ee");

        String payerInstitution = "0x00000000000000000000000000000000000000cc";
        String providerInstitution = "0x00000000000000000000000000000000000000dd";
        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);

        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(19),
            payerInstitution,
            BigInteger.valueOf(3600),
            providerInstitution,
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            payerInstitution,
            providerInstitution,
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "45".repeat(32));

        @SuppressWarnings("unchecked")
        var ownerCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(ownerCall.send()).thenReturn(providerInstitution);
        when(diamond.ownerOf(any(BigInteger.class))).thenReturn(ownerCall);

        @SuppressWarnings("unchecked")
        var providerBackendCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(providerBackendCall.send()).thenReturn("0x0000000000000000000000000000000000000002");
        when(diamond.getAuthorizedBackend(eq(providerInstitution))).thenReturn(providerBackendCall);

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);
        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);

        Log eventLog = buildReservationRequestedLog(BigInteger.valueOf(19), "0x" + "bb".repeat(32), "0xunrelated");
        Event eventDefinition = getSupportedEvents().get("ReservationRequested");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verify(diamond, never()).getLab(any(BigInteger.class));
        verifyNoInteractions(labMetadataService, writableDiamond);
    }

    @Test
    void shouldAllowProviderBackendToAutoConfirmWhenProviderAutomationIsEnabled() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);

        String payerInstitution = "0x00000000000000000000000000000000000000cc";
        String providerInstitution = "0x00000000000000000000000000000000000000dd";
        String providerBackend = "0x00000000000000000000000000000000000000bb";
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(providerBackend);

        var diamond = mock(decentralabs.blockchain.contract.Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Reservation>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        var reservation = new decentralabs.blockchain.contract.Diamond.Reservation(
            BigInteger.valueOf(20),
            payerInstitution,
            BigInteger.valueOf(3600),
            providerInstitution,
            BigInteger.ZERO,
            BigInteger.valueOf(1000),
            BigInteger.valueOf(2000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            payerInstitution,
            providerInstitution,
            BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "56".repeat(32));

        @SuppressWarnings("unchecked")
        var labCall = (org.web3j.protocol.core.RemoteFunctionCall<decentralabs.blockchain.contract.Diamond.Lab>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        when(labCall.send()).thenReturn(new decentralabs.blockchain.contract.Diamond.Lab(
            BigInteger.valueOf(20),
            new decentralabs.blockchain.contract.Diamond.LabBase(
                "https://lab.example.edu/metadata.json",
                BigInteger.ZERO,
                "https://lab.example.edu/guacamole",
                "connection",
                BigInteger.ZERO,
                BigInteger.ZERO
            )
        ));
        when(diamond.getLab(eq(BigInteger.valueOf(20)))).thenReturn(labCall);

        @SuppressWarnings("unchecked")
        var ownerCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(ownerCall.send()).thenReturn(providerInstitution);
        when(diamond.ownerOf(any(BigInteger.class))).thenReturn(ownerCall);

        @SuppressWarnings("unchecked")
        var providerBackendCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(providerBackendCall.send()).thenReturn(providerBackend);
        when(diamond.getAuthorizedBackend(eq(providerInstitution))).thenReturn(providerBackendCall);

        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        var writableDiamond = mock(decentralabs.blockchain.contract.Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);
        @SuppressWarnings("unchecked")
        var confirmCall = (org.web3j.protocol.core.RemoteFunctionCall<org.web3j.protocol.core.methods.response.TransactionReceipt>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(confirmCall.send()).thenReturn(new org.web3j.protocol.core.methods.response.TransactionReceipt());
        when(writableDiamond.confirmInstitutionalReservationRequestWithPucHash(any(), any(), any())).thenReturn(confirmCall);

        LabMetadata metadata = new LabMetadata();
        metadata.setName("Provider Lab");
        when(labMetadataService.getLabMetadataForLab(eq(BigInteger.valueOf(20))))
            .thenReturn(metadata);
        doNothing().when(labMetadataService).validateAvailability(any(), any(), any(), anyInt());

        Log eventLog = buildReservationRequestedLog(BigInteger.valueOf(20), "0x" + "cc".repeat(32), "0xprovider-backend");
        Event eventDefinition = getSupportedEvents().get("ReservationRequested");

        ReflectionTestUtils.invokeMethod(config, "handleContractEvent", "ReservationRequested", eventDefinition, eventLog);

        verify(writableDiamond).confirmInstitutionalReservationRequestWithPucHash(
            eq(payerInstitution),
            any(byte[].class),
            eq("0x" + "56".repeat(32))
        );
    }

    @Test
    void providerConfirmsFmuReservationAtTheConcurrentCapacityBoundary() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);
        String payer = "0x00000000000000000000000000000000000000cc";
        String owner = "0x00000000000000000000000000000000000000dd";
        String backend = "0x00000000000000000000000000000000000000bb";
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(backend);
        when(stationCapacityService.requireCapacity()).thenReturn(3);

        Diamond diamond = mock(Diamond.class);
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);
        org.web3j.protocol.core.RemoteFunctionCall<Diamond.Reservation> reservationCall = mockRemoteCall();
        var reservation = new Diamond.Reservation(
            BigInteger.valueOf(20), payer, BigInteger.valueOf(3600), owner, BigInteger.ZERO,
            BigInteger.valueOf(1000), BigInteger.valueOf(2000), BigInteger.ZERO, BigInteger.ZERO,
            payer, owner, BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "56".repeat(32));

        org.web3j.protocol.core.RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteCall();
        when(labCall.send()).thenReturn(new Diamond.Lab(
            BigInteger.valueOf(20),
            new Diamond.LabBase("https://lab.example.edu/metadata.json", BigInteger.ZERO,
                "https://lab.example.edu/guacamole", "connection", BigInteger.ZERO, BigInteger.ONE)
        ));
        when(diamond.getLab(BigInteger.valueOf(20))).thenReturn(labCall);
        org.web3j.protocol.core.RemoteFunctionCall<String> ownerCall = mockRemoteCall();
        when(ownerCall.send()).thenReturn(owner);
        when(diamond.ownerOf(BigInteger.valueOf(20))).thenReturn(ownerCall);
        org.web3j.protocol.core.RemoteFunctionCall<String> backendCall = mockRemoteCall();
        when(backendCall.send()).thenReturn(backend);
        when(diamond.getAuthorizedBackend(owner)).thenReturn(backendCall);
        org.web3j.protocol.core.RemoteFunctionCall<BigInteger> overlappingCall = mockRemoteCall();
        when(overlappingCall.send()).thenReturn(BigInteger.TWO);
        when(diamond.getConcurrentReservationCount(
            eq(BigInteger.valueOf(20)), eq(BigInteger.valueOf(1000)), eq(BigInteger.valueOf(2000))
        )).thenReturn(overlappingCall);

        Diamond writable = mock(Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writable);
        org.web3j.protocol.core.RemoteFunctionCall<org.web3j.protocol.core.methods.response.TransactionReceipt> confirmation = mockRemoteCall();
        when(confirmation.send()).thenReturn(new org.web3j.protocol.core.methods.response.TransactionReceipt());
        when(writable.confirmInstitutionalReservationRequestWithPucHash(any(), any(), any())).thenReturn(confirmation);
        LabMetadata metadata = new LabMetadata();
        metadata.setName("Capacity-limited FMU");
        metadata.setMaxConcurrentUsers(3);
        when(labMetadataService.getLabMetadataForLab(BigInteger.valueOf(20))).thenReturn(metadata);

        ReflectionTestUtils.invokeMethod(
            config, "handleContractEvent", "ReservationRequested",
            getSupportedEvents().get("ReservationRequested"),
            buildReservationRequestedLog(BigInteger.valueOf(20), "0x" + "cc".repeat(32), "0xfmu-capacity")
        );

        verify(diamond).getConcurrentReservationCount(
            BigInteger.valueOf(20), BigInteger.valueOf(1000), BigInteger.valueOf(2000)
        );
        verify(labMetadataService).validateAvailability(metadata, java.time.Instant.ofEpochSecond(1000),
            java.time.Instant.ofEpochSecond(2000), 3);
        verify(writable).confirmInstitutionalReservationRequestWithPucHash(eq(payer), any(byte[].class), any());
        verify(writable, never()).denyReservationRequestWithReason(any(byte[].class), any(BigInteger.class));
    }

    @Test
    void providerPolicyViolationIsDeniedOnChainWithEligibilityReason() throws Exception {
        ReflectionTestUtils.setField(config, "eventListeningEnabled", true);
        ReflectionTestUtils.setField(config, "providerFeaturesEnabled", true);

        String payerInstitution = "0x00000000000000000000000000000000000000cc";
        String providerInstitution = "0x00000000000000000000000000000000000000dd";
        String providerBackend = "0x00000000000000000000000000000000000000bb";
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(providerBackend);

        Diamond diamond = mock(Diamond.class);
        @SuppressWarnings("unchecked")
        var reservationCall = (org.web3j.protocol.core.RemoteFunctionCall<Diamond.Reservation>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        var reservation = new Diamond.Reservation(
            BigInteger.valueOf(20), payerInstitution, BigInteger.valueOf(3600), providerInstitution,
            BigInteger.ZERO, BigInteger.valueOf(1000), BigInteger.valueOf(2000), BigInteger.ZERO,
            BigInteger.ZERO, payerInstitution, providerInstitution, BigInteger.ZERO
        );
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.getReservation(any(byte[].class))).thenReturn(reservationCall);
        stubReservationPucHash(diamond, "0x" + "56".repeat(32));

        @SuppressWarnings("unchecked")
        var labCall = (org.web3j.protocol.core.RemoteFunctionCall<Diamond.Lab>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        when(labCall.send()).thenReturn(new Diamond.Lab(
            BigInteger.valueOf(20),
            new Diamond.LabBase("https://lab.example.edu/metadata.json", BigInteger.ZERO,
                "https://lab.example.edu/guacamole", "connection", BigInteger.ZERO, BigInteger.ZERO)
        ));
        when(diamond.getLab(BigInteger.valueOf(20))).thenReturn(labCall);

        @SuppressWarnings("unchecked")
        var ownerCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        when(ownerCall.send()).thenReturn(providerInstitution);
        when(diamond.ownerOf(BigInteger.valueOf(20))).thenReturn(ownerCall);
        @SuppressWarnings("unchecked")
        var backendCall = (org.web3j.protocol.core.RemoteFunctionCall<String>) mock(
            org.web3j.protocol.core.RemoteFunctionCall.class
        );
        when(backendCall.send()).thenReturn(providerBackend);
        when(diamond.getAuthorizedBackend(providerInstitution)).thenReturn(backendCall);
        ReflectionTestUtils.setField(config, "cachedDiamond", diamond);

        Diamond writableDiamond = mock(Diamond.class);
        ReflectionTestUtils.setField(config, "writableDiamond", writableDiamond);
        @SuppressWarnings("unchecked")
        var denyCall = (org.web3j.protocol.core.RemoteFunctionCall<org.web3j.protocol.core.methods.response.TransactionReceipt>)
            mock(org.web3j.protocol.core.RemoteFunctionCall.class);
        when(denyCall.send()).thenReturn(new org.web3j.protocol.core.methods.response.TransactionReceipt());
        when(writableDiamond.denyReservationRequestWithReason(any(byte[].class), any(BigInteger.class)))
            .thenReturn(denyCall);

        LabMetadata metadata = new LabMetadata();
        metadata.setName("Provider Lab");
        when(labMetadataService.getLabMetadataForLab(BigInteger.valueOf(20))).thenReturn(metadata);
        org.mockito.Mockito.doThrow(new IllegalArgumentException("lab not available on requested window"))
            .when(labMetadataService).validateAvailability(any(), any(), any(), anyInt());

        String reservationKey = "0x" + "cc".repeat(32);
        ReflectionTestUtils.invokeMethod(
            config, "handleContractEvent", "ReservationRequested",
            getSupportedEvents().get("ReservationRequested"),
            buildReservationRequestedLog(BigInteger.valueOf(20), reservationKey, "0xpolicy-rejected")
        );

        verify(writableDiamond).denyReservationRequestWithReason(
            any(byte[].class), eq(BigInteger.valueOf(2))
        );
        verify(writableDiamond, never()).confirmInstitutionalReservationRequestWithPucHash(any(), any(), any());
        var processingStates = (java.util.Map<?, ?>) ReflectionTestUtils.getField(config, "reservationProcessingGuard");
        assertThat(processingStates.containsKey(reservationKey)).isTrue();
    }

    private Log buildReservationRequestedLog(BigInteger labId, String reservationKey, String transactionHash) {
        Event eventDefinition = getSupportedEvents().get("ReservationRequested");
        String signature = EventEncoder.encode(eventDefinition);
        String renterTopic = encodeAddressTopic("0x00000000000000000000000000000000000000cc");
        String labIdTopic = encodeUintTopic(labId);
        String reservationKeyTopic = Numeric.toHexStringNoPrefixZeroPadded(
            Numeric.toBigInt(reservationKey), 64
        );
        String data = "0x"
            + encodeUintData(BigInteger.valueOf(1000))
            + encodeUintData(BigInteger.valueOf(2000));

        Log eventLog = new Log();
        eventLog.setTopics(List.of(signature, renterTopic, labIdTopic, "0x" + reservationKeyTopic));
        eventLog.setData(data);
        eventLog.setTransactionHash(transactionHash);
        eventLog.setBlockNumber("0x500");
        return eventLog;
    }

    @SuppressWarnings("unchecked")
    private static <T> org.web3j.protocol.core.RemoteFunctionCall<T> mockRemoteCall() {
        return (org.web3j.protocol.core.RemoteFunctionCall<T>) mock(org.web3j.protocol.core.RemoteFunctionCall.class);
    }
}
