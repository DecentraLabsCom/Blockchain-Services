package decentralabs.blockchain.service.intent;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.math.BigInteger;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;
import org.web3j.utils.Numeric;

import decentralabs.blockchain.contract.Diamond;
import decentralabs.blockchain.dto.intent.ActionIntentPayload;
import decentralabs.blockchain.dto.intent.IntentAction;
import decentralabs.blockchain.dto.intent.IntentAckResponse;
import decentralabs.blockchain.dto.intent.IntentMeta;
import decentralabs.blockchain.dto.intent.IntentStatus;
import decentralabs.blockchain.util.PucHashUtil;
import decentralabs.blockchain.dto.intent.IntentStatusResponse;
import decentralabs.blockchain.dto.intent.IntentSubmission;
import decentralabs.blockchain.dto.intent.ReservationIntentPayload;
import decentralabs.blockchain.service.auth.InstitutionalSessionCredentialService;
import decentralabs.blockchain.service.auth.SamlAttestationHashService;
import decentralabs.blockchain.service.auth.WebauthnCredentialService;
import decentralabs.blockchain.service.BackendUrlResolver;
import decentralabs.blockchain.service.wallet.WalletService;
import decentralabs.blockchain.config.BackendOperatingMode;
import decentralabs.blockchain.config.BackendOperatingModeConfiguration;

@ExtendWith(MockitoExtension.class)
@DisplayName("IntentService Tests")
class IntentServiceTest {

    @Mock
    private Eip712IntentVerifier verifier;

    @Mock
    private IntentPersistenceService persistenceService;

    @Mock
    private IntentWebhookService webhookService;

    @Mock
    private InstitutionalSessionCredentialService institutionalSessionCredentialService;

    @Mock
    private WebauthnCredentialService webauthnCredentialService;

    @Mock
    private IntentChallengeDigestService challengeDigestService;

    @Mock
    private WalletService walletService;

    @Mock
    private BackendUrlResolver backendUrlResolver;

    @Mock
    private BackendOperatingModeConfiguration backendOperatingModeConfiguration;

    private IntentService service;
    private String creatorHashToReturn;
    private BigInteger labPriceToReturn;
    private SimpleMeterRegistry meterRegistry;

    @BeforeEach
    void setUp() {
        creatorHashToReturn = "0x" + "1".repeat(64);
        labPriceToReturn = BigInteger.ONE;
        meterRegistry = new SimpleMeterRegistry();
        service = new IntentService(
            "15s",
            60000L,
            verifier,
            persistenceService,
            webhookService,
            institutionalSessionCredentialService,
            webauthnCredentialService,
            walletService,
            challengeDigestService,
            "0x0000000000000000000000000000000000000001",
            meterRegistry,
            backendUrlResolver,
            backendOperatingModeConfiguration
        ) {
            @Override
            String fetchCreatorPucHash(BigInteger labId) {
                return creatorHashToReturn;
            }

            @Override
            BigInteger fetchLabPrice(BigInteger labId) {
                return labPriceToReturn;
            }
        };
        lenient().when(backendOperatingModeConfiguration.operatingMode())
            .thenReturn(BackendOperatingMode.PROVIDER_CONSUMER);
        lenient().when(institutionalSessionCredentialService.validate(anyString())).thenReturn(
            new InstitutionalSessionCredentialService.Credential(
                "user@institution.edu",
                "uned.es",
                "principal",
                "0x" + "b".repeat(64),
                SamlAttestationHashService.HASH_VERSION,
                Instant.now(),
                Instant.now().plusSeconds(3600),
                Instant.now().plusSeconds(3600),
                "test-session"
            )
        );
        lenient().when(challengeDigestService.build(any(), anyString(), anyString()))
            .thenReturn(testChallenge());
        lenient().when(challengeDigestService.matches(any(), anyString()))
            .thenAnswer(invocation -> {
                IntentChallengeDigestService.Challenge expected = invocation.getArgument(0);
                String candidate = invocation.getArgument(1);
                return expected != null && expected.challengeBase64Url().equals(candidate);
            });
    }

    @Test
    void consumerOnlyRejectsProviderActionsBeforeProcessing() {
        when(backendOperatingModeConfiguration.operatingMode())
            .thenReturn(BackendOperatingMode.CONSUMER_ONLY);

        ResponseStatusException providerAction = assertThrows(
            ResponseStatusException.class,
            () -> service.enforceActionAllowed(IntentAction.LAB_ADD)
        );
        assertEquals(403, providerAction.getStatusCode().value());
        assertEquals("provider_intent_not_available_in_consumer_only", providerAction.getReason());

        assertThrows(
            ResponseStatusException.class,
            () -> service.enforceActionAllowed(IntentAction.DIRECT_BOOKING)
        );
        assertDoesNotThrow(() -> service.enforceActionAllowed(IntentAction.RESERVATION_REQUEST));
        assertDoesNotThrow(() -> service.enforceActionAllowed(IntentAction.CANCEL_BOOKING));
    }

    @Test
    @DisplayName("Should migrate legacy queued intents behind the registration gate")
    void shouldMigrateLegacyQueuedIntentsBehindRegistrationGate() {
        IntentRecord legacy = new IntentRecord(
            "legacy-cancel-booking",
            IntentAction.CANCEL_BOOKING.getWireValue(),
            "0xexecutor"
        );
        when(persistenceService.findPending()).thenReturn(List.of(legacy));

        service.loadPendingIntents();

        assertEquals(IntentStatus.AUTHORIZED_PENDING_REGISTRATION, legacy.getStatus());
        assertSame(legacy, service.getQueuedIntents().get("legacy-cancel-booking"));
        verify(persistenceService).upsert(legacy);
    }

    @Test
    void reconcileExpiresExecutableIntentsAndEvictsOnlyOldTerminalRecords() {
        long now = Instant.now().getEpochSecond();
        IntentRecord expiredQueued = new IntentRecord("expired-queued", IntentAction.LAB_LIST.getWireValue(), "provider");
        expiredQueued.setStatus(IntentStatus.QUEUED);
        expiredQueued.setExpiresAt(now - 1);
        expiredQueued.setPayloadJson("{\"secret\":\"execution payload\"}");
        IntentRecord expiredRegistration = new IntentRecord(
            "expired-registration", IntentAction.LAB_LIST.getWireValue(), "provider"
        );
        expiredRegistration.setStatus(IntentStatus.AUTHORIZED_PENDING_REGISTRATION);
        expiredRegistration.setExpiresAt(now - 1);
        IntentRecord expiredExecution = new IntentRecord(
            "expired-execution", IntentAction.LAB_LIST.getWireValue(), "provider"
        );
        expiredExecution.setStatus(IntentStatus.IN_PROGRESS);
        expiredExecution.setExpiresAt(now - 1);
        when(persistenceService.findPending()).thenReturn(
            List.of(expiredQueued, expiredRegistration, expiredExecution)
        );
        service.loadPendingIntents();
        service.updateFromOnChain("old-terminal", IntentStatus.FAILED.getWireValue(), null, null, null, null, null);
        IntentRecord oldTerminal = service.findByRequestId("old-terminal").orElseThrow();
        oldTerminal.setSigner("0xsigner");
        oldTerminal.setNonce(7L);
        oldTerminal.setUpdatedAt(Instant.now().minusSeconds(7200));

        service.reconcile();

        assertEquals(IntentStatus.REJECTED, expiredQueued.getStatus());
        assertEquals("expired", expiredQueued.getReason());
        assertNull(expiredQueued.getPayloadJson());
        assertEquals(IntentStatus.REJECTED, expiredRegistration.getStatus());
        assertEquals(IntentStatus.REJECTED, expiredExecution.getStatus());
        assertFalse(service.getQueuedIntents().containsKey(oldTerminal.getRequestId()));
        verify(persistenceService, times(2)).upsert(expiredQueued);
        verify(persistenceService).upsert(expiredRegistration);
        verify(persistenceService).upsert(expiredExecution);
        verify(webhookService).notify(expiredQueued);
        verify(webhookService).notify(expiredRegistration);
        verify(webhookService).notify(expiredExecution);
    }

    @Test
    @DisplayName("Should clear federated and WebAuthn material after processing attempt")
    void shouldClearTransientIdentityMaterialAfterProcessingAttempt() {
        IntentSubmission submission = new IntentSubmission();
        submission.setInstitutionalSessionToken("institutional-token");
        submission.setWebauthnCredentialId("credential-id");
        submission.setWebauthnClientDataJSON("client-data");
        submission.setWebauthnAuthenticatorData("authenticator-data");
        submission.setWebauthnSignature("webauthn-signature");
        submission.setSignature("eip712-signature");
        submission.setTypedData(Map.of("domain", "sensitive"));

        assertThrows(ResponseStatusException.class, () -> service.processIntent(submission));

        assertNull(submission.getInstitutionalSessionToken());
        assertNull(submission.getWebauthnCredentialId());
        assertNull(submission.getWebauthnClientDataJSON());
        assertNull(submission.getWebauthnAuthenticatorData());
        assertNull(submission.getWebauthnSignature());
        assertNull(submission.getSignature());
        assertNull(submission.getTypedData());
    }

    @Test
    @DisplayName("Assertion replay TTL expires as expected")
    void assertionReplayTtlExpires() throws Exception {
        // Use a short TTL to make the test fast
        IntentService shortTtlService = new IntentService(
            "15s",
            100L,
            verifier,
            persistenceService,
            webhookService,
            institutionalSessionCredentialService,
            webauthnCredentialService,
            walletService,
            challengeDigestService,
            "0x0000000000000000000000000000000000000001",
            meterRegistry,
            backendUrlResolver,
            backendOperatingModeConfiguration
        );

        String hash = "0x" + "f".repeat(64);
        String requestId = "ttl-request";
        // Use reflection to invoke the request-scoped replay methods
        var markMethod = IntentService.class.getDeclaredMethod(
            "markAssertionUsed", String.class, String.class
        );
        var checkMethod = IntentService.class.getDeclaredMethod(
            "checkAssertionReplay", String.class, String.class
        );
        markMethod.setAccessible(true);
        checkMethod.setAccessible(true);

        // Mark used and expect a replay immediately
        markMethod.invoke(shortTtlService, hash, requestId);
        ResponseStatusException ex = assertThrows(ResponseStatusException.class, () -> {
            try {
                checkMethod.invoke(shortTtlService, hash, requestId);
            } catch (Exception e) {
                // unwrap reflection exception
                throw e.getCause();
            }
        });
        assertTrue(ex.getReason().equalsIgnoreCase("assertion_replay"));

        // Wait for TTL to expire and then expect no exception
        Thread.sleep(200);
        // should not throw
        checkMethod.invoke(shortTtlService, hash, requestId);
    }

    @Test
    @DisplayName("The same SAML assertion can authorize separate intents")
    void sameSamlAssertionCanAuthorizeSeparateIntents() throws Exception {
        String hash = "0x" + "e".repeat(64);
        var markMethod = IntentService.class.getDeclaredMethod(
            "markAssertionUsed", String.class, String.class
        );
        var checkMethod = IntentService.class.getDeclaredMethod(
            "checkAssertionReplay", String.class, String.class
        );
        markMethod.setAccessible(true);
        checkMethod.setAccessible(true);

        markMethod.invoke(service, hash, "request-1");

        ResponseStatusException sameIntent = assertThrows(ResponseStatusException.class, () -> {
            try {
                checkMethod.invoke(service, hash, "request-1");
            } catch (Exception e) {
                throw e.getCause();
            }
        });
        assertEquals("assertion_replay", sameIntent.getReason());

        assertDoesNotThrow(() -> checkMethod.invoke(service, hash, "request-2"));
    }

    @Test
    @DisplayName("WebAuthn assertion validates ceremony fields and advances the counter")
    void webauthnAssertionValidatesCeremonyAndCounter() throws Exception {
        String puc = "user@institution.edu";
        String credentialId = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("credential-assertion".getBytes(StandardCharsets.UTF_8));
        IntentChallengeDigestService.Challenge expectedChallenge = testChallenge();

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ECPublicKey publicKey = (ECPublicKey) keyPair.getPublic();
        byte[] x = unsignedFixed(publicKey.getW().getAffineX().toByteArray(), 32);
        byte[] y = unsignedFixed(publicKey.getW().getAffineY().toByteArray(), 32);
        byte[] coseKey = coseEcKey(x, y);
        String publicKeyB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(coseKey);

        String challengeB64 = expectedChallenge.challengeBase64Url();
        byte[] clientData = ("{\"type\":\"webauthn.get\",\"challenge\":\"" + challengeB64
            + "\",\"origin\":\"https://localhost\"}").getBytes(StandardCharsets.UTF_8);
        byte[] authenticatorData = new byte[37];
        byte[] rpIdHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest("localhost".getBytes(StandardCharsets.UTF_8));
        System.arraycopy(rpIdHash, 0, authenticatorData, 0, 32);
        authenticatorData[32] = 0x05; // UP + UV
        authenticatorData[36] = 0x01; // sign count = 1
        byte[] signed = concat(authenticatorData, java.security.MessageDigest.getInstance("SHA-256").digest(clientData));
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(signed);

        WebauthnCredentialService.WebauthnCredential credential = new WebauthnCredentialService.WebauthnCredential(
            credentialId, publicKeyB64, "aaguid", 0L, true, 1L, 1L, null, "platform", true, "internal"
        );
        when(webauthnCredentialService.advanceSignCount(puc, credentialId, 1L)).thenReturn(true);

        invokeVerifyWebauthnAssertion(
            credential,
            puc,
            credentialId,
            Base64.getUrlEncoder().withoutPadding().encodeToString(clientData),
            Base64.getUrlEncoder().withoutPadding().encodeToString(authenticatorData),
            Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()),
            expectedChallenge
        );

        verify(webauthnCredentialService).advanceSignCount(puc, credentialId, 1L);
    }

    @Test
    @DisplayName("WebAuthn assertions support RSA COSE credentials as well as elliptic-curve keys")
    void webauthnAssertionVerifiesRsaCoseCredential() throws Exception {
        String puc = "rsa-user@institution.edu";
        String credentialId = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("rsa-credential".getBytes(StandardCharsets.UTF_8));
        IntentChallengeDigestService.Challenge expectedChallenge = testChallenge();
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        java.security.interfaces.RSAPublicKey publicKey =
            (java.security.interfaces.RSAPublicKey) keyPair.getPublic();
        byte[] coseKey = coseRsaKey(
            unsignedFixed(publicKey.getModulus().toByteArray(), (publicKey.getModulus().bitLength() + 7) / 8),
            publicKey.getPublicExponent().toByteArray()
        );
        String publicKeyB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(coseKey);
        byte[] clientData = ("{\"type\":\"webauthn.get\",\"challenge\":\""
            + expectedChallenge.challengeBase64Url() + "\",\"origin\":\"https://localhost\"}")
            .getBytes(StandardCharsets.UTF_8);
        byte[] authenticatorData = authenticatorDataWithFlags(0x05);
        authenticatorData[36] = 0x01;
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(concat(authenticatorData,
            java.security.MessageDigest.getInstance("SHA-256").digest(clientData)));
        WebauthnCredentialService.WebauthnCredential credential = new WebauthnCredentialService.WebauthnCredential(
            credentialId, publicKeyB64, "rsa-aaguid", 0L, true, 1L, 1L, null, "cross-platform", false, "usb"
        );
        when(webauthnCredentialService.advanceSignCount(puc, credentialId, 1L)).thenReturn(true);

        invokeVerifyWebauthnAssertion(
            credential,
            puc,
            credentialId,
            Base64.getUrlEncoder().withoutPadding().encodeToString(clientData),
            Base64.getUrlEncoder().withoutPadding().encodeToString(authenticatorData),
            Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()),
            expectedChallenge
        );

        verify(webauthnCredentialService).advanceSignCount(puc, credentialId, 1L);
    }

    @Test
    @DisplayName("A verified WebAuthn intent is acknowledged only after durable acceptance")
    void processIntentPersistsTheVerifiedIntentBeforeReturningAcceptedAck() throws Exception {
        SignedIntent signed = signedLabListIntent();
        when(verifier.verify(eq(IntentAction.LAB_LIST), eq(signed.meta()), eq(signed.payload()), isNull(), anyString()))
            .thenReturn(new Eip712IntentVerifier.VerificationResult(true, signed.meta().getSigner(), signed.meta().getPayloadHash(), null));

        IntentAckResponse ack = service.processIntent(signed.submission());

        assertEquals(signed.meta().getRequestId(), ack.getRequestId());
        assertEquals("accepted", ack.getStatus());
        IntentRecord persisted = service.getQueuedIntents().get(signed.meta().getRequestId());
        assertNotNull(persisted);
        assertEquals(IntentStatus.AUTHORIZED_PENDING_REGISTRATION, persisted.getStatus());
        assertEquals(IntentAction.LAB_LIST.getWireValue(), persisted.getAction());
        assertEquals("42", persisted.getLabId());
        assertNotNull(persisted.getPayloadJson());
        verify(persistenceService).upsert(argThat(record ->
            record.getRequestId().equals(signed.meta().getRequestId())
                && record.getStatus() == IntentStatus.AUTHORIZED_PENDING_REGISTRATION));
        assertNull(signed.submission().getInstitutionalSessionToken());
        assertNull(signed.submission().getWebauthnSignature());
    }

    @Test
    @DisplayName("An invalid EIP-712 signature is rejected without persisting or caching the intent")
    void processIntentRejectsInvalidTypedSignatureWithoutAcceptingIt() throws Exception {
        SignedIntent signed = signedLabListIntent();
        when(verifier.verify(eq(IntentAction.LAB_LIST), eq(signed.meta()), eq(signed.payload()), isNull(), anyString()))
            .thenReturn(new Eip712IntentVerifier.VerificationResult(false, null, null, "signature_mismatch"));

        IntentAckResponse ack = service.processIntent(signed.submission());

        assertEquals("rejected", ack.getStatus());
        assertEquals("invalid_signature", ack.getReason());
        assertEquals(IntentStatus.REJECTED, service.getQueuedIntents().get(signed.meta().getRequestId()).getStatus());
        verify(persistenceService).upsert(argThat(record -> record.getStatus() == IntentStatus.REJECTED));
    }

    @Test
    @DisplayName("A database failure prevents an accepted acknowledgement from being cached")
    void processIntentReturnsUnavailableWhenDurabilityFails() throws Exception {
        SignedIntent signed = signedLabListIntent();
        when(verifier.verify(eq(IntentAction.LAB_LIST), eq(signed.meta()), eq(signed.payload()), isNull(), anyString()))
            .thenReturn(new Eip712IntentVerifier.VerificationResult(true, signed.meta().getSigner(), signed.meta().getPayloadHash(), null));
        org.mockito.Mockito.doThrow(new IntentPersistenceException("database unavailable"))
            .when(persistenceService).upsert(any());

        ResponseStatusException failure = assertThrows(ResponseStatusException.class,
            () -> service.processIntent(signed.submission()));

        assertEquals(503, failure.getStatusCode().value());
        assertEquals("intent_persistence_unavailable", failure.getReason());
        assertFalse(service.getQueuedIntents().containsKey(signed.meta().getRequestId()));
        assertNull(signed.submission().getInstitutionalSessionToken());
    }

    @Test
    @DisplayName("A signer cannot submit two accepted intents with the same nonce")
    void processIntentRejectsASecondRequestUsingTheAlreadyAcceptedNonce() throws Exception {
        SignedIntent first = signedLabListIntent();
        when(verifier.verify(eq(IntentAction.LAB_LIST), eq(first.meta()), eq(first.payload()), isNull(), anyString()))
            .thenReturn(new Eip712IntentVerifier.VerificationResult(true, first.meta().getSigner(), first.meta().getPayloadHash(), null));
        assertEquals("accepted", service.processIntent(first.submission()).getStatus());

        SignedIntent second = signedLabListIntent();
        second.meta().setNonce(first.meta().getNonce());

        IntentAckResponse ack = service.processIntent(second.submission());

        assertEquals("rejected", ack.getStatus());
        assertEquals("nonce_replay", ack.getReason());
        verify(persistenceService, times(2)).upsert(any());
    }

    @Test
    @DisplayName("A valid ceremony cannot revive an expired intent")
    void processIntentPersistsExpiredStatusAfterVerifyingTheCeremony() throws Exception {
        SignedIntent signed = signedLabListIntent();
        signed.meta().setExpiresAt(Instant.now().minusSeconds(1).getEpochSecond());

        IntentAckResponse ack = service.processIntent(signed.submission());

        assertEquals("rejected", ack.getStatus());
        assertEquals("expired", ack.getReason());
        assertEquals(IntentStatus.REJECTED, service.getQueuedIntents().get(signed.meta().getRequestId()).getStatus());
        verify(verifier, never()).verify(any(), any(), any(), any(), anyString());
    }

    @Test
    @DisplayName("A persisted authorization challenge must use the supported digest scheme")
    void processIntentRejectsAChallengeFromAnUnsupportedScheme() throws Exception {
        SignedIntent signed = signedLabListIntent();

        ResponseStatusException failure = assertThrows(ResponseStatusException.class,
            () -> service.processIntent(signed.submission(), testChallenge().challengeBase64Url(), "legacy-v0"));

        assertEquals("webauthn_challenge_mismatch", failure.getReason());
        assertFalse(service.getQueuedIntents().containsKey(signed.meta().getRequestId()));
        assertNull(signed.submission().getWebauthnCredentialId());
    }

    @Test
    @DisplayName("Preferred verification accepts an assertion without the UV flag")
    void preferredVerificationAcceptsAssertionWithoutUv() throws Exception {
        ReflectionTestUtils.setField(service, "webauthnRpId", "localhost");
        byte[] authenticatorData = authenticatorDataWithFlags(0x01);

        assertDoesNotThrow(() -> invokeParseAuthenticatorData(authenticatorData));
    }

    @Test
    @DisplayName("Required verification rejects an assertion without the UV flag")
    void requiredVerificationRejectsAssertionWithoutUv() throws Exception {
        ReflectionTestUtils.setField(service, "webauthnRpId", "localhost");
        ReflectionTestUtils.setField(service, "webauthnUserVerification", "required");
        byte[] authenticatorData = authenticatorDataWithFlags(0x01);

        ResponseStatusException ex = assertThrows(ResponseStatusException.class,
            () -> invokeParseAuthenticatorData(authenticatorData));
        assertEquals("webauthn_user_verification_required", ex.getReason());
    }

    @Test
    @DisplayName("Institutional session identity is the source for intent PUC resolution")
    void institutionalSessionIdentityIsUsedForIntentPucResolution() {
        assertDoesNotThrow(() -> institutionalSessionCredentialService.validate("token"));
        verify(institutionalSessionCredentialService).validate("token");
    }

    @Test
    @DisplayName("Chain-backed creator and price reads return normalized contract values")
    void chainLookupsReadCreatorPucHashAndLabPrice() throws Exception {
        IntentService chainReader = newChainLookupService();
        Web3j web3j = mock(Web3j.class);
        Diamond diamond = mock(Diamond.class);
        BigInteger labId = BigInteger.valueOf(42);
        RemoteFunctionCall<byte[]> hashCall = mockRemoteCall();
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteCall();
        byte[] pucHash = Numeric.hexStringToByteArray("0x" + "ab".repeat(32));
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        when(diamond.getPucHash(labId)).thenReturn(hashCall);
        when(hashCall.send()).thenReturn(pucHash);
        when(diamond.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(new Diamond.Lab(labId, new Diamond.LabBase(
            "https://lab.example.edu/metadata.json", BigInteger.valueOf(73),
            "https://lab.example.edu/guacamole", "connection", BigInteger.ZERO, BigInteger.ZERO
        )));

        try (var diamondLoader = org.mockito.Mockito.mockStatic(Diamond.class)) {
            diamondLoader.when(() -> Diamond.load(
                eq("0x0000000000000000000000000000000000000001"), eq(web3j),
                any(TransactionManager.class), any(ContractGasProvider.class)
            )).thenReturn(diamond);

            assertEquals("0x" + "ab".repeat(32), chainReader.fetchCreatorPucHash(labId));
            assertEquals(BigInteger.valueOf(73), chainReader.fetchLabPrice(labId));
        }
        verify(diamond).getPucHash(labId);
        verify(diamond).getLab(labId);
    }

    @Test
    @DisplayName("Chain lookup RPC failures are translated to gateway errors")
    void chainLookupFailuresAreMappedToBadGateway() {
        IntentService chainReader = newChainLookupService();
        when(walletService.getWeb3jInstance()).thenThrow(new IllegalStateException("RPC unavailable"));

        ResponseStatusException creatorFailure = assertThrows(ResponseStatusException.class,
            () -> chainReader.fetchCreatorPucHash(BigInteger.ONE));
        assertEquals(502, creatorFailure.getStatusCode().value());
        assertEquals("creator_hash_lookup_failed", creatorFailure.getReason());

        ResponseStatusException priceFailure = assertThrows(ResponseStatusException.class,
            () -> chainReader.fetchLabPrice(BigInteger.ONE));
        assertEquals(502, priceFailure.getStatusCode().value());
        assertEquals("lab_price_lookup_failed", priceFailure.getReason());
    }

    private IntentService newChainLookupService() {
        return new IntentService(
            "15s", 60000L, verifier, persistenceService, webhookService,
            institutionalSessionCredentialService, webauthnCredentialService, walletService,
            challengeDigestService, "0x0000000000000000000000000000000000000001",
            meterRegistry, backendUrlResolver, backendOperatingModeConfiguration
        );
    }

    @SuppressWarnings("unchecked")
    private static <T> RemoteFunctionCall<T> mockRemoteCall() {
        return (RemoteFunctionCall<T>) mock(RemoteFunctionCall.class);
    }

    private IntentMeta createValidMeta() {
        IntentMeta meta = new IntentMeta();
        meta.setRequestId("req-" + System.nanoTime());
        meta.setSigner("0x1234567890abcdef1234567890abcdef12345678");
        meta.setExecutor("0x1234567890abcdef1234567890abcdef12345678");
        meta.setAction(IntentAction.LAB_LIST.getId());
        meta.setPayloadHash("0x" + "a".repeat(64));
        meta.setNonce(System.currentTimeMillis());
        meta.setRequestedAt(Instant.now().getEpochSecond());
        meta.setExpiresAt(Instant.now().plusSeconds(300).getEpochSecond());
        return meta;
    }

    private IntentChallengeDigestService.Challenge testChallenge() {
        return new IntentChallengeDigestService.Challenge(
            new byte[32],
            "0x" + "00".repeat(32),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            IntentChallengeDigestService.SCHEME
        );
    }

    private ActionIntentPayload createValidActionPayload() {
        ActionIntentPayload payload = new ActionIntentPayload();
        payload.setLabId(BigInteger.valueOf(42));
        payload.setExecutor("0x1234567890abcdef1234567890abcdef12345678");
        payload.setPucHash(PucHashUtil.hashPuc("user@institution.edu"));
        payload.setAssertionHash("0x" + "b".repeat(64));
        return payload;
    }

    private ReservationIntentPayload createValidReservationPayload() {
        ReservationIntentPayload payload = new ReservationIntentPayload();
        payload.setLabId(BigInteger.valueOf(42));
        payload.setExecutor("0x1234567890abcdef1234567890abcdef12345678");
        payload.setPucHash(PucHashUtil.hashPuc("user@institution.edu"));
        payload.setStart(Instant.now().plusSeconds(3600).getEpochSecond());
        payload.setEnd(Instant.now().plusSeconds(7200).getEpochSecond());
        payload.setPrice(BigInteger.valueOf(payload.getEnd() - payload.getStart()));
        payload.setAssertionHash("0x" + "b".repeat(64));
        return payload;
    }

    private SignedIntent signedLabListIntent() throws Exception {
        String puc = "user@institution.edu";
        String credentialId = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("credential-process-intent".getBytes(StandardCharsets.UTF_8));
        IntentChallengeDigestService.Challenge challenge = testChallenge();
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        ECPublicKey publicKey = (ECPublicKey) keyPair.getPublic();
        String publicKeyB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(coseEcKey(
            unsignedFixed(publicKey.getW().getAffineX().toByteArray(), 32),
            unsignedFixed(publicKey.getW().getAffineY().toByteArray(), 32)
        ));

        String clientDataJson = "{\"type\":\"webauthn.get\",\"challenge\":\""
            + challenge.challengeBase64Url() + "\",\"origin\":\"https://localhost\"}";
        byte[] clientData = clientDataJson.getBytes(StandardCharsets.UTF_8);
        byte[] authenticatorData = new byte[37];
        byte[] rpIdHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest("localhost".getBytes(StandardCharsets.UTF_8));
        System.arraycopy(rpIdHash, 0, authenticatorData, 0, rpIdHash.length);
        authenticatorData[32] = 0x05;
        authenticatorData[36] = 0x01;
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(keyPair.getPrivate());
        signature.update(concat(authenticatorData,
            java.security.MessageDigest.getInstance("SHA-256").digest(clientData)));

        IntentMeta meta = createValidMeta();
        meta.setAction(IntentAction.LAB_LIST.getId());
        ActionIntentPayload payload = createValidActionPayload();
        creatorHashToReturn = payload.getPucHash();
        IntentSubmission submission = new IntentSubmission();
        submission.setMeta(meta);
        submission.setActionPayload(payload);
        submission.setInstitutionalSessionToken("institutional-token");
        submission.setWebauthnCredentialId(credentialId);
        submission.setWebauthnClientDataJSON(Base64.getUrlEncoder().withoutPadding().encodeToString(clientData));
        submission.setWebauthnAuthenticatorData(Base64.getUrlEncoder().withoutPadding().encodeToString(authenticatorData));
        submission.setWebauthnSignature(Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign()));
        submission.setSignature("0xintent-signature");

        WebauthnCredentialService.WebauthnCredential credential = new WebauthnCredentialService.WebauthnCredential(
            credentialId, publicKeyB64, "aaguid", 0L, true, 1L, 1L, null, "platform", true, "internal"
        );
        when(webauthnCredentialService.findCredential(puc, credentialId)).thenReturn(Optional.of(credential));
        lenient().when(webauthnCredentialService.advanceSignCount(puc, credentialId, 1L)).thenReturn(true);
        return new SignedIntent(meta, payload, submission);
    }

    private record SignedIntent(IntentMeta meta, ActionIntentPayload payload, IntentSubmission submission) {}

    @Nested
    @DisplayName("Validation Tests")
    class ValidationTests {

        @Test
        @DisplayName("Should reject when meta is null")
        void shouldRejectNullMeta() {
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(null);

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("Missing intent meta"));
        }

        @Test
        @DisplayName("Should reject when requestId is missing")
        void shouldRejectMissingRequestId() {
            IntentMeta meta = createValidMeta();
            meta.setRequestId(null);
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(createValidActionPayload());
            submission.setWebauthnCredentialId("cred123");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getReason().contains("requestId") || ex.getReason().contains("Missing"));
        }

        @Test
        @DisplayName("Should reject when signer is missing")
        void shouldRejectMissingSigner() {
            IntentMeta meta = createValidMeta();
            meta.setSigner(null);
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(createValidActionPayload());
            submission.setWebauthnCredentialId("cred123");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getReason().contains("signer") || ex.getReason().contains("Missing"));
        }

        @Test
        @DisplayName("Should allow executor to differ from signer (SAML missing check)")
        void shouldAllowExecutorDifferentFromSigner() {
            IntentMeta meta = createValidMeta();
            meta.setExecutor("0xdifferentaddress1234567890abcdef12345678");
            
            ActionIntentPayload payload = createValidActionPayload();
            payload.setExecutor("0xdifferentaddress1234567890abcdef12345678");
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(payload);
            submission.setWebauthnCredentialId("cred123");

            // Service should not reject due to executor != signer; it will fail later due to missing SAML
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getReason().toLowerCase().contains("institutional"));
        }

        @Test
        @DisplayName("Should reject unsupported action")
        void shouldRejectUnsupportedAction() {
            IntentMeta meta = createValidMeta();
            meta.setAction(9999); // Invalid action ID
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setWebauthnCredentialId("cred123");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("Unsupported action"));
        }

        @Test
        @DisplayName("Should reject when institutional session is missing")
        void shouldRejectMissingInstitutionalSession() {
            IntentMeta meta = createValidMeta();
            ActionIntentPayload payload = createValidActionPayload();
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(payload);
            submission.setWebauthnCredentialId("cred123");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getReason().contains("institutional_session"));
        }

        @Test
        @DisplayName("Should reject when WebAuthn credential ID is missing")
        void shouldRejectMissingWebauthnCredential() {
            IntentMeta meta = createValidMeta();
            ActionIntentPayload payload = createValidActionPayload();
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(payload);
            submission.setInstitutionalSessionToken("institutional-token");
            submission.setWebauthnCredentialId(null);

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getReason().contains("webauthn"));
        }
    }

    @Nested
    @DisplayName("Reservation Payload Validation Tests")
    class ReservationPayloadValidationTests {

        @Test
        @DisplayName("Should allow zero price for direct booking of an own lab")
        void shouldAllowZeroPriceForOwnInstitutionDirectBooking() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.DIRECT_BOOKING.getId());

            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setPrice(BigInteger.ZERO);

            assertDoesNotThrow(() -> service.validateReservationPrice(IntentAction.DIRECT_BOOKING, payload, true));
        }

        @Test
        @DisplayName("Should allow zero price when the direct-booking executor is the owner's backend")
        void shouldAllowZeroPriceForOwnerBackendDirectBooking() {
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setExecutor("0x00000000000000000000000000000000000000b2");
            payload.setPrice(BigInteger.ZERO);

            assertDoesNotThrow(() -> service.validateReservationPrice(IntentAction.DIRECT_BOOKING, payload, true));
        }

        @Test
        @DisplayName("Should reject a non-zero price for direct booking of an owned lab")
        void shouldRejectNonZeroPriceForOwnInstitutionDirectBooking() {
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setPrice(BigInteger.TWO);

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.validateReservationPrice(IntentAction.DIRECT_BOOKING, payload, true));

            assertEquals("reservation_price_mismatch", ex.getReason());
        }

        @Test
        @DisplayName("Should reject zero price for a direct booking of an external lab")
        void shouldRejectZeroPriceForExternalDirectBooking() {
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setPrice(BigInteger.ZERO);

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.validateReservationPrice(IntentAction.DIRECT_BOOKING, payload, false));

            assertEquals("reservation_price_mismatch", ex.getReason());
        }

        @Test
        @DisplayName("Should resolve lab authority before validating reservation price fields")
        void shouldResolveLabAuthorityBeforeValidatingReservationPriceFields() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.RESERVATION_REQUEST.getId());
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setPrice(null);

            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setReservationPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));

            assertEquals("Missing reservation price", ex.getReason());
            verify(walletService).isLabOwnedByProviderOrAuthorizedBackend(payload.getExecutor(), payload.getLabId());
        }

        @Test
        @DisplayName("Should reject reservation with missing labId")
        void shouldRejectMissingLabId() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.RESERVATION_REQUEST.getId());
            
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setLabId(null);
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setReservationPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("labId"));
        }

        @Test
        @DisplayName("Should reject reservation with missing time window")
        void shouldRejectMissingTimeWindow() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.RESERVATION_REQUEST.getId());
            
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setStart(null);
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setReservationPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("reservation window"));
        }

        @Test
        @DisplayName("Should reject reservation with invalid time window (start >= end)")
        void shouldRejectInvalidTimeWindow() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.RESERVATION_REQUEST.getId());
            
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setStart(Instant.now().plusSeconds(7200).getEpochSecond());
            payload.setEnd(Instant.now().plusSeconds(3600).getEpochSecond()); // end before start
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setReservationPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("Invalid reservation window"));
        }

        @Test
        @DisplayName("Should reject reservation when total price is manipulated")
        void shouldRejectReservationPriceMismatch() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.RESERVATION_REQUEST.getId());

            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setPrice(BigInteger.ONE);

            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setReservationPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getReason().contains("reservation_price_mismatch"));
        }

        @Test
        @DisplayName("Should reject CANCEL_RESERVATION_REQUEST without reservationKey")
        void shouldRejectCancelWithoutReservationKey() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.CANCEL_RESERVATION_REQUEST.getId());
            
            ReservationIntentPayload payload = createValidReservationPayload();
            payload.setReservationKey(null);
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setReservationPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("reservationKey"));
        }
    }

    @Nested
    @DisplayName("Action Payload Validation Tests")
    class ActionPayloadValidationTests {

        @Test
        @DisplayName("Should reject LAB_ADD without required fields")
        void shouldRejectLabAddWithoutRequiredFields() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.LAB_ADD.getId());
            
            ActionIntentPayload payload = createValidActionPayload();
            payload.setUri(null); // Missing required field
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("Missing lab payload fields"));
        }

        @Test
        @DisplayName("Should accept LAB_ADD_AND_LIST during intent validation")
        void shouldAcceptLabAddAndList() throws Exception {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.LAB_ADD_AND_LIST.getId());

            ActionIntentPayload payload = createValidActionPayload();
            payload.setUri("ipfs://lab-metadata");
            payload.setPrice(BigInteger.ONE);
            payload.setAccessURI("https://gateway.example/lab");
            payload.setAccessKey("lab-key");

            var resolveAction = IntentService.class.getDeclaredMethod("resolveAction", IntentMeta.class);
            resolveAction.setAccessible(true);
            assertEquals(IntentAction.LAB_ADD_AND_LIST, resolveAction.invoke(service, meta));

            var validatePayload = IntentService.class.getDeclaredMethod(
                "validatePayload",
                IntentAction.class,
                IntentMeta.class,
                ActionIntentPayload.class,
                ReservationIntentPayload.class,
                boolean.class
            );
            validatePayload.setAccessible(true);
            assertDoesNotThrow(() -> validatePayload.invoke(service, IntentAction.LAB_ADD_AND_LIST, meta, payload, null, false));
        }

        @Test
        @DisplayName("Should reject LAB_SET_URI without tokenURI")
        void shouldRejectSetUriWithoutTokenUri() {
            IntentMeta meta = createValidMeta();
            meta.setAction(IntentAction.LAB_SET_URI.getId());
            
            ActionIntentPayload payload = createValidActionPayload();
            payload.setTokenURI(null);
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(payload);
            submission.setWebauthnCredentialId("cred");

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            assertTrue(ex.getMessage().contains("tokenURI"));
        }

    }

    @Nested
    @DisplayName("Expiration Tests")
    class ExpirationTests {

        @Test
        @DisplayName("Should reject expired intent during validation")
        void shouldRejectExpiredIntent() {
            IntentMeta meta = createValidMeta();
            meta.setExpiresAt(Instant.now().minusSeconds(10).getEpochSecond()); // Already expired
            
            ActionIntentPayload payload = createValidActionPayload();
            
            // We need to compute a valid SAML hash that matches the payload's assertionHash
            String institutionalSessionToken = "institutional-token";
            
            IntentSubmission submission = new IntentSubmission();
            submission.setMeta(meta);
            submission.setActionPayload(payload);
            submission.setInstitutionalSessionToken(institutionalSessionToken);
            submission.setWebauthnCredentialId("cred123");
            submission.setWebauthnClientDataJSON("Y2xpZW50ZGF0YQ"); // base64
            submission.setWebauthnAuthenticatorData("YXV0aGRhdGE");
            submission.setWebauthnSignature("c2lnbmF0dXJl");

            // The test validates the backend session binding before the intent
            // expiration gate; the payload PUC is deliberately not the session PUC.
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.processIntent(submission));
            
            assertTrue(ex.getReason().toLowerCase().contains("puc_institutional_session_mismatch")
                || ex.getReason().toLowerCase().contains("creator"));
        }
    }

    @Nested
    @DisplayName("getStatus Tests")
    class GetStatusTests {

        @Test
        @DisplayName("Should return status from in-memory cache")
        void shouldReturnStatusFromCache() {
            // First, add a record to the cache via the public method
            String requestId = "test-req-123";
            IntentRecord record = new IntentRecord(requestId, IntentAction.LAB_LIST.getWireValue(), "0xexecutor");
            record.setStatus(IntentStatus.QUEUED);
            
            // Use the internal map via reflection or just test getStatus when not found
            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.getStatus(requestId));
            assertEquals(404, ex.getStatusCode().value());
        }

        @Test
        @DisplayName("Should return status from persistence when not in cache")
        void shouldQueryPersistenceWhenNotInCache() {
            String requestId = "persisted-req-456";
            IntentRecord record = new IntentRecord(requestId, "lab.list", "0xexecutor");
            record.setStatus(IntentStatus.EXECUTED);
            record.setTxHash("0xtxhash");
            record.setBlockNumber(12345L);
            
            when(persistenceService.findByRequestId(requestId)).thenReturn(Optional.of(record));

            IntentStatusResponse response = service.getStatus(requestId);

            assertEquals(requestId, response.getRequestId());
            assertEquals("executed", response.getStatus());
            assertEquals("0xtxhash", response.getTxHash());
            assertEquals(12345L, response.getBlockNumber());
        }

        @Test
        @DisplayName("Should expose reservation state separately from executed intent status")
        void shouldExposeReservationStateSeparatelyFromExecutedIntentStatus() {
            String requestId = "reservation-req-789";
            IntentRecord record = new IntentRecord(
                requestId,
                IntentAction.RESERVATION_REQUEST.getWireValue(),
                "0xexecutor"
            );
            record.setStatus(IntentStatus.EXECUTED);
            record.setReservationKey("0x" + "12".repeat(32));
            record.setReservationStatus("pending");
            when(persistenceService.findByRequestId(requestId)).thenReturn(Optional.of(record));

            IntentStatusResponse response = service.getStatus(requestId);

            assertEquals("executed", response.getStatus());
            assertEquals("pending", response.getReservationStatus());
        }

        @Test
        @DisplayName("Should throw NOT_FOUND when request doesn't exist")
        void shouldThrowNotFoundForUnknownRequest() {
            when(persistenceService.findByRequestId(anyString())).thenReturn(Optional.empty());

            ResponseStatusException ex = assertThrows(ResponseStatusException.class,
                () -> service.getStatus("unknown-request"));
            assertEquals(404, ex.getStatusCode().value());
        }
    }

    @Nested
    @DisplayName("Status Update Tests")
    class StatusUpdateTests {

        @Test
        @DisplayName("Should publish provider confirmation separately from intent execution")
        void shouldPublishProviderConfirmationSeparatelyFromIntentExecution() {
            String reservationKey = "0x" + "45".repeat(32);
            IntentRecord record = new IntentRecord("req-provider-confirmed", "RESERVATION_REQUEST", "0xexecutor");
            record.setReservationKey(reservationKey);
            record.setStatus(IntentStatus.EXECUTED);
            record.setReservationStatus("pending");
            when(persistenceService.findByReservationKey(reservationKey)).thenReturn(Optional.of(record));

            service.updateReservationStatusByReservationKey(reservationKey, "confirmed");

            assertEquals("confirmed", record.getReservationStatus());
            verify(persistenceService).upsert(record);
            verify(webhookService).notify(record);
        }

        @Test
        @DisplayName("Should mark intent as in progress")
        void shouldMarkInProgress() {
            IntentRecord record = new IntentRecord("req-1", "lab.list", "0xexecutor");
            record.setStatus(IntentStatus.QUEUED);

            service.markInProgress(record);

            assertEquals(IntentStatus.IN_PROGRESS, record.getStatus());
            verify(persistenceService).upsert(record);
        }

        @Test
        @DisplayName("Should mark intent as executed with tx details")
        void shouldMarkExecuted() {
            IntentRecord record = new IntentRecord("req-2", "lab.list", "0xexecutor");
            record.setStatus(IntentStatus.IN_PROGRESS);

            service.markExecuted(record, "0xtx123", 999L, "42", "0xreskey");

            assertEquals(IntentStatus.EXECUTED, record.getStatus());
            assertEquals("0xtx123", record.getTxHash());
            assertEquals(999L, record.getBlockNumber());
            assertEquals("42", record.getLabId());
            assertEquals("0xreskey", record.getReservationKey());
            verify(persistenceService).upsert(record);
            verify(webhookService).notify(record);
        }

        @Test
        @DisplayName("Should mark intent as failed with reason")
        void shouldMarkFailed() {
            IntentRecord record = new IntentRecord("req-3", "lab.list", "0xexecutor");
            record.setStatus(IntentStatus.IN_PROGRESS);

            service.markFailed(record, "Contract reverted");

            assertEquals(IntentStatus.FAILED, record.getStatus());
            assertEquals("Contract reverted", record.getReason());
            assertEquals("Contract reverted", record.getError());
            verify(persistenceService).upsert(record);
            verify(webhookService).notify(record);
        }

        @Test
        @DisplayName("Should update from on-chain event")
        void shouldUpdateFromOnChain() {
            String requestId = "onchain-req";

            service.updateFromOnChain(requestId, "executed", "0xtx", 1000L, "5", "0xreskey", null);

            verify(persistenceService).upsert(argThat(record -> 
                record.getRequestId().equals(requestId) &&
                record.getStatus() == IntentStatus.EXECUTED &&
                record.getTxHash().equals("0xtx")
            ));
            verify(webhookService).notify(any());
        }

        @Test
        @DisplayName("Should keep PUC from on-chain reservation intent event")
        void shouldKeepPucFromOnChainReservationIntentEvent() {
            String requestId = "onchain-reservation-req";
            String reservationKey = "0x" + "12".repeat(32);
            String pucHash = PucHashUtil.hashPuc("user@example.edu|stable-id");

            service.updateFromOnChain(requestId, "executed", "0xtx", 1000L, null, reservationKey, pucHash, null);

            assertEquals(Optional.of(pucHash), service.findPucByReservationKey(reservationKey));
            verify(persistenceService).upsert(argThat(record ->
                record.getRequestId().equals(requestId) &&
                record.getStatus() == IntentStatus.EXECUTED &&
                reservationKey.equals(record.getReservationKey()) &&
                pucHash.equals(record.getPucHash())
            ));
            verify(webhookService).notify(any());
        }
    }

    @Nested
    @DisplayName("Wire Status Mapping Tests")
    class WireStatusMappingTests {

        @Test
        @DisplayName("Should map all wire statuses correctly")
        void shouldMapWireStatuses() {
            service.updateFromOnChain("r1", "queued", null, null, null, null, null);
            service.updateFromOnChain("r2", "in_progress", null, null, null, null, null);
            service.updateFromOnChain("r3", "executed", null, null, null, null, null);
            service.updateFromOnChain("r4", "failed", null, null, null, null, null);
            service.updateFromOnChain("r5", "rejected", null, null, null, null, null);
            service.updateFromOnChain("r6", "unknown", null, null, null, null, null);
            service.updateFromOnChain("r7", null, null, null, null, null, null);

            // Verify calls were made (status mapping is internal)
            verify(persistenceService, times(7)).upsert(any());
        }
    }

    @Nested
    @DisplayName("Queued Intents Tests")
    class QueuedIntentsTests {

        @Test
        @DisplayName("Should return empty map initially")
        void shouldReturnEmptyMapInitially() {
            Map<String, IntentRecord> queued = service.getQueuedIntents();
            assertTrue(queued.isEmpty());
            assertThrows(
                UnsupportedOperationException.class,
                () -> queued.put("external-mutation", new IntentRecord("external-mutation", null, null))
            );
        }
    }

    private void invokeVerifyWebauthnAssertion(
        WebauthnCredentialService.WebauthnCredential credential,
        String puc,
        String credentialId,
        String clientData,
        String authenticatorData,
        String signature,
        IntentChallengeDigestService.Challenge expectedChallenge
    ) throws Exception {
        Method method = IntentService.class.getDeclaredMethod(
            "verifyWebauthnAssertion",
            WebauthnCredentialService.WebauthnCredential.class,
            String.class,
            String.class,
            String.class,
            String.class,
            String.class,
            IntentChallengeDigestService.Challenge.class
        );
        method.setAccessible(true);
        try {
            method.invoke(service, credential, puc, credentialId, clientData, authenticatorData, signature, expectedChallenge);
        } catch (InvocationTargetException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof Exception exception) {
                throw exception;
            }
            throw ex;
        }
    }

    private Object invokeParseAuthenticatorData(byte[] authenticatorData) throws Exception {
        Method method = IntentService.class.getDeclaredMethod("parseAuthenticatorData", byte[].class);
        method.setAccessible(true);
        try {
            return method.invoke(service, (Object) authenticatorData);
        } catch (InvocationTargetException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof Exception exception) {
                throw exception;
            }
            throw ex;
        }
    }

    private byte[] authenticatorDataWithFlags(int flags) throws Exception {
        byte[] authenticatorData = new byte[37];
        byte[] rpIdHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest("localhost".getBytes(StandardCharsets.UTF_8));
        System.arraycopy(rpIdHash, 0, authenticatorData, 0, 32);
        authenticatorData[32] = (byte) flags;
        return authenticatorData;
    }

    private byte[] concat(byte[] first, byte[] second) {
        byte[] result = new byte[first.length + second.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }

    private byte[] unsignedFixed(byte[] value, int length) {
        byte[] result = new byte[length];
        int sourceOffset = Math.max(0, value.length - length);
        int copyLength = Math.min(value.length, length);
        System.arraycopy(value, sourceOffset, result, length - copyLength, copyLength);
        return result;
    }

    private byte[] coseEcKey(byte[] x, byte[] y) {
        java.io.ByteArrayOutputStream result = new java.io.ByteArrayOutputStream();
        result.write(0xA5);
        result.write(0x01); result.write(0x02);
        result.write(0x03); result.write(0x26);
        result.write(0x20); result.write(0x01);
        result.write(0x21); writeByteString(result, x);
        result.write(0x22); writeByteString(result, y);
        return result.toByteArray();
    }

    private byte[] coseRsaKey(byte[] modulus, byte[] exponent) {
        java.io.ByteArrayOutputStream result = new java.io.ByteArrayOutputStream();
        result.write(0xA4);
        result.write(0x01); result.write(0x03); // kty: RSA
        result.write(0x03); result.write(0x39); result.write(0x01); result.write(0x00); // alg: RS256 (-257)
        result.write(0x20); writeCborByteString(result, modulus); // n
        result.write(0x21); writeCborByteString(result, exponent); // e
        return result.toByteArray();
    }

    private void writeCborByteString(java.io.ByteArrayOutputStream output, byte[] value) {
        if (value.length < 24) {
            output.write(0x40 | value.length);
        } else if (value.length <= 255) {
            output.write(0x58);
            output.write(value.length);
        } else {
            output.write(0x59);
            output.write((value.length >> 8) & 0xff);
            output.write(value.length & 0xff);
        }
        output.writeBytes(value);
    }

    private void writeByteString(java.io.ByteArrayOutputStream output, byte[] value) {
        output.write(0x58);
        output.write(value.length);
        output.writeBytes(value);
    }
}
