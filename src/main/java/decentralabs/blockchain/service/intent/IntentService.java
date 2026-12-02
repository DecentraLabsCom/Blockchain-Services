package decentralabs.blockchain.service.intent;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.CborException;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.NegativeInteger;
import co.nstant.in.cbor.model.UnsignedInteger;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;

import jakarta.annotation.PostConstruct;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.observation.annotation.Observed;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import org.web3j.protocol.Web3j;
import org.web3j.tx.ReadonlyTransactionManager;
import org.web3j.tx.gas.StaticGasProvider;
import org.web3j.utils.Numeric;

import decentralabs.blockchain.contract.Diamond;
import decentralabs.blockchain.dto.intent.ActionIntentPayload;
import decentralabs.blockchain.dto.intent.IntentAction;
import decentralabs.blockchain.dto.intent.IntentAckResponse;
import decentralabs.blockchain.dto.intent.IntentMeta;
import decentralabs.blockchain.dto.intent.IntentStatus;
import decentralabs.blockchain.dto.intent.IntentStatusResponse;
import decentralabs.blockchain.dto.intent.IntentSubmission;
import decentralabs.blockchain.dto.intent.ReservationIntentPayload;
import decentralabs.blockchain.service.auth.InstitutionalSessionCredentialService;
import decentralabs.blockchain.service.accesspolicy.LabCategoryAccessPolicyService;
import decentralabs.blockchain.service.auth.WebauthnCredentialService;
import decentralabs.blockchain.service.auth.WebauthnCredentialService.WebauthnCredential;
import decentralabs.blockchain.service.BackendUrlResolver;
import decentralabs.blockchain.service.wallet.WalletService;
import decentralabs.blockchain.config.BackendOperatingModeConfiguration;
import decentralabs.blockchain.util.PucHashUtil;
import decentralabs.blockchain.util.LogSanitizer;
import lombok.extern.slf4j.Slf4j;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.io.IOException;
import java.util.Base64;

@Service
@Slf4j
public class IntentService {

    private final Map<String, IntentRecord> intents = new ConcurrentHashMap<>();
    private final Map<String, String> nonceIndex = new ConcurrentHashMap<>();
    private final Map<String, Long> assertionReplayCache = new ConcurrentHashMap<>();

    private final String defaultEta;
    private final long samlReplayTtlMs;
    private final Eip712IntentVerifier verifier;
    private final IntentPersistenceService persistenceService;
    private final IntentWebhookService webhookService;
    private final InstitutionalSessionCredentialService institutionalSessionCredentialService;
    private final WebauthnCredentialService webauthnCredentialService;
    private final WalletService walletService;
    private final IntentChallengeDigestService challengeDigestService;
    private final BackendUrlResolver backendUrlResolver;
    private final String contractAddress;
    private final MeterRegistry meterRegistry;
    private final BackendOperatingModeConfiguration backendOperatingModeConfiguration;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private LabCategoryAccessPolicyService accessPolicyService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setAccessPolicyService(LabCategoryAccessPolicyService accessPolicyService) {
        this.accessPolicyService = accessPolicyService;
    }

    @Value("${webauthn.rp.id:}")
    private String webauthnRpId = "";

    @Value("${webauthn.rp.origins:https://localhost,https://localhost:443,https://localhost:8443}")
    private String webauthnAllowedOrigins = "https://localhost,https://localhost:443,https://localhost:8443";

    @Value("${gateway.server.name:localhost}")
    private String gatewayServerName = "localhost";

    @Value("${gateway.server.https-port:443}")
    private String gatewayHttpsPort = "443";

    @Value("${webauthn.user-verification:preferred}")
    private String webauthnUserVerification = "preferred";

    public IntentService(
        @Value("${intent.default-eta:15s}") String defaultEta,
        @Value("${intent.saml.replay-ttl-ms:60000}") long samlReplayTtlMs,
        Eip712IntentVerifier verifier,
        IntentPersistenceService persistenceService,
        IntentWebhookService webhookService,
        InstitutionalSessionCredentialService institutionalSessionCredentialService,
        WebauthnCredentialService webauthnCredentialService,
        WalletService walletService,
        IntentChallengeDigestService challengeDigestService,
        @Value("${contract.address}") String contractAddress,
        MeterRegistry meterRegistry,
        BackendUrlResolver backendUrlResolver,
        BackendOperatingModeConfiguration backendOperatingModeConfiguration
    ) {
        this.defaultEta = defaultEta;
        this.samlReplayTtlMs = samlReplayTtlMs;
        this.verifier = verifier;
        this.persistenceService = persistenceService;
        this.webhookService = webhookService;
        this.institutionalSessionCredentialService = institutionalSessionCredentialService;
        this.webauthnCredentialService = webauthnCredentialService;
        this.walletService = walletService;
        this.challengeDigestService = challengeDigestService;
        this.contractAddress = contractAddress;
        this.meterRegistry = meterRegistry;
        this.backendUrlResolver = backendUrlResolver;
        this.backendOperatingModeConfiguration = backendOperatingModeConfiguration;
    }

    @PostConstruct
    public void loadPendingIntents() {
        List<IntentRecord> pending = persistenceService.findPending();
        if (pending.isEmpty()) {
            return;
        }
        int loaded = 0;
        for (IntentRecord record : pending) {
            if (record == null || record.getRequestId() == null) {
                continue;
            }
            if (record.getStatus() == IntentStatus.QUEUED) {
                // Records created before the registration gate was applied to
                // every intent must be re-queued through on-chain verification
                // after a service restart.
                record.setStatus(IntentStatus.AUTHORIZED_PENDING_REGISTRATION);
                persistenceService.upsert(record);
            }
            intents.put(record.getRequestId(), record);
            if (record.getSigner() != null && record.getNonce() != null) {
                nonceIndex.put(buildNonceKey(record.getSigner(), record.getNonce()), record.getRequestId());
            }
            loaded++;
        }
        if (loaded > 0) {
            log.info("Loaded {} pending intents from persistence", loaded);
        }
    }

    public IntentAckResponse processIntent(IntentSubmission submission) {
        return processIntent(submission, null, null);
    }

    /**
     * Processes an intent completed through the durable WebAuthn ceremony.
     * The persisted challenge is supplied by the server-side authorization
     * session; it is never accepted from the browser submission.
     */
    public IntentAckResponse processIntent(
        IntentSubmission submission,
        String persistedChallenge,
        String persistedChallengeScheme
    ) {
        try {
            return processIntentInternal(submission, persistedChallenge, persistedChallengeScheme);
        } finally {
            clearTransientIdentityMaterial(submission);
        }
    }

    private IntentAckResponse processIntentInternal(
        IntentSubmission submission,
        String persistedChallenge,
        String persistedChallengeScheme
    ) {
        IntentMeta meta = Optional.ofNullable(submission.getMeta())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing intent meta"));
        IntentAction action = resolveAction(meta);
        enforceActionAllowed(action);
        ActionIntentPayload actionPayload = submission.getActionPayload();
        ReservationIntentPayload reservationPayload = submission.getReservationPayload();
        String credentialId = requireWebauthnCredentialId(submission);
        boolean executorHasLabAuthority = walletService.isLabOwnedByProviderOrAuthorizedBackend(
            reservationPayload == null ? null : reservationPayload.getExecutor(),
            reservationPayload == null ? null : reservationPayload.getLabId()
        );

        validatePayload(action, meta, actionPayload, reservationPayload, executorHasLabAuthority);

        var institutionalCredential = institutionalSessionCredentialService.validate(
            submission.getInstitutionalSessionToken()
        );
        if (institutionalCredential == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "missing_institutional_session");
        }
        String expectedAssertionHash = institutionalCredential.samlAssertionHash();
        ensurePayloadAssertionHash(actionPayload, reservationPayload, expectedAssertionHash);
        String validatedSamlUser = institutionalCredential.puc();
        String expectedPucHash = expectedPucHash(actionPayload, reservationPayload);
        if (expectedPucHash != null && !isZeroBytes32(expectedPucHash)
            && !PucHashUtil.hashPuc(validatedSamlUser).equalsIgnoreCase(normalizeBytes32(expectedPucHash))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "puc_institutional_session_mismatch");
        }
        String expectedInstitution = expectedInstitution(actionPayload, reservationPayload);
        if (expectedInstitution != null && !expectedInstitution.equalsIgnoreCase(institutionalCredential.institutionId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "institutional_session_institution_mismatch");
        }
        if (accessPolicyService != null && action.usesReservationPayload()
            && action != IntentAction.CANCEL_RESERVATION_REQUEST && reservationPayload != null) {
            accessPolicyService.enforce(
                institutionalCredential,
                reservationPayload.getLabId(),
                reservationPayload.getPrice(),
                List.of()
            );
        }
        // Derived identity values are hashed or control-character sanitized before logging.
        // codeql[java/log-injection]
        log.info(
            "Intent institutional identity resolved. requestId={} stableUserIdMode={} resolvedPucHash={} payloadPucHash={} action={}",
            LogSanitizer.maskIdentifier(meta.getRequestId()),
            LogSanitizer.sanitize(submission.getStableUserIdMode()),
            PucHashUtil.hashPuc(validatedSamlUser),
            LogSanitizer.sanitize(expectedPucHash(actionPayload, reservationPayload)),
            action.getWireValue()
        );
        // The backend institutional session credential binds the original SAML
        // authentication to multiple independent intents. Scope replay detection
        // to the intent request so a second legitimate booking is not rejected.
        checkAssertionReplay(expectedAssertionHash, meta.getRequestId());

        String puc = resolvePuc(validatedSamlUser);
        String pucHash = PucHashUtil.hashPuc(puc);
        enforceLabCreatorOwnershipPrecheck(action, actionPayload);
        validateWebauthnAssertion(
            puc,
            credentialId,
            meta,
            institutionalCredential.institutionId(),
            submission,
            persistedChallenge,
            persistedChallengeScheme
        );

        if (isExpired(meta.getExpiresAt())) {
            return buildRejectedAck(meta.getRequestId(), "expired");
        }

        if (isNonceReplay(meta)) {
            return buildRejectedAck(meta.getRequestId(), "nonce_replay");
        }

        Eip712IntentVerifier.VerificationResult verification = verifier.verify(
            action,
            meta,
            actionPayload,
            reservationPayload,
            submission.getSignature()
        );

        if (!verification.valid()) {
            return buildRejectedAck(meta.getRequestId(), "invalid_signature");
        }

        // Idempotent behavior: if already stored, return current ack status
        IntentRecord existing = intents.get(meta.getRequestId());
        if (existing != null) {
            return buildAck(meta.getRequestId(),
                existing.getStatus() == IntentStatus.REJECTED ? "rejected" : "accepted",
                existing.getReason());
        }

        IntentRecord record = new IntentRecord(meta.getRequestId(), action.getWireValue(), meta.getExecutor());
        // Every intent is registered on-chain before the backend may execute it.
        // This gate is especially important for action payloads such as
        // CANCEL_BOOKING: their registration can still be mining when WebAuthn
        // authorization completes. Starting them as QUEUED would make the
        // executor submit against a non-existent intent and permanently leave
        // the on-chain registration in PENDING.
        record.setStatus(IntentStatus.AUTHORIZED_PENDING_REGISTRATION);
        record.setSigner(meta.getSigner());
        record.setExecutor(meta.getExecutor());
        record.setActionId(meta.getAction());
        record.setPayloadHash(meta.getPayloadHash());
        record.setRequestedAt(meta.getRequestedAt());
        record.setExpiresAt(meta.getExpiresAt());
        record.setNonce(meta.getNonce());
        if (action.usesReservationPayload()) {
            ReservationIntentPayload validatedReservationPayload = Optional.ofNullable(reservationPayload)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing reservation payload"));
            record.setReservationPayload(validatedReservationPayload);
            record.setReservationKey(normalizeBytes32(validatedReservationPayload.getReservationKey()));
            record.setLabId(validatedReservationPayload.getLabId() != null ? validatedReservationPayload.getLabId().toString() : null);
            record.setPucHash(pucHash);
        } else {
            record.setActionPayload(actionPayload);
            record.setReservationKey(normalizeBytes32(actionPayload.getReservationKey()));
            record.setLabId(actionPayload.getLabId() != null ? actionPayload.getLabId().toString() : null);
            record.setPucHash(pucHash);
        }

        record.setInstitutionId(institutionalCredential.institutionId());
        record.setPayloadJson(serializePayload(IntentPersistencePayload.from(submission, institutionalCredential.institutionId())));

        try {
            // Durability is part of acceptance: never publish an ACK that only
            // exists in this process's memory.
            persistenceService.upsert(record);
        } catch (IntentPersistenceException ex) {
            throw new ResponseStatusException(
                HttpStatus.SERVICE_UNAVAILABLE,
                "intent_persistence_unavailable",
                ex
            );
        }
        intents.put(meta.getRequestId(), record);
        nonceIndex.put(buildNonceKey(meta), meta.getRequestId());
        markAssertionUsed(expectedAssertionHash, meta.getRequestId());

        // All request-derived identifiers are control-character sanitized or masked.
        // codeql[java/log-injection]
        log.info("Intent {} accepted (status={}, action={}, provider={}, labId={}, reservationKey={})",
            LogSanitizer.sanitize(meta.getRequestId()),
            record.getStatus().getWireValue(),
            action.getWireValue(),
            LogSanitizer.maskIdentifier(meta.getExecutor()), 
            LogSanitizer.sanitize(record.getLabId()), 
            LogSanitizer.sanitize(record.getReservationKey()));

        return buildAcceptedAck(meta.getRequestId());
    }

    public IntentStatusResponse getStatus(String requestId) {
        IntentRecord record = intents.get(requestId);
        if (record == null) {
            record = persistenceService.findByRequestId(requestId).orElse(null);
            if (record != null) {
                intents.put(requestId, record);
            }
        }
        if (record == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown requestId");
        }

        IntentStatusResponse response = new IntentStatusResponse();
        response.setRequestId(record.getRequestId());
        response.setStatus(record.getStatus().getWireValue());
        response.setTxHash(record.getTxHash());
        response.setBlockNumber(record.getBlockNumber());
        response.setLabId(record.getLabId());
        response.setReservationKey(record.getReservationKey());
        response.setReservationStatus(resolveReservationStatus(record));
        response.setError(record.getError() != null ? record.getError() : record.getReason());
        response.setUpdatedAt(DateTimeFormatter.ISO_INSTANT.format(record.getUpdatedAt()));
        return response;
    }

    @Observed(name = "intent.reconciliation", contextualName = "reconcile-intents")
    @Scheduled(fixedDelayString = "${intent.reconciliation-interval-ms:10000}")
    public void reconcile() {
        long now = Instant.now().getEpochSecond();
        intents.values().stream()
            .filter(r -> r.getStatus() == IntentStatus.QUEUED
                || r.getStatus() == IntentStatus.AUTHORIZED_PENDING_REGISTRATION
                || r.getStatus() == IntentStatus.IN_PROGRESS)
            .forEach(record -> {
                if (record.getExpiresAt() != null && record.getExpiresAt() <= now) {
                    record.setStatus(IntentStatus.REJECTED);
                    record.setReason("expired");
                    record.clearExecutionPayload();
                    persistenceService.upsert(record);
                    webhookService.notify(record);
                    log.info("Intent {} expired during reconciliation",
                        LogSanitizer.maskIdentifier(record.getRequestId()));
                }
            });

        purgeExpiredAssertions(now * 1000); // convert seconds -> millis
        evictTerminalIntents();
    }

    private static final long TERMINAL_INTENT_TTL_SECONDS = 3600; // 1 hour

    private void evictTerminalIntents() {
        Instant cutoff = Instant.now().minusSeconds(TERMINAL_INTENT_TTL_SECONDS);
        intents.entrySet().removeIf(entry -> {
            IntentRecord r = entry.getValue();
            if (r.getStatus() == IntentStatus.EXECUTED
                    || r.getStatus() == IntentStatus.FAILED
                    || r.getStatus() == IntentStatus.REJECTED) {
                if (r.getUpdatedAt() != null && r.getUpdatedAt().isBefore(cutoff)) {
                    nonceIndex.remove(buildNonceKey(r.getSigner(), r.getNonce()));
                    return true;
                }
            }
            return false;
        });
    }

    private IntentAction resolveAction(IntentMeta meta) {
        return IntentAction.fromId(meta.getAction())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported action"));
    }

    void enforceActionAllowed(IntentAction action) {
        if (!backendOperatingModeConfiguration.operatingMode().allowsIntentAction(action)) {
            throw new ResponseStatusException(
                HttpStatus.FORBIDDEN,
                "provider_intent_not_available_in_consumer_only"
            );
        }
    }

    void enforceActionAllowedById(Integer actionId) {
        IntentAction action = IntentAction.fromId(actionId)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported action"));
        enforceActionAllowed(action);
    }

    private void validatePayload(
        IntentAction action,
        IntentMeta meta,
        ActionIntentPayload actionPayload,
        ReservationIntentPayload reservationPayload,
        boolean executorHasLabAuthority
    ) {
        if (meta.getRequestId() == null || meta.getRequestId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing requestId");
        }
        if (meta.getSigner() == null || meta.getSigner().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing signer");
        }
        if (meta.getExecutor() == null || meta.getExecutor().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing executor");
        }

        if (meta.getAction() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing action id");
        }
        if (meta.getNonce() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing nonce");
        }
        if (meta.getRequestedAt() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing requestedAt");
        }
        if (meta.getExpiresAt() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing expiresAt");
        }
        if (meta.getPayloadHash() == null || meta.getPayloadHash().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing payloadHash");
        }
        if (action.usesReservationPayload()) {
            if (reservationPayload == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing reservation payload");
            }
            if (reservationPayload.getLabId() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing labId");
            }
            if (reservationPayload.getStart() == null || reservationPayload.getEnd() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing reservation window");
            }
            if (!meta.getExecutor().equalsIgnoreCase(reservationPayload.getExecutor())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "executor mismatch");
            }
            if (isZeroBytes32(reservationPayload.getPucHash())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing pucHash");
            }
            if (action == IntentAction.CANCEL_RESERVATION_REQUEST && (reservationPayload.getReservationKey() == null || reservationPayload.getReservationKey().isBlank())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing reservationKey");
            }
            if (reservationPayload.getStart() != null && reservationPayload.getEnd() != null && reservationPayload.getStart() >= reservationPayload.getEnd()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid reservation window");
            }
            if (action == IntentAction.RESERVATION_REQUEST || action == IntentAction.DIRECT_BOOKING) {
                validateReservationPrice(action, reservationPayload, executorHasLabAuthority);
            }
        } else {
            if (actionPayload == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing action payload");
            }
            if (actionPayload.getLabId() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing labId");
            }
            if (!meta.getExecutor().equalsIgnoreCase(actionPayload.getExecutor())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "executor mismatch");
            }
            switch (action) {
                case LAB_ADD, LAB_ADD_AND_LIST -> {
                    if (isBlank(actionPayload.getUri()) || actionPayload.getPrice() == null || isBlank(actionPayload.getAccessURI()) || isBlank(actionPayload.getAccessKey())) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing lab payload fields");
                    }
                    if (isZeroBytes32(actionPayload.getPucHash())) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing pucHash");
                    }
                }
                case LAB_SET_URI -> {
                    if (isBlank(actionPayload.getTokenURI())) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing tokenURI");
                    }
                }
                case CANCEL_BOOKING -> {
                    if (actionPayload.getReservationKey() == null || actionPayload.getReservationKey().isBlank()) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing reservationKey");
                    }
                }
                default -> { }
            }
        }
    }

    private void enforceLabCreatorOwnershipPrecheck(
        IntentAction action,
        ActionIntentPayload actionPayload
    ) {
        if (!requiresLabCreatorOwnershipPrecheck(action) || actionPayload == null || actionPayload.getLabId() == null) {
            return;
        }

        String expectedHash = normalizeBytes32(actionPayload.getPucHash());
        if (expectedHash == null || Numeric.toBigInt(expectedHash).equals(BigInteger.ZERO)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing pucHash");
        }

        String storedHash = fetchCreatorPucHash(actionPayload.getLabId());

        if (storedHash == null || Numeric.toBigInt(storedHash).equals(BigInteger.ZERO)
            || !storedHash.equalsIgnoreCase(expectedHash)) {
            recordCreatorOwnershipMetric("authorization.lab_creator_mismatch.count", action, actionPayload);
            log.warn(
                "Intent rejected: creator mismatch (action={}, labId={})",
                action.getWireValue(),
                LogSanitizer.sanitize(actionPayload.getLabId().toString())
            );
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "LAB_CREATOR_MISMATCH");
        }
    }

    private void recordCreatorOwnershipMetric(String metricName, IntentAction action, ActionIntentPayload actionPayload) {
        if (meterRegistry == null) {
            return;
        }

        String institution = "unknown";
        String labId = "unknown";
        String actionType = action == null ? "unknown" : action.getWireValue();

        if (actionPayload != null) {
            if (actionPayload.getSchacHomeOrganization() != null && !actionPayload.getSchacHomeOrganization().isBlank()) {
                institution = actionPayload.getSchacHomeOrganization().trim().toLowerCase(Locale.ROOT);
            }
            if (actionPayload.getLabId() != null) {
                labId = actionPayload.getLabId().toString();
            }
        }

        meterRegistry.counter(
            metricName,
            "institution", institution,
            "actionType", actionType,
            "labId", labId
        ).increment();
    }

    private boolean requiresLabCreatorOwnershipPrecheck(IntentAction action) {
        return action == IntentAction.LAB_SET_URI
            || action == IntentAction.LAB_UPDATE
            || action == IntentAction.LAB_DELETE
            || action == IntentAction.LAB_LIST
            || action == IntentAction.LAB_UNLIST;
    }

    String fetchCreatorPucHash(BigInteger labId) {
        try {
            Web3j web3j = walletService.getWeb3jInstance();
            Diamond diamond = Diamond.load(
                contractAddress,
                web3j,
                new ReadonlyTransactionManager(web3j, contractAddress),
                new StaticGasProvider(BigInteger.ZERO, BigInteger.ZERO)
            );
            return normalizeBytes32(Numeric.toHexString(diamond.getPucHash(labId).send()));
        } catch (Exception ex) {
            log.warn("Unable to fetch creator hash for lab {}: {}", labId, LogSanitizer.sanitize(ex.getMessage()));
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "creator_hash_lookup_failed");
        }
    }

    void validateReservationPrice(
        IntentAction action,
        ReservationIntentPayload payload,
        boolean executorHasLabAuthority
    ) {
        if (payload == null || payload.getPrice() == null || payload.getStart() == null || payload.getEnd() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Missing reservation price");
        }

        if (action == IntentAction.DIRECT_BOOKING && executorHasLabAuthority) {
            if (payload.getPrice().signum() != 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "reservation_price_mismatch");
            }
            return;
        }

        BigInteger pricePerSecond = fetchLabPrice(payload.getLabId());
        BigInteger durationSeconds = BigInteger.valueOf(payload.getEnd() - payload.getStart());
        BigInteger expected = pricePerSecond.multiply(durationSeconds);
        if (!expected.equals(payload.getPrice())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "reservation_price_mismatch");
        }
    }

    BigInteger fetchLabPrice(BigInteger labId) {
        try {
            Web3j web3j = walletService.getWeb3jInstance();
            Diamond diamond = Diamond.load(
                contractAddress,
                web3j,
                new ReadonlyTransactionManager(web3j, contractAddress),
                new StaticGasProvider(BigInteger.ZERO, BigInteger.ZERO)
            );
            return diamond.getLab(labId).send().base.price;
        } catch (Exception ex) {
            log.warn("Unable to fetch lab price for lab {}: {}", labId, LogSanitizer.sanitize(ex.getMessage()));
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "lab_price_lookup_failed");
        }
    }

    private boolean isExpired(Long expiresAt) {
        long now = Instant.now().getEpochSecond();
        return expiresAt <= now;
    }

    private boolean isNonceReplay(IntentMeta meta) {
        String key = buildNonceKey(meta);
        String existingRequest = nonceIndex.get(key);
        return existingRequest != null && !existingRequest.equals(meta.getRequestId());
    }

    private String buildNonceKey(IntentMeta meta) {
        String signer = meta.getSigner() == null ? "" : meta.getSigner();
        return signer.toLowerCase(Locale.ROOT) + ":" + meta.getNonce();
    }

    private String buildNonceKey(String signer, Long nonce) {
        String safeSigner = signer == null ? "" : signer;
        String safeNonce = nonce == null ? "" : nonce.toString();
        return safeSigner.toLowerCase(Locale.ROOT) + ":" + safeNonce;
    }

    private IntentAckResponse buildAcceptedAck(String requestId) {
        return buildAck(requestId, "accepted", null);
    }

    private IntentAckResponse buildRejectedAck(String requestId, String reason) {
        IntentRecord record = intents.computeIfAbsent(requestId, id -> new IntentRecord(id, null, null));
        record.setStatus(IntentStatus.REJECTED);
        record.setReason(reason);
        record.clearExecutionPayload();
        persistenceService.upsert(record);
        webhookService.notify(record);
        return buildAck(requestId, "rejected", reason);
    }

    private IntentAckResponse buildAck(String requestId, String status, String reason) {
        IntentAckResponse ack = new IntentAckResponse();
        ack.setRequestId(requestId);
        ack.setStatus(status);
        ack.setReason(reason);
        ack.setEta(defaultEta);
        ack.setReceivedAt(DateTimeFormatter.ISO_INSTANT.format(Instant.now()));
        return ack;
    }

    private void ensurePayloadAssertionHash(
        ActionIntentPayload actionPayload,
        ReservationIntentPayload reservationPayload,
        String expectedHash
    ) {
        if (actionPayload != null) {
            String payloadHash = normalizeBytes32(actionPayload.getAssertionHash());
            if (payloadHash == null || !expectedHash.equalsIgnoreCase(payloadHash)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "assertion_hash_mismatch");
            }
        }
        if (reservationPayload != null) {
            String payloadHash = normalizeBytes32(reservationPayload.getAssertionHash());
            if (payloadHash == null || !expectedHash.equalsIgnoreCase(payloadHash)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "assertion_hash_mismatch");
            }
        }
    }

    private String expectedPucHash(ActionIntentPayload actionPayload, ReservationIntentPayload reservationPayload) {
        if (reservationPayload != null && reservationPayload.getPucHash() != null && !reservationPayload.getPucHash().isBlank()) {
            return reservationPayload.getPucHash();
        }
        if (actionPayload != null && actionPayload.getPucHash() != null && !actionPayload.getPucHash().isBlank()) {
            return actionPayload.getPucHash();
        }
        return null;
    }

    private String expectedInstitution(ActionIntentPayload actionPayload, ReservationIntentPayload reservationPayload) {
        String value = reservationPayload != null
            ? reservationPayload.getSchacHomeOrganization()
            : actionPayload == null ? null : actionPayload.getSchacHomeOrganization();
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String normalizeBytes32(String hex) {
        if (hex == null || hex.isBlank()) {
            return null;
        }
        String clean = Numeric.cleanHexPrefix(hex);
        if (clean.length() > 64) {
            clean = clean.substring(clean.length() - 64);
        }
        if (clean.length() < 64) {
            clean = "0".repeat(64 - clean.length()) + clean;
        }
        return "0x" + clean;
    }

    private boolean isZeroBytes32(String value) {
        String normalized = normalizeBytes32(value);
        if (normalized == null) {
            return true;
        }
        return Numeric.toBigInt(normalized).equals(BigInteger.ZERO);
    }

    private void checkAssertionReplay(String assertionHash, String requestId) {
        if (assertionHash == null || assertionHash.isBlank()) {
            return;
        }
        long nowMs = Instant.now().toEpochMilli();
        purgeExpiredAssertions(nowMs);
        Long expiresAt = assertionReplayCache.get(assertionReplayKey(assertionHash, requestId));
        if (expiresAt != null && expiresAt > nowMs) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "assertion_replay");
        }
    }

    private void markAssertionUsed(String assertionHash, String requestId) {
        if (assertionHash == null || assertionHash.isBlank()) {
            return;
        }
        long nowMs = Instant.now().toEpochMilli();
        long ttl = samlReplayTtlMs <= 0 ? 0 : samlReplayTtlMs;
        assertionReplayCache.put(assertionReplayKey(assertionHash, requestId), nowMs + ttl);
    }

    private String assertionReplayKey(String assertionHash, String requestId) {
        if (requestId == null || requestId.isBlank()) {
            return assertionHash;
        }
        return assertionHash + ":" + requestId;
    }

    private void purgeExpiredAssertions(long nowMs) {
        assertionReplayCache.entrySet().removeIf(entry -> entry.getValue() <= nowMs);
    }

    private String requireWebauthnCredentialId(IntentSubmission submission) {
        String credentialId = submission.getWebauthnCredentialId();
        if (isBlank(credentialId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "missing_webauthn_credential");
        }
        return credentialId;
    }

    private void validateWebauthnAssertion(
        String puc,
        String credentialId,
        IntentMeta meta,
        String institutionId,
        IntentSubmission submission,
        String persistedChallenge,
        String persistedChallengeScheme
    ) {
        if (isBlank(puc)) {
            log.warn("WebAuthn validation failed: missing PUC for WebAuthn");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "missing_puc_for_webauthn");
        }
        if (isBlank(submission.getWebauthnClientDataJSON()) || isBlank(submission.getWebauthnAuthenticatorData()) || isBlank(submission.getWebauthnSignature())) {
            log.warn("WebAuthn validation failed: missing WebAuthn assertion");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "missing_webauthn_assertion");
        }
        String normalizedCredentialId = normalizeCredentialId(credentialId);
        WebauthnCredential cred = webauthnCredentialService.findCredential(puc, normalizedCredentialId)
            .orElseThrow(() -> {
                log.warn("WebAuthn validation failed: WebAuthn credential not registered");
                return new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_credential_not_registered");
            });
        if (!cred.isActive()) {
            log.warn("WebAuthn validation failed: WebAuthn credential revoked");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_credential_revoked");
        }

        IntentChallengeDigestService.Challenge expectedChallenge;
        try {
            expectedChallenge = challengeDigestService.build(meta, puc, institutionId);
        } catch (IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_challenge_invalid", ex);
        }
        if ((persistedChallenge == null) != (persistedChallengeScheme == null)
            || (persistedChallenge != null
                && (!IntentChallengeDigestService.SCHEME.equals(persistedChallengeScheme)
                    || !challengeDigestService.matches(expectedChallenge, persistedChallenge)))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_challenge_mismatch");
        }

        // The challenge is derived from authenticated intent metadata; the
        // client assertion is checked against it rather than trusted.
        // codeql[java/user-controlled-bypass]
        log.info("WebAuthn validation started. credentialIdPresent={}", !isBlank(credentialId));
        
        // WebAuthn assertion verification requires user-provided data by design.
        // This is NOT a security bypass because:
        // 1. The expected challenge is generated server-side from trusted data
        // 2. The credential's public key is retrieved from our database
        // 3. Cryptographic signature verification will fail if data is tampered
        // 4. All inputs are validated for size and format before processing
        // CodeQL flags this as "user-controlled bypass" but it's the correct WebAuthn flow.
        // codeql[java/user-controlled-bypass]
        verifyWebauthnAssertion(
            cred,
            puc,
            normalizedCredentialId,
            // codeql[java/user-controlled-bypass]
            validateWebauthnField(submission.getWebauthnClientDataJSON(), "clientDataJSON"),
            // codeql[java/user-controlled-bypass]
            validateWebauthnField(submission.getWebauthnAuthenticatorData(), "authenticatorData"),
            // codeql[java/user-controlled-bypass]
            validateWebauthnField(submission.getWebauthnSignature(), "signature"),
            expectedChallenge
        );
    }
    
    /**
     * Validates a WebAuthn field for presence and size constraints.
     * This is a security validation step, not a bypass.
     * 
     * @param value the field value to validate
     * @param fieldName the field name for error messages
     * @return the validated value (unchanged if valid)
     * @throws ResponseStatusException if validation fails
     */
    private String validateWebauthnField(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "missing_webauthn_" + fieldName);
        }
        // Limit field size to prevent resource exhaustion (16KB is generous for WebAuthn)
        final int MAX_FIELD_SIZE = 16384;
        if (value.length() > MAX_FIELD_SIZE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_" + fieldName + "_too_large");
        }
        return value;
    }

    /**
     * Verifies a WebAuthn assertion against the stored credential.
     * This method intentionally receives user-provided data because WebAuthn
     * requires the client's assertion to be verified against the server's challenge.
     * Security is ensured by cryptographic signature verification.
     */
    private void verifyWebauthnAssertion(
        WebauthnCredential cred,
        String puc,
        String credentialId,
        String clientDataJSONb64,
        String authenticatorDatab64,
        String signatureB64,
        IntentChallengeDigestService.Challenge expectedChallenge
    ) {
        try {
            byte[] clientData = Base64.getUrlDecoder().decode(clientDataJSONb64);
            byte[] authenticatorData = Base64.getUrlDecoder().decode(authenticatorDatab64);
            byte[] signature = Base64.getUrlDecoder().decode(signatureB64);

            JsonNode parsedClientData = validateClientData(clientData, "webauthn.get", expectedChallenge);
            String challengeFromClient = parsedClientData.path("challenge").asText();
            if (!expectedChallenge.challengeBase64Url().equals(challengeFromClient)
                || !challengeDigestService.matches(expectedChallenge, challengeFromClient)) {
                log.warn(
                    "WebAuthn challenge mismatch. expectedChallengeHash={} clientChallengeHash={}",
                    PucHashUtil.hashPuc(expectedChallenge.challengeBase64Url()),
                    PucHashUtil.hashPuc(challengeFromClient)
                );
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_challenge_mismatch");
            }

            AssertionAuthenticatorData parsedAuthenticatorData = parseAuthenticatorData(authenticatorData);

            byte[] clientHash = sha256(clientData);
            byte[] signed = concat(authenticatorData, clientHash);

            PublicKey publicKey = decodePublicKey(cred.getPublicKey());
            String signatureAlgorithm = resolveSignatureAlgorithm(publicKey);
            Signature sig = Signature.getInstance(signatureAlgorithm);
            sig.initVerify(publicKey);
            sig.update(signed);
            if (!sig.verify(signature)) {
                log.warn(
                    "WebAuthn signature invalid. publicKeyAlgorithm={} authenticatorDataBytes={} clientDataBytes={} signatureBytes={}",
                    publicKey.getAlgorithm(),
                    authenticatorData.length,
                    clientData.length,
                    signature.length
                );
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_signature_invalid");
            }

            if (!webauthnCredentialService.advanceSignCount(puc, credentialId, parsedAuthenticatorData.signCount())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_sign_count_replay");
            }
            log.info("WebAuthn assertion verified. publicKeyAlgorithm={}", publicKey.getAlgorithm());
        } catch (ResponseStatusException ex) {
            throw ex;
        } catch (Exception ex) {
            log.warn("WebAuthn assertion validation failed: {}",
                LogSanitizer.sanitize(ex.getMessage()));
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_validation_error");
        }
    }

    private JsonNode validateClientData(
        byte[] clientData,
        String expectedType,
        IntentChallengeDigestService.Challenge expectedChallenge
    ) {
        try {
            JsonNode parsed = objectMapper.readTree(clientData);
            if (parsed == null || !parsed.isObject()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_clientdata_invalid");
            }
            if (!expectedType.equals(parsed.path("type").asText())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_clientdata_type_invalid");
            }
            String challenge = parsed.path("challenge").asText(null);
            if (challenge == null || !challengeDigestService.matches(expectedChallenge, challenge)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_challenge_mismatch");
            }
            String origin = parsed.path("origin").asText(null);
            if (!isOriginAllowed(origin)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_origin_invalid");
            }
            return parsed;
        } catch (ResponseStatusException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_clientdata_invalid", ex);
        }
    }

    private AssertionAuthenticatorData parseAuthenticatorData(byte[] authenticatorData) {
        if (authenticatorData == null || authenticatorData.length < 37) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_authenticator_data_invalid");
        }
        byte[] rpIdHash = java.util.Arrays.copyOfRange(authenticatorData, 0, 32);
        verifyRpIdHash(rpIdHash);
        int flags = authenticatorData[32] & 0xFF;
        boolean userPresent = (flags & 0x01) != 0;
        boolean userVerified = (flags & 0x04) != 0;
        if (!userPresent) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_user_presence_required");
        }
        if (!userVerified && "required".equals(normalizeUserVerificationPolicy())) {
            log.warn(
                "WebAuthn authenticator data missing user verification. flags=0x{} userPresent={} userVerified={}",
                String.format(Locale.ROOT, "%02x", flags),
                userPresent,
                userVerified
            );
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_user_verification_required");
        }
        if (!userVerified) {
            log.info(
                "WebAuthn authenticator data accepted without user verification. flags=0x{} policy={}",
                String.format(Locale.ROOT, "%02x", flags),
                normalizeUserVerificationPolicy()
            );
        }
        long signCount = ((authenticatorData[33] & 0xFFL) << 24)
            | ((authenticatorData[34] & 0xFFL) << 16)
            | ((authenticatorData[35] & 0xFFL) << 8)
            | (authenticatorData[36] & 0xFFL);
        return new AssertionAuthenticatorData(signCount);
    }

    private void verifyRpIdHash(byte[] rpIdHash) {
        try {
            byte[] expectedHash = MessageDigest.getInstance("SHA-256")
                .digest(getEffectiveWebauthnRpId().getBytes(StandardCharsets.UTF_8));
            if (!MessageDigest.isEqual(rpIdHash, expectedHash)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_rp_id_hash_invalid");
            }
        } catch (NoSuchAlgorithmException ex) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "webauthn_hash_unavailable", ex);
        }
    }

    private String normalizeUserVerificationPolicy() {
        if (webauthnUserVerification == null || webauthnUserVerification.isBlank()) {
            return "preferred";
        }
        return webauthnUserVerification.trim().toLowerCase(Locale.ROOT);
    }

    private boolean isOriginAllowed(String origin) {
        if (origin == null || origin.isBlank()) {
            return false;
        }
        return buildAllowedOrigins().stream().anyMatch(candidate -> candidate.equalsIgnoreCase(origin));
    }

    private java.util.List<String> buildAllowedOrigins() {
        java.util.Set<String> origins = new java.util.HashSet<>();
        if (webauthnAllowedOrigins != null && !webauthnAllowedOrigins.isBlank()) {
            for (String origin : webauthnAllowedOrigins.split(",")) {
                if (!origin.isBlank()) {
                    origins.add(origin.trim());
                }
            }
        }
        String rpHost = getEffectiveWebauthnRpId();
        if (rpHost != null && !rpHost.isBlank()) {
            String port = "443".equals(gatewayHttpsPort) ? "" : ":" + gatewayHttpsPort;
            origins.add("https://" + rpHost + port);
        }
        if (gatewayServerName != null && !gatewayServerName.isBlank()) {
            String port = "443".equals(gatewayHttpsPort) ? "" : ":" + gatewayHttpsPort;
            origins.add("https://" + gatewayServerName.trim() + port);
        }
        return java.util.List.copyOf(origins);
    }

    private String getEffectiveWebauthnRpId() {
        if (webauthnRpId != null && !webauthnRpId.isBlank()) {
            return webauthnRpId.trim();
        }
        try {
            java.net.URI baseDomain = new java.net.URI(backendUrlResolver.resolveBaseDomain());
            if (baseDomain.getHost() != null && !baseDomain.getHost().isBlank()) {
                return baseDomain.getHost();
            }
        } catch (Exception ignored) {
            // Fall back to the configured gateway name below.
        }
        return gatewayServerName == null || gatewayServerName.isBlank() ? "localhost" : gatewayServerName.trim();
    }

    private String normalizeCredentialId(String credentialId) {
        if (credentialId == null || credentialId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "missing_webauthn_credential");
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(credentialId);
            if (decoded.length == 0 || decoded.length > 1023) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_credential_invalid");
            }
            String canonical = Base64.getUrlEncoder().withoutPadding().encodeToString(decoded);
            if (!canonical.equals(credentialId)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_credential_invalid");
            }
            return canonical;
        } catch (IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_credential_invalid", ex);
        }
    }

    private record AssertionAuthenticatorData(long signCount) {}

    private byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "hash_error", ex);
        }
    }

    private byte[] concat(byte[] a, byte[] b) {
        // Validate array lengths to prevent integer overflow and excessive allocation
        // Max reasonable size for WebAuthn signature data is 64KB
        final int MAX_COMBINED_SIZE = 65536;
        if (a.length > MAX_COMBINED_SIZE || b.length > MAX_COMBINED_SIZE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_data_too_large");
        }
        int combinedLength = a.length + b.length;
        if (combinedLength < 0 || combinedLength > MAX_COMBINED_SIZE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "webauthn_data_too_large");
        }
        byte[] out = new byte[combinedLength];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private PublicKey decodePublicKey(String publicKeyBase64) throws Exception {
        byte[] keyBytes = decodeBase64Flexible(publicKeyBase64);
        PublicKey coseKey = decodeCosePublicKey(keyBytes);
        if (coseKey != null) {
            return coseKey;
        }
        return decodeX509PublicKey(keyBytes);
    }

    private byte[] decodeBase64Flexible(String value) {
        String normalized = value == null ? "" : value.trim();
        String padded = padBase64(normalized);
        try {
            return Base64.getUrlDecoder().decode(padded);
        } catch (IllegalArgumentException ex) {
            log.debug("Base64url decoding failed, trying standard Base64", ex);
            return Base64.getDecoder().decode(padded);
        }
    }

    private String padBase64(String value) {
        int mod = value.length() % 4;
        if (mod == 2) {
            return value + "==";
        }
        if (mod == 3) {
            return value + "=";
        }
        return value;
    }

    private PublicKey decodeCosePublicKey(byte[] keyBytes) throws Exception {
        try {
            List<DataItem> items = new CborDecoder(new ByteArrayInputStream(keyBytes)).decode();
            if (items.isEmpty() || !(items.get(0) instanceof co.nstant.in.cbor.model.Map)) {
                return null;
            }
            co.nstant.in.cbor.model.Map coseKey = (co.nstant.in.cbor.model.Map) items.get(0);
            Long keyType = getCoseLong(coseKey, 1);
            if (keyType == null) {
                return null;
            }
            if (keyType == 2L) { // EC2
                return decodeCoseEcKey(coseKey);
            }
            if (keyType == 3L) { // RSA
                return decodeCoseRsaKey(coseKey);
            }
            return null;
        } catch (CborException ex) {
            log.debug("Unable to decode COSE public key", ex);
            return null;
        }
    }

    private PublicKey decodeCoseEcKey(co.nstant.in.cbor.model.Map coseKey) throws Exception {
        byte[] x = getCoseBytes(coseKey, -2);
        byte[] y = getCoseBytes(coseKey, -3);
        if (x == null || y == null) {
            throw new IllegalArgumentException("Missing COSE EC coordinates");
        }
        ECParameterSpec params = resolveEcParameters(getCoseLong(coseKey, -1));
        ECPoint w = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
        ECPublicKeySpec spec = new ECPublicKeySpec(w, params);
        return KeyFactory.getInstance("EC").generatePublic(spec);
    }

    private PublicKey decodeCoseRsaKey(co.nstant.in.cbor.model.Map coseKey) throws Exception {
        byte[] n = getCoseBytes(coseKey, -1);
        byte[] e = getCoseBytes(coseKey, -2);
        if (n == null || e == null) {
            throw new IllegalArgumentException("Missing COSE RSA parameters");
        }
        RSAPublicKeySpec spec = new RSAPublicKeySpec(new BigInteger(1, n), new BigInteger(1, e));
        return KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    private ECParameterSpec resolveEcParameters(Long curve) throws Exception {
        String curveName;
        if (curve == null || curve == 1L) {
            curveName = "secp256r1";
        } else if (curve == 2L) {
            curveName = "secp384r1";
        } else if (curve == 3L) {
            curveName = "secp521r1";
        } else {
            throw new IllegalArgumentException("Unsupported COSE curve: " + curve);
        }
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec(curveName));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    private Long getCoseLong(co.nstant.in.cbor.model.Map coseKey, long key) {
        DataItem item = getCoseItem(coseKey, key);
        if (item instanceof UnsignedInteger unsignedInt) {
            return unsignedInt.getValue().longValue();
        }
        if (item instanceof NegativeInteger negativeInt) {
            return negativeInt.getValue().longValue();
        }
        return null;
    }

    private byte[] getCoseBytes(co.nstant.in.cbor.model.Map coseKey, long key) {
        DataItem item = getCoseItem(coseKey, key);
        if (item instanceof ByteString byteString) {
            return byteString.getBytes();
        }
        return null;
    }

    private DataItem getCoseItem(co.nstant.in.cbor.model.Map coseKey, long key) {
        DataItem keyItem = key >= 0 ? new UnsignedInteger(key) : new NegativeInteger(key);
        return coseKey.get(keyItem);
    }

    private PublicKey decodeX509PublicKey(byte[] keyBytes) throws Exception {
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        try {
            return KeyFactory.getInstance("EC").generatePublic(spec);
        } catch (Exception ex) {
            log.debug("Public key is not EC encoded", ex);
            // Fall through and try other key types.
        }
        try {
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception ex) {
            log.debug("Public key is not RSA encoded", ex);
            // Fall through to last attempt.
        }
        return KeyFactory.getInstance("Ed25519").generatePublic(spec);
    }

    private String resolveSignatureAlgorithm(PublicKey publicKey) {
        if (publicKey instanceof ECPublicKey) {
            return "SHA256withECDSA";
        }
        if (publicKey instanceof RSAPublicKey) {
            return "SHA256withRSA";
        }
        String algorithm = publicKey.getAlgorithm();
        if ("Ed25519".equalsIgnoreCase(algorithm) || "EdDSA".equalsIgnoreCase(algorithm)) {
            return "Ed25519";
        }
        throw new IllegalArgumentException("Unsupported WebAuthn public key algorithm: " + algorithm);
    }

    private String resolvePuc(String validatedSamlUser) {
        return validatedSamlUser;
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    Map<String, IntentRecord> getQueuedIntents() {
        return Map.copyOf(intents);
    }

    public Optional<IntentRecord> findByRequestId(String requestId) {
        if (requestId == null || requestId.isBlank()) {
            return Optional.empty();
        }
        IntentRecord record = intents.get(requestId);
        if (record == null) {
            record = persistenceService.findByRequestId(requestId).orElse(null);
            if (record != null && record.getRequestId() != null) {
                intents.put(record.getRequestId(), record);
                if (record.getSigner() != null && record.getNonce() != null) {
                    nonceIndex.put(buildNonceKey(record.getSigner(), record.getNonce()), record.getRequestId());
                }
            }
        }
        return Optional.ofNullable(record);
    }

    public Optional<String> findPucByReservationKey(String reservationKey) {
        String normalized = normalizeBytes32(reservationKey);
        if (normalized == null) {
            return Optional.empty();
        }

        IntentRecord record = intents.values().stream()
            .filter(intent -> normalized.equalsIgnoreCase(intent.getReservationKey()))
            .findFirst()
            .orElse(null);

        if (record == null) {
            record = persistenceService.findByReservationKey(normalized).orElse(null);
            if (record != null && record.getRequestId() != null) {
                intents.put(record.getRequestId(), record);
                if (record.getSigner() != null && record.getNonce() != null) {
                    nonceIndex.put(buildNonceKey(record.getSigner(), record.getNonce()), record.getRequestId());
                }
            }
        }

        if (record == null || isBlank(record.getPucHash())) {
            return Optional.empty();
        }
        return Optional.of(record.getPucHash());
    }

    /**
     * Updates the reservation lifecycle projection without changing the
     * intent lifecycle. Provider confirmation is a separate on-chain event
     * and must be observable by webhook consumers as such.
     */
    public void updateReservationStatusByReservationKey(String reservationKey, String reservationStatus) {
        String normalized = normalizeBytes32(reservationKey);
        if (normalized == null || reservationStatus == null || reservationStatus.isBlank()) {
            return;
        }

        IntentRecord record = intents.values().stream()
            .filter(intent -> normalized.equalsIgnoreCase(intent.getReservationKey()))
            .findFirst()
            .orElse(null);
        if (record == null) {
            record = persistenceService.findByReservationKey(normalized).orElse(null);
            if (record != null && record.getRequestId() != null) {
                intents.put(record.getRequestId(), record);
            }
        }
        if (record == null || reservationStatus.equalsIgnoreCase(record.getReservationStatus())) {
            return;
        }

        record.setReservationStatus(reservationStatus.toLowerCase(Locale.ROOT));
        persistenceService.upsert(record);
        webhookService.notify(record);
    }

    public void markInProgress(IntentRecord record) {
        record.setStatus(IntentStatus.IN_PROGRESS);
        persistenceService.upsert(record);
    }

    public void markQueued(IntentRecord record) {
        record.setStatus(IntentStatus.QUEUED);
        persistenceService.upsert(record);
    }

    public void markPendingRegistration(IntentRecord record) {
        record.setStatus(IntentStatus.AUTHORIZED_PENDING_REGISTRATION);
        persistenceService.upsert(record);
    }

    public void markExecuted(IntentRecord record, String txHash, Long blockNumber, String labId, String reservationKey) {
        markExecuted(record, txHash, blockNumber, labId, reservationKey, null);
    }

    public void markExecuted(
        IntentRecord record,
        String txHash,
        Long blockNumber,
        String labId,
        String reservationKey,
        String reservationStatus
    ) {
        record.setStatus(IntentStatus.EXECUTED);
        record.setTxHash(txHash);
        record.setBlockNumber(blockNumber);
        if (labId != null) {
            record.setLabId(labId);
        }
        if (reservationKey != null) {
            record.setReservationKey(reservationKey);
        }
        if (reservationStatus != null && !reservationStatus.isBlank()) {
            record.setReservationStatus(reservationStatus);
        }
        record.clearExecutionPayload();
        persistenceService.upsert(record);
        webhookService.notify(record);
    }

    public void markFailed(IntentRecord record, String reason) {
        markFailed(record, reason, null, null);
    }

    public void markFailed(IntentRecord record, String reason, String txHash, Long blockNumber) {
        record.setStatus(IntentStatus.FAILED);
        record.setReason(reason);
        record.setError(reason);
        if (txHash != null && !txHash.isBlank()) {
            record.setTxHash(txHash);
        }
        if (blockNumber != null) {
            record.setBlockNumber(blockNumber);
        }
        record.clearExecutionPayload();
        persistenceService.upsert(record);
        webhookService.notify(record);
    }

    public void updateFromOnChain(String requestId, String status, String txHash, Long blockNumber, String labId, String reservationKey, String reason) {
        updateFromOnChain(requestId, status, txHash, blockNumber, labId, reservationKey, null, null, reason);
    }

    public void updateFromOnChain(
        String requestId,
        String status,
        String txHash,
        Long blockNumber,
        String labId,
        String reservationKey,
        String pucHash,
        String reason
    ) {
        updateFromOnChain(requestId, status, txHash, blockNumber, labId, reservationKey, pucHash, null, reason);
    }

    public void updateFromOnChain(
        String requestId,
        String status,
        String txHash,
        Long blockNumber,
        String labId,
        String reservationKey,
        String pucHash,
        String reservationStatus,
        String reason
    ) {
        IntentRecord record = intents.computeIfAbsent(requestId, key -> new IntentRecord(requestId, null, null));
        record.setStatus(mapWireStatus(status));
        record.setTxHash(txHash);
        record.setBlockNumber(blockNumber);
        if (labId != null) {
            record.setLabId(labId);
        }
        if (reservationKey != null) {
            record.setReservationKey(reservationKey);
        }
        if (pucHash != null && pucHash.matches("0x[0-9a-fA-F]{64}")) {
            record.setPucHash(PucHashUtil.normalizeBytes32(pucHash));
        }
        if (reservationStatus != null && !reservationStatus.isBlank()) {
            record.setReservationStatus(reservationStatus);
        }
        record.setReason(reason);
        record.setError(reason);
        if (record.getStatus() == IntentStatus.EXECUTED
            || record.getStatus() == IntentStatus.FAILED
            || record.getStatus() == IntentStatus.REJECTED) {
            record.clearExecutionPayload();
        }
        persistenceService.upsert(record);
        webhookService.notify(record);
    }

    /**
     * Reads the reservation lifecycle independently from the intent lifecycle.
     * A successful intent transaction only proves that the registered operation
     * was consumed; the reservation state remains authoritative on-chain.
     */
    String resolveReservationStatus(IntentRecord record) {
        if (record == null) {
            return null;
        }
        if (!isReservationAction(record.getAction())) {
            // Event recovery can reconstruct a record before its action
            // metadata is available. In that case an explicitly observed
            // lifecycle state is still useful, but never invent one.
            return record.getAction() == null ? record.getReservationStatus() : null;
        }
        if (record.getStatus() != IntentStatus.EXECUTED && record.getReservationStatus() == null) {
            return null;
        }

        String reservationKey = normalizeBytes32(record.getReservationKey());
        if (reservationKey == null) {
            return "unknown";
        }

        try {
            Web3j web3j = walletService.getWeb3jInstance();
            Diamond diamond = Diamond.load(
                contractAddress,
                web3j,
                new ReadonlyTransactionManager(web3j, contractAddress),
                new StaticGasProvider(BigInteger.ZERO, BigInteger.ZERO)
            );
            Diamond.Reservation reservation = diamond.getReservation(Numeric.hexStringToByteArray(reservationKey)).send();
            if (reservation == null || reservation.status == null) {
                return "unknown";
            }
            return reservationStatusName(reservation.status);
        } catch (Exception ex) {
            log.debug(
                "Unable to resolve reservation state for intent {}: {}",
                LogSanitizer.maskIdentifier(record.getRequestId()),
                LogSanitizer.sanitize(ex.getMessage())
            );
            // A persisted non-confirmed state is safe to retain during a
            // transient read outage. Never retain CONFIRMED without a fresh
            // chain read, because that would recreate the original bug.
            String persisted = record.getReservationStatus();
            return isConfirmedReservationStatus(persisted) ? "unknown" :
                (persisted == null || persisted.isBlank() ? "unknown" : persisted);
        }
    }

    private boolean isReservationAction(String action) {
        IntentAction intentAction = IntentAction.fromWireValue(action).orElse(null);
        return intentAction != null && intentAction.usesReservationPayload();
    }

    private String reservationStatusName(BigInteger status) {
        if (status == null) return "unknown";
        return switch (status.intValue()) {
            case 0 -> "pending";
            case 1 -> "confirmed";
            case 2 -> "access_authorized";
            case 3 -> "settled";
            case 4 -> "cancelled";
            default -> "unknown";
        };
    }

    private boolean isConfirmedReservationStatus(String status) {
        if (status == null) return false;
        return switch (status.toLowerCase(Locale.ROOT)) {
            case "confirmed", "access_authorized", "settled", "collected" -> true;
            default -> false;
        };
    }

    private IntentStatus mapWireStatus(String status) {
        if (status == null) {
            return IntentStatus.FAILED;
        }
        return switch (status.toLowerCase()) {
            case "queued" -> IntentStatus.QUEUED;
            case "authorized_pending_registration" -> IntentStatus.AUTHORIZED_PENDING_REGISTRATION;
            case "in_progress" -> IntentStatus.IN_PROGRESS;
            case "executed" -> IntentStatus.EXECUTED;
            case "failed" -> IntentStatus.FAILED;
            case "rejected" -> IntentStatus.REJECTED;
            default -> IntentStatus.FAILED;
        };
    }

    private String serializePayload(Object payload) {
        try {
            return objectMapper.writeValueAsString(payload);
        } catch (Exception ex) {
            log.debug("Unable to serialize intent payload", ex);
            return null;
        }
    }

    private void clearTransientIdentityMaterial(IntentSubmission submission) {
        if (submission == null) {
            return;
        }
        submission.setInstitutionalSessionToken(null);
        submission.setWebauthnCredentialId(null);
        submission.setWebauthnClientDataJSON(null);
        submission.setWebauthnAuthenticatorData(null);
        submission.setWebauthnSignature(null);
        submission.setSignature(null);
        submission.setTypedData(null);
    }
}
