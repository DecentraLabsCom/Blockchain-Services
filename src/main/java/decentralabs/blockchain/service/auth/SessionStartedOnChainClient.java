package decentralabs.blockchain.service.auth;

import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.PendingNonceFastRawTransactionManager;
import decentralabs.blockchain.service.wallet.WalletService;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.FunctionReturnDecoder;
import org.web3j.abi.TypeReference;
import org.web3j.abi.datatypes.Address;
import org.web3j.abi.datatypes.Bool;
import org.web3j.abi.datatypes.DynamicBytes;
import org.web3j.abi.datatypes.DynamicStruct;
import org.web3j.abi.datatypes.Function;
import org.web3j.abi.datatypes.Type;
import org.web3j.abi.datatypes.Utf8String;
import org.web3j.abi.datatypes.generated.Bytes32;
import org.web3j.abi.datatypes.generated.Uint64;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.crypto.RawTransaction;
import org.web3j.crypto.TransactionEncoder;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthCall;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.EthSendTransaction;
import org.web3j.tx.TransactionManager;
import org.web3j.utils.Numeric;

@Service
@RequiredArgsConstructor
@Slf4j
public class SessionStartedOnChainClient {
    public enum TransactionState { PENDING, SUCCEEDED, FAILED }

    public static class SessionStartedPreflightException extends RuntimeException {
        private final boolean observationAlreadyUsed;
        private final boolean startedAtInFuture;

        public SessionStartedPreflightException(String message) {
            super(message);
            String normalizedMessage = message == null ? "" : message.toLowerCase(Locale.ROOT);
            this.observationAlreadyUsed = normalizedMessage.contains("session already used");
            this.startedAtInFuture = normalizedMessage.contains("startedat in future");
        }

        public boolean observationAlreadyUsed() {
            return observationAlreadyUsed;
        }

        public boolean startedAtInFuture() {
            return startedAtInFuture;
        }
    }

    private final WalletService walletService;
    private final InstitutionalWalletService institutionalWalletService;
    private final SessionStartedAttestationSigner signer;

    @Value("${contract.address}")
    private String contractAddress;

    @Value("${ethereum.gas.limit.session-started:1000000}")
    private BigInteger gasLimit;

    @Value("${ethereum.gas.price.default:1}")
    private BigInteger gasPriceGwei;

    @Value("${session.attestation.publisher.nonce-replacement-gas-bump-percent:15}")
    private int nonceReplacementGasBumpPercent;

    public boolean hasSessionStarted(String reservationKey) {
        Web3j web3j = walletService.getWeb3jInstance();
        Function function = new Function(
            "hasReservationSessionStarted",
            List.of(new Bytes32(toBytes32(reservationKey))),
            List.of(new TypeReference<Bool>() { })
        );
        String encoded = FunctionEncoder.encode(function);
        try {
            EthCall response = web3j.ethCall(
                Transaction.createEthCallTransaction(null, contractAddress, encoded),
                DefaultBlockParameterName.LATEST
            ).send();
            if (response == null) {
                throw new IllegalStateException("empty eth_call response");
            }
            if (response.hasError()) {
                throw new IllegalStateException(response.getError().getMessage());
            }
            @SuppressWarnings("unchecked")
            List<Type<?>> decoded = (List<Type<?>>) (List<?>) FunctionReturnDecoder.decode(
                response.getValue(),
                function.getOutputParameters()
            );
            return !decoded.isEmpty() && Boolean.TRUE.equals(decoded.getFirst().getValue());
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to query SessionStarted status: " + ex.getMessage(), ex);
        }
    }

    public String signerAddress() {
        return institutionalWalletService.getInstitutionalCredentials().getAddress();
    }

    /** Returns the chain currently served by the RPC used for attestation publication. */
    public BigInteger connectedChainId() {
        try {
            EthChainId response = walletService.getWeb3jInstance().ethChainId().send();
            if (response == null || response.getChainId() == null || response.getChainId().signum() <= 0) {
                throw new IllegalStateException("RPC returned no valid SessionStarted chainId");
            }
            return response.getChainId();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to resolve SessionStarted publication chainId", ex);
        }
    }

    /**
     * Runs the exact markSessionStarted call as an eth_call before allocating
     * a nonce and broadcasting. The contract performs the authoritative
     * identity check against the gatewayId, sessionId and accessType hashes.
     */
    public void validateSessionStartedPreflight(SessionStartedOnChainSubmission submission) {
        validate(submission);
        Web3j web3j = walletService.getWeb3jInstance();
        long chainId = getChainId(web3j);
        validateDomainChainId(chainId);
        Credentials credentials = institutionalWalletService.getInstitutionalCredentials();
        String encoded = FunctionEncoder.encode(sessionStartedFunction(submission));
        try {
            EthCall response = web3j.ethCall(
                Transaction.createEthCallTransaction(credentials.getAddress(), contractAddress, encoded),
                DefaultBlockParameterName.LATEST
            ).send();
            if (response == null) {
                throw new IllegalStateException("RPC returned no SessionStarted preflight response");
            }
            if (response.hasError()) {
                String message = response.getError() != null && response.getError().getMessage() != null
                    ? response.getError().getMessage() : "contract_reverted";
                throw new SessionStartedPreflightException(
                    "SessionStarted preflight reverted: " + message
                );
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to run SessionStarted preflight eth_call: " + ex.getMessage(), ex);
        }
    }

    public InstitutionalWalletTransactionDispatcher.PreparedTransaction prepareSessionStarted(
        SessionStartedOnChainSubmission submission,
        BigInteger transactionNonce,
        int replacementAttempt
    ) {
        return prepareSessionStarted(submission, transactionNonce, replacementAttempt, null);
    }

    public InstitutionalWalletTransactionDispatcher.PreparedTransaction prepareSessionStarted(
        SessionStartedOnChainSubmission submission,
        BigInteger transactionNonce,
        int replacementAttempt,
        BigInteger originalGasPriceWei
    ) {
        validate(submission);
        if (transactionNonce == null || transactionNonce.signum() < 0) {
            throw new IllegalArgumentException("SessionStarted transaction nonce is required");
        }
        Credentials credentials = institutionalWalletService.getInstitutionalCredentials();
        Web3j web3j = walletService.getWeb3jInstance();
        long chainId = getChainId(web3j);
        validateDomainChainId(chainId);
        Function function = sessionStartedFunction(submission);
        BigInteger gasPriceWei = gasPriceWeiForReplacement(replacementAttempt, originalGasPriceWei);
        RawTransaction raw = RawTransaction.createTransaction(
            transactionNonce,
            gasPriceWei,
            gasLimit,
            contractAddress,
            BigInteger.ZERO,
            FunctionEncoder.encode(function)
        );
        String rawHex = Numeric.toHexString(TransactionEncoder.signMessage(raw, chainId, credentials));
        return new InstitutionalWalletTransactionDispatcher.PreparedTransaction(
            rawHex,
            Hash.sha3(rawHex),
            gasPriceWei
        );
    }

    public String broadcastSignedRawTransaction(String rawTransaction) {
        if (rawTransaction == null || rawTransaction.isBlank()) {
            throw new IllegalArgumentException("Signed raw transaction is required");
        }
        try {
            EthSendTransaction response = walletService.getWeb3jInstance()
                .ethSendRawTransaction(rawTransaction).send();
            if (response == null) {
                throw new IllegalStateException("RPC returned no transaction response");
            }
            if (response.hasError()) {
                String message = response.getError() != null ? response.getError().getMessage() : "broadcast_failed";
                String normalized = message == null ? "" : message.toLowerCase();
                if (!normalized.contains("already known") && !normalized.contains("known transaction")) {
                    throw new IllegalStateException("Transaction broadcast failed: " + message);
                }
            }
            String expectedHash = Hash.sha3(rawTransaction);
            String returnedHash = response.getTransactionHash();
            if (returnedHash != null && !returnedHash.isBlank()
                && !returnedHash.equalsIgnoreCase(expectedHash)) {
                throw new IllegalStateException("Node returned a hash different from the signed transaction");
            }
            return expectedHash;
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to broadcast signed SessionStarted transaction", ex);
        }
    }

    public String markSessionStarted(
        SessionStartedOnChainSubmission submission,
        BigInteger transactionNonce,
        int replacementAttempt
    ) {
        validate(submission);
        if (transactionNonce == null || transactionNonce.signum() < 0) {
            throw new IllegalArgumentException("SessionStarted transaction nonce is required");
        }

        Credentials credentials = institutionalWalletService.getInstitutionalCredentials();
        Web3j web3j = walletService.getWeb3jInstance();
        long chainId = getChainId(web3j);
        validateDomainChainId(chainId);
        TransactionManager txManager = new PendingNonceFastRawTransactionManager(
            web3j, credentials, chainId, transactionNonce
        );

        Function function = new Function(
            "markSessionStarted",
            List.of(new DynamicStruct(
                new Address(normalizeAddress(submission.signerAddress())),
                new Bytes32(toBytes32(submission.reservationKey())),
                new Utf8String(nullToEmpty(submission.labId())),
                new Bytes32(toBytes32(submission.pucHash())),
                new Bytes32(hashUtf8String(submission.gatewayId())),
                new Bytes32(hashUtf8String(submission.sessionId())),
                new Bytes32(hashUtf8String(submission.accessType())),
                new Uint64(BigInteger.valueOf(submission.startedAt())),
                new Bytes32(toBytes32(submission.nonce())),
                new Bytes32(toBytes32(submission.credentialHash())),
                new Bytes32(toBytes32(submission.clientProofHash())),
                new DynamicBytes(Numeric.hexStringToByteArray(submission.signature()))
            )),
            List.of()
        );

        String encoded = FunctionEncoder.encode(function);
        EthSendTransaction tx;
        try {
            tx = txManager.sendTransaction(
                toWei(gasPriceForReplacement(replacementAttempt)),
                gasLimit,
                contractAddress,
                encoded,
                BigInteger.ZERO
            );
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to send SessionStarted transaction: " + ex.getMessage(), ex);
        }

        String txHash = tx.getTransactionHash();
        if (txHash == null || tx.hasError()) {
            String error = tx.getError() != null ? tx.getError().getMessage() : "tx_hash_missing";
            throw new IllegalStateException("SessionStarted transaction failed: " + error);
        }

        return txHash;
    }

    private Function sessionStartedFunction(SessionStartedOnChainSubmission submission) {
        return new Function(
            "markSessionStarted",
            List.of(new DynamicStruct(
                new Address(normalizeAddress(submission.signerAddress())),
                new Bytes32(toBytes32(submission.reservationKey())),
                new Utf8String(nullToEmpty(submission.labId())),
                new Bytes32(toBytes32(submission.pucHash())),
                new Bytes32(hashUtf8String(submission.gatewayId())),
                new Bytes32(hashUtf8String(submission.sessionId())),
                new Bytes32(hashUtf8String(submission.accessType())),
                new Uint64(BigInteger.valueOf(submission.startedAt())),
                new Bytes32(toBytes32(submission.nonce())),
                new Bytes32(toBytes32(submission.credentialHash())),
                new Bytes32(toBytes32(submission.clientProofHash())),
                new DynamicBytes(Numeric.hexStringToByteArray(submission.signature()))
            )),
            List.of()
        );
    }

    public TransactionState transactionState(String txHash) {
        try {
            return transactionStateStrict(txHash);
        } catch (RuntimeException ex) {
            log.warn("Unable to inspect SessionStarted transaction {}: {}", txHash, ex.getMessage());
            return TransactionState.PENDING;
        }
    }

    public TransactionState transactionStateStrict(String txHash) {
        if (txHash == null || !txHash.matches("^0x[0-9a-fA-F]{64}$")) {
            throw new IllegalArgumentException("Invalid SessionStarted transaction hash");
        }
        try {
            var response = walletService.getWeb3jInstance().ethGetTransactionReceipt(txHash).send();
            if (response == null) {
                throw new IllegalStateException("Node returned no SessionStarted receipt response");
            }
            if (response.hasError()) {
                throw new IllegalStateException("RPC returned an error while reading SessionStarted receipt: "
                    + response.getError().getMessage());
            }
            if (response.getTransactionReceipt().isEmpty()) {
                return TransactionState.PENDING;
            }
            return response.getTransactionReceipt().get().isStatusOK()
                ? TransactionState.SUCCEEDED : TransactionState.FAILED;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to inspect SessionStarted transaction", ex);
        }
    }

    public boolean transactionVisible(String txHash) {
        if (txHash == null || !txHash.matches("^0x[0-9a-fA-F]{64}$")) {
            throw new IllegalArgumentException("Invalid SessionStarted transaction hash");
        }
        try {
            var response = walletService.getWeb3jInstance().ethGetTransactionByHash(txHash).send();
            if (response == null) {
                throw new IllegalStateException("Node returned no transaction lookup response");
            }
            if (response.hasError()) {
                throw new IllegalStateException("RPC returned an error while reading SessionStarted visibility: "
                    + response.getError().getMessage());
            }
            return response.getTransaction().isPresent();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to inspect SessionStarted transaction visibility", ex);
        }
    }

    public BigInteger pendingNonce(String walletAddress) {
        try {
            var response = walletService.getWeb3jInstance().ethGetTransactionCount(
                walletAddress, DefaultBlockParameterName.PENDING
            ).send();
            if (response == null || response.getTransactionCount() == null) {
                throw new IllegalStateException("Node returned no pending nonce");
            }
            return response.getTransactionCount();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to read SessionStarted signer pending nonce", ex);
        }
    }

    private long getChainId(Web3j web3j) {
        try {
            EthChainId id = web3j.ethChainId().send();
            if (id == null || id.getChainId() == null) {
                return 0L;
            }
            return id.getChainId().longValue();
        } catch (Exception ex) {
            throw new IllegalStateException("RPC could not resolve chainId for SessionStarted publication", ex);
        }
    }

    private void validateDomainChainId(long connectedChainId) {
        if (connectedChainId <= 0L) {
            throw new IllegalStateException("Unable to verify connected chainId for SessionStarted publication");
        }
        long domainChainId = signer.getDomainChainId();
        if (domainChainId != connectedChainId) {
            throw new IllegalStateException(
                "SessionStarted domain chainId " + domainChainId
                    + " does not match connected chainId " + connectedChainId
            );
        }
    }

    private void validate(SessionStartedOnChainSubmission submission) {
        if (submission == null) {
            throw new IllegalArgumentException("SessionStarted submission is required");
        }
        requireText(submission.reservationKey(), "reservationKey");
        requireText(submission.labId(), "labId");
        requireText(submission.pucHash(), "pucHash");
        requireText(submission.signerAddress(), "signerAddress");
        requireText(submission.sessionId(), "sessionId");
        requireText(submission.accessType(), "accessType");
        requireText(submission.nonce(), "nonce");
        requireText(submission.credentialHash(), "credentialHash");
        requireText(submission.signature(), "signature");
    }

    private void requireText(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("SessionStarted " + field + " is required");
        }
    }

    private BigInteger toWei(BigInteger gwei) {
        if (gwei == null) {
            return BigInteger.ZERO;
        }
        return org.web3j.utils.Convert.toWei(gwei.toString(), org.web3j.utils.Convert.Unit.GWEI).toBigInteger();
    }

    private BigInteger gasPriceForReplacement(int replacementAttempt) {
        BigInteger base = gasPriceGwei != null ? gasPriceGwei : BigInteger.ZERO;
        int attempts = Math.max(0, replacementAttempt);
        int bumpPercent = Math.max(0, nonceReplacementGasBumpPercent);
        BigInteger multiplier = BigInteger.valueOf(100L + (long) attempts * bumpPercent);
        return base.multiply(multiplier).add(BigInteger.valueOf(99)).divide(BigInteger.valueOf(100));
    }

    private BigInteger gasPriceWeiForReplacement(int replacementAttempt, BigInteger originalGasPriceWei) {
        BigInteger original = originalGasPriceWei != null && originalGasPriceWei.signum() > 0
            ? originalGasPriceWei : toWei(gasPriceForReplacement(0));
        int attempts = Math.max(0, replacementAttempt);
        int bumpPercent = Math.max(0, nonceReplacementGasBumpPercent);
        BigInteger multiplier = BigInteger.valueOf(100L + (long) attempts * bumpPercent);
        return original.multiply(multiplier).add(BigInteger.valueOf(99)).divide(BigInteger.valueOf(100));
    }

    private byte[] toBytes32(String hex) {
        if (hex == null || hex.isBlank()) {
            return new byte[32];
        }
        byte[] raw = Numeric.hexStringToByteArray(hex);
        if (raw.length == 32) {
            return raw;
        }
        byte[] out = new byte[32];
        int start = 32 - raw.length;
        if (start < 0) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, start, raw.length);
        }
        return out;
    }

    private String normalizeAddress(String address) {
        String clean = Numeric.cleanHexPrefix(address == null ? "" : address.trim());
        if (clean.length() > 40) {
            clean = clean.substring(clean.length() - 40);
        }
        if (clean.length() < 40) {
            clean = "0".repeat(40 - clean.length()) + clean;
        }
        return "0x" + clean.toLowerCase();
    }

    private String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private byte[] hashUtf8String(String value) {
        return Hash.sha3(nullToEmpty(value).getBytes(StandardCharsets.UTF_8));
    }
}
