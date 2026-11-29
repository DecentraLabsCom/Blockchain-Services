package decentralabs.blockchain.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.web3j.abi.FunctionEncoder;
import org.web3j.abi.datatypes.Function;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;

/** Keeps the generated Java wrapper aligned with the checked-in Diamond ABI. */
class DiamondPublicApiAbiTest {

    private static final String ADDRESS = "0x1234567890123456789012345678901234567890";
    private static final byte[] BYTES32 = new byte[32];
    private static final BigInteger ONE = BigInteger.ONE;

    @Test
    void publicReadAndWriteCallsUseSelectorsFromTheCheckedInDiamondAbi() throws Exception {
        Diamond diamond = Diamond.load(ADDRESS, mock(Web3j.class), mock(TransactionManager.class), mock(ContractGasProvider.class));
        List<ApiCall> calls = new ArrayList<>();

        calls.add(call("getProviderAuthURI(address)", diamond.getProviderAuthURI(ADDRESS)));
        calls.add(call("getIntent(bytes32)", diamond.getIntent(BYTES32)));
        calls.add(call("getAuthorizedBackend(address)", diamond.getAuthorizedBackend(ADDRESS)));
        calls.add(call("findReservationAt(uint256,uint32)", diamond.findReservationAt(ONE, ONE)));
        calls.add(call("getReservation(bytes32)", diamond.getReservation(BYTES32)));
        calls.add(call("ownerOf(uint256)", diamond.ownerOf(ONE)));
        calls.add(call("ownerOf(uint256)", diamond.ownerOfAtBlock(ONE, ONE)));
        calls.add(call("getReservationById(bytes32)", diamond.getReservationByIdAtBlock(BYTES32, ONE)));
        calls.add(call("getReservationPucHash(bytes32)", diamond.getReservationPucHash(BYTES32)));
        calls.add(call("hasReservationSessionStarted(bytes32)", diamond.hasReservationSessionStarted(BYTES32)));
        calls.add(call("getPucHash(uint256)", diamond.getPucHash(ONE)));
        calls.add(call("reservationsOf(address)", diamond.reservationsOf(ADDRESS)));
        calls.add(call("reservationKeyOfUserByIndex(address,uint256)", diamond.reservationKeyOfUserByIndex(ADDRESS, ONE)));
        calls.add(call("getActiveReservationKeyForUser(uint256,address)", diamond.getActiveReservationKeyForUser(ONE, ADDRESS)));
        calls.add(call("getReservationsOfToken(uint256)", diamond.getReservationsOfToken(ONE)));
        calls.add(call("getReservationOfTokenByIndex(uint256,uint256)", diamond.getReservationOfTokenByIndex(ONE, ONE)));
        calls.add(call("getReservationsOfTokenPaginated(uint256,uint256,uint256)", diamond.getReservationsOfTokenPaginated(ONE, BigInteger.ZERO, BigInteger.TEN)));
        calls.add(call("getConcurrentReservationCount(uint256,uint32,uint32)", diamond.getConcurrentReservationCount(ONE, ONE, BigInteger.TEN)));
        calls.add(call("getInstitutionalUserActiveReservationKey(address,bytes32,uint256)", diamond.getInstitutionalUserActiveReservationKey(ADDRESS, BYTES32, ONE)));
        calls.add(call("confirmInstitutionalReservationRequestWithPucHash(address,bytes32,bytes32)", diamond.confirmInstitutionalReservationRequestWithPucHash(ADDRESS, BYTES32, "0x01")));
        calls.add(call("cancelInstitutionalBookingWithPucHash(address,bytes32,bytes32)", diamond.cancelInstitutionalBookingWithPucHash(ADDRESS, BYTES32, "0x01")));
        calls.add(call("denyReservationRequest(bytes32)", diamond.denyReservationRequest(BYTES32)));
        calls.add(call("cancelConfirmedBookingByProvider(bytes32,uint8)", diamond.cancelConfirmedBookingByProvider(BYTES32, ONE)));
        calls.add(call("addLabWithPucHash(string,uint96,string,string,uint8,bytes32)", diamond.addLabWithPucHash("uri", ONE, "access", "key", ONE, "0x01")));
        calls.add(call("addAndListLabWithPucHash(string,uint96,string,string,uint8,bytes32)", diamond.addAndListLabWithPucHash("uri", ONE, "access", "key", ONE, "0x01")));
        calls.add(call("updateLab(uint256,string,uint96,string,string,uint8)", diamond.updateLab(ONE, "uri", ONE, "access", "key", ONE)));
        calls.add(call("listLab(uint256)", diamond.listLab(ONE)));
        calls.add(call("unlistLab(uint256)", diamond.unlistLab(ONE)));
        calls.add(call("deleteLab(uint256)", diamond.deleteLab(ONE)));
        calls.add(call("isLabListed(uint256)", diamond.isLabListed(ONE)));
        calls.add(call("setTokenURI(uint256,string)", diamond.setTokenURI(ONE, "uri")));
        calls.add(call("getLab(uint256)", diamond.getLab(ONE)));
        calls.add(call("getLab(uint256)", diamond.getLabAtBlock(ONE, ONE)));
        calls.add(call("getSchacHomeOrganizationBackend(string)", diamond.getSchacHomeOrganizationBackend("example.edu")));
        calls.add(call("getRegisteredSchacHomeOrganizations(address)", diamond.getRegisteredSchacHomeOrganizations(ADDRESS)));
        calls.add(call("submitProviderSettlementClaim(bytes32,uint256,uint256,bytes32,bytes32)", diamond.submitProviderSettlementClaim(BYTES32, ONE, ONE, BYTES32, BYTES32)));
        calls.add(call("approveProviderSettlementClaim(bytes32,bytes32)", diamond.approveProviderSettlementClaim(BYTES32, BYTES32)));
        calls.add(call("recordProviderSettlementClaimPayment(bytes32,bytes32,bytes32)", diamond.recordProviderSettlementClaimPayment(BYTES32, BYTES32, BYTES32)));
        calls.add(call("disputeSettlementBatch(bytes32,bytes32)", diamond.disputeSettlementBatch(BYTES32, BYTES32)));
        calls.add(call("reverseSettlementBatch(bytes32,bytes32)", diamond.reverseSettlementBatch(BYTES32, BYTES32)));
        calls.add(call("disputeSettlementClaim(bytes32,bytes32)", diamond.disputeSettlementClaim(BYTES32, BYTES32)));
        calls.add(call("reverseSettlementClaim(bytes32,bytes32)", diamond.reverseSettlementClaim(BYTES32, BYTES32)));
        calls.add(call("emergencyCheckIn(bytes32,uint8)", diamond.emergencyCheckIn(BYTES32, ONE)));
        calls.add(call("reviewEmergencyCheckIn(bytes32)", diamond.reviewEmergencyCheckIn(BYTES32)));
        calls.add(call("getEmergencyCheckInReview(bytes32)", diamond.getEmergencyCheckInReview(BYTES32)));
        calls.add(call("checkInReservationWithSignature(bytes32,address,bytes32,uint64,bytes)",
            diamond.checkInReservationWithSignature(BYTES32, ADDRESS, BYTES32, ONE, new byte[] {1})));
        calls.add(call("getProviderSettlementClaim(bytes32)", diamond.getProviderSettlementClaim(BYTES32)));
        calls.add(call("getProviderSettlementClaimApprovalReferenceHash(bytes32)", diamond.getProviderSettlementClaimApprovalReferenceHash(BYTES32)));
        calls.add(call("getLatestProviderSettlementBatch(uint256)", diamond.getLatestProviderSettlementBatch(ONE)));
        calls.add(call("getProviderSettlementBatch(bytes32)", diamond.getProviderSettlementBatch(BYTES32)));

        List<String> checkedInSignatures = checkedInSignatures();
        for (ApiCall call : calls) {
            assertThat(checkedInSignatures).as("Diamond ABI contains %s", call.signature()).contains(call.signature());
            assertThat(call.call().encodeFunctionCall().substring(0, 10))
                .as("selector for %s", call.signature())
                .isEqualTo(selector(call.signature()));
        }
    }

    @Test
    void staticGovernanceAndCreditBuildersAlsoMatchTheCheckedInAbi() throws Exception {
        List<ApiFunction> functions = List.of(
            function("authorizeBackend(address)", Diamond.authorizeBackendFunction(ADDRESS)),
            function("revokeBackend()", Diamond.revokeBackendFunction()),
            function("adminResetBackend(address,address)", Diamond.adminResetBackendFunction(ADDRESS, ADDRESS)),
            function("setInstitutionalUserLimit(uint256)", Diamond.setInstitutionalUserLimitFunction(ONE)),
            function("setInstitutionalSpendingPeriod(uint256)", Diamond.setInstitutionalSpendingPeriodFunction(ONE)),
            function("resetInstitutionalSpendingPeriod()", Diamond.resetInstitutionalSpendingPeriodFunction()),
            function("totalBalanceOf(address)", Diamond.totalBalanceOfFunction(ADDRESS)),
            function("availableBalanceOf(address)", Diamond.availableBalanceOfFunction(ADDRESS)),
            function("lockedBalanceOf(address)", Diamond.lockedBalanceOfFunction(ADDRESS)),
            function("getCreditLots(address,uint256,uint256)", Diamond.getCreditLotsFunction(ADDRESS, BigInteger.ZERO, BigInteger.TEN)),
            function("getCreditMovements(address,uint256,uint256)", Diamond.getCreditMovementsFunction(ADDRESS, BigInteger.ZERO, BigInteger.TEN)),
            function("requestProviderPayout(uint256,uint256)", Diamond.requestProviderPayoutFunction(ONE, ONE)),
            function("finalizeEligibleReservations(uint256,uint256)", Diamond.finalizeEligibleReservationsFunction(ONE, ONE)),
            function("getLabFinalizationStatus(uint256)", Diamond.getLabFinalizationStatusFunction(ONE)),
            function("emergencyCheckIn(bytes32,uint8)", Diamond.emergencyCheckInFunction(BYTES32, ONE)),
            function("reviewEmergencyCheckIn(bytes32)", Diamond.reviewEmergencyCheckInFunction(BYTES32)),
            function("getEmergencyCheckInReview(bytes32)", Diamond.getEmergencyCheckInReviewFunction(BYTES32)),
            function("disputeSettlementBatch(bytes32,bytes32)", Diamond.disputeSettlementBatchFunction(BYTES32, BYTES32)),
            function("reverseSettlementBatch(bytes32,bytes32)", Diamond.reverseSettlementBatchFunction(BYTES32, BYTES32)),
            function("disputeSettlementClaim(bytes32,bytes32)", Diamond.disputeSettlementClaimFunction(BYTES32, BYTES32)),
            function("reverseSettlementClaim(bytes32,bytes32)", Diamond.reverseSettlementClaimFunction(BYTES32, BYTES32)),
            function("cancelConfirmedBookingByProvider(bytes32,uint8)", Diamond.cancelConfirmedBookingByProviderFunction(BYTES32, ONE)),
            function("transitionProviderReceivableState(uint256,uint8,uint8,uint256,bytes32)",
                Diamond.transitionProviderReceivableStateFunction(ONE, BigInteger.ZERO, ONE, ONE, BYTES32))
        );

        List<String> checkedInSignatures = checkedInSignatures();
        for (ApiFunction function : functions) {
            assertThat(checkedInSignatures).as("Diamond ABI contains %s", function.signature()).contains(function.signature());
            assertThat(FunctionEncoder.encode(function.function()).substring(0, 10))
                .as("selector for %s", function.signature())
                .isEqualTo(selector(function.signature()));
        }
    }

    private ApiCall call(String signature, RemoteFunctionCall<?> call) {
        return new ApiCall(signature, call);
    }

    private ApiFunction function(String signature, Function function) {
        return new ApiFunction(signature, function);
    }

    private String selector(String signature) {
        return Hash.sha3String(signature).substring(0, 10);
    }

    private List<String> checkedInSignatures() throws Exception {
        JsonNode abi = new ObjectMapper().readTree(Files.readString(Path.of("abi", "Diamond.json")));
        List<String> signatures = new ArrayList<>();
        for (JsonNode item : abi) {
            if (!"function".equals(item.path("type").asText())) {
                continue;
            }
            List<String> inputTypes = new ArrayList<>();
            for (JsonNode input : item.path("inputs")) {
                inputTypes.add(input.path("type").asText());
            }
            signatures.add(item.path("name").asText() + "(" + String.join(",", inputTypes) + ")");
        }
        return signatures;
    }

    private record ApiCall(String signature, RemoteFunctionCall<?> call) {}
    private record ApiFunction(String signature, Function function) {}
}
