package decentralabs.blockchain.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import org.mockito.ArgumentCaptor;
import org.junit.jupiter.api.Test;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameter;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthCall;
import org.web3j.tx.ReadonlyTransactionManager;
import org.web3j.tx.gas.StaticGasProvider;

class DiamondHistoricalReadTest {

    private static final String ADDRESS = "0x1234567890123456789012345678901234567890";

    @Test
    void decodesNestedLabConfigurationFromTheRequestedHistoricalBlock() throws Exception {
        Web3j web3j = mock(Web3j.class);
        String result = encodeLab(BigInteger.valueOf(42), "ipfs://model", "https://gateway/model", "fmu://asset");
        stubCall(web3j, result);
        Diamond diamond = load(web3j);

        Diamond.Lab actual = diamond.getLabAtBlock(BigInteger.valueOf(42), BigInteger.valueOf(800)).send();

        assertThat(actual.labId).isEqualTo(BigInteger.valueOf(42));
        assertThat(actual.base.uri).isEqualTo("ipfs://model");
        assertThat(actual.base.price).isEqualTo(BigInteger.valueOf(900));
        assertThat(actual.base.accessURI).isEqualTo("https://gateway/model");
        assertThat(actual.base.accessKey).isEqualTo("fmu://asset");
        assertThat(actual.base.createdAt).isEqualTo(BigInteger.valueOf(1234));
        assertThat(actual.base.resourceType).isEqualTo(BigInteger.ONE);
        ArgumentCaptor<DefaultBlockParameter> block = ArgumentCaptor.forClass(DefaultBlockParameter.class);
        org.mockito.Mockito.verify(web3j).ethCall(any(Transaction.class), block.capture());
        assertThat(((org.web3j.protocol.core.DefaultBlockParameterNumber) block.getValue()).getBlockNumber())
            .isEqualTo(BigInteger.valueOf(800));
    }

    @Test
    void decodesTheTwelveWordReservationSnapshotAndNormalizesItsAddressFields() throws Exception {
        Web3j web3j = mock(Web3j.class);
        String renter = "0x00000000000000000000000000000000000000ab";
        String provider = "0x00000000000000000000000000000000000000cd";
        String payer = "0x00000000000000000000000000000000000000ef";
        String collector = "0x00000000000000000000000000000000000000fe";
        String result = word(55) + addressWord(renter) + word(12) + addressWord(provider) + word(2)
            + word(1000) + word(2000) + word(900) + word(60) + addressWord(payer) + addressWord(collector) + word(10);
        stubCall(web3j, "0X" + result.toUpperCase());
        Diamond diamond = load(web3j);

        Diamond.Reservation reservation = diamond.getReservationByIdAtBlock(new byte[32], BigInteger.valueOf(500)).send();

        assertThat(reservation.labId).isEqualTo(BigInteger.valueOf(55));
        assertThat(reservation.renter).isEqualTo(renter);
        assertThat(reservation.price).isEqualTo(BigInteger.valueOf(12));
        assertThat(reservation.labProvider).isEqualTo(provider);
        assertThat(reservation.status).isEqualTo(BigInteger.valueOf(2));
        assertThat(reservation.start).isEqualTo(BigInteger.valueOf(1000));
        assertThat(reservation.end).isEqualTo(BigInteger.valueOf(2000));
        assertThat(reservation.requestPeriodStart).isEqualTo(BigInteger.valueOf(900));
        assertThat(reservation.requestPeriodDuration).isEqualTo(BigInteger.valueOf(60));
        assertThat(reservation.payerInstitution).isEqualTo(payer);
        assertThat(reservation.collectorInstitution).isEqualTo(collector);
        assertThat(reservation.providerShare).isEqualTo(BigInteger.TEN);
    }

    @Test
    void rejectsEmptyMismatchedAndStructurallyInvalidHistoricalLabResponses() throws Exception {
        assertThatThrownBy(() -> loadWithResult("0x").getLabAtBlock(BigInteger.ONE, BigInteger.TEN).send())
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Empty response");
        assertThatThrownBy(() -> loadWithResult(encodeLab(BigInteger.TWO, "u", "a", "k"))
            .getLabAtBlock(BigInteger.ONE, BigInteger.TEN).send())
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("does not match expected");
        assertThatThrownBy(() -> loadWithResult(word(4096)).getLabAtBlock(BigInteger.ONE, BigInteger.TEN).send())
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("out of bounds");
    }

    @Test
    void historicalReadRejectsMissingBlocksAndPropagatesRpcFailuresClearly() throws Exception {
        Web3j web3j = mock(Web3j.class);
        stubFailure(web3j, "archive node unavailable");
        Diamond diamond = load(web3j);

        assertThatThrownBy(() -> diamond.getLabAtBlock(BigInteger.ONE, null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("block number is required");
        assertThatThrownBy(() -> diamond.getLabAtBlock(BigInteger.ONE, BigInteger.valueOf(-1)))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> diamond.getLabAtBlock(BigInteger.ONE, BigInteger.TEN).send())
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("archive node unavailable");
    }

    private Diamond loadWithResult(String result) throws Exception {
        Web3j web3j = mock(Web3j.class);
        stubCall(web3j, result);
        return load(web3j);
    }

    private Diamond load(Web3j web3j) {
        return Diamond.load(
            ADDRESS,
            web3j,
            new ReadonlyTransactionManager(web3j, ADDRESS),
            new StaticGasProvider(BigInteger.ZERO, BigInteger.ZERO)
        );
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private void stubCall(Web3j web3j, String result) throws Exception {
        Request request = mock(Request.class);
        EthCall response = new EthCall();
        response.setResult(result);
        when(web3j.ethCall(any(Transaction.class), any(DefaultBlockParameter.class))).thenReturn(request);
        when(request.send()).thenReturn(response);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private void stubFailure(Web3j web3j, String message) throws Exception {
        Request request = mock(Request.class);
        EthCall response = new EthCall();
        response.setError(new org.web3j.protocol.core.Response.Error(1, message));
        when(web3j.ethCall(any(Transaction.class), any(DefaultBlockParameter.class))).thenReturn(request);
        when(request.send()).thenReturn(response);
    }

    private String encodeLab(BigInteger labId, String uri, String accessUri, String accessKey) {
        String uriTail = dynamicString(uri);
        String accessUriTail = dynamicString(accessUri);
        String accessKeyTail = dynamicString(accessKey);
        int uriOffset = 192;
        int accessUriOffset = uriOffset + uriTail.length() / 2;
        int accessKeyOffset = accessUriOffset + accessUriTail.length() / 2;
        String base = word(uriOffset) + word(900) + word(accessUriOffset) + word(accessKeyOffset)
            + word(1234) + word(1) + uriTail + accessUriTail + accessKeyTail;
        String tuple = word(labId) + word(64) + base;
        return "0x" + word(32) + tuple;
    }

    private String dynamicString(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder hex = new StringBuilder();
        for (byte valueByte : bytes) {
            hex.append(String.format("%02x", valueByte & 0xff));
        }
        while (hex.length() % 64 != 0) {
            hex.append('0');
        }
        return word(bytes.length) + hex;
    }

    private String addressWord(String address) {
        return "0".repeat(24) + address.substring(2).toLowerCase();
    }

    private String word(long value) {
        return word(BigInteger.valueOf(value));
    }

    private String word(BigInteger value) {
        return String.format("%064x", value);
    }
}
