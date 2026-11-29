package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.auth.CheckInResponse;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import java.math.BigInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.web3j.crypto.Credentials;

@ExtendWith(MockitoExtension.class)
class InstitutionalCheckInSubmissionServiceTest {
    private static final String RESERVATION_KEY = "0x" + "ab".repeat(32);
    private static final String PUC_HASH = "0x" + "cd".repeat(32);
    private static final String UPPER_RESERVATION_KEY = "0x" + "AB".repeat(32);
    private static final String UPPER_PUC_HASH = "0x" + "CD".repeat(32);

    @Mock private InstitutionalWalletService walletService;
    @Mock private Eip712CheckInVerifier verifier;
    @Mock private CheckInOnChainService onChainService;

    private InstitutionalCheckInSubmissionService service;
    private Credentials credentials;

    @BeforeEach
    void setUp() {
        credentials = Credentials.create("0x" + "11".repeat(32));
        when(walletService.getInstitutionalCredentials()).thenReturn(credentials);
        when(verifier.buildDigest(anyString(), anyString(), anyString(), anyLong())).thenReturn(new byte[32]);
        service = new InstitutionalCheckInSubmissionService(walletService, verifier, onChainService);
    }

    @Test
    void signsNormalizedCheckInAndSubmitsWithoutBlockingForAReceipt() {
        when(onChainService.submitSignedCheckInAsync(
            eq(credentials.getAddress()), eq(UPPER_RESERVATION_KEY), eq(UPPER_PUC_HASH), anyLong(), anyString()
        )).thenReturn("0xsubmitted");

        CheckInResponse response = service.submit(UPPER_RESERVATION_KEY, UPPER_PUC_HASH);

        assertThat(response.isValid()).isTrue();
        assertThat(response.getSigner()).isEqualTo(credentials.getAddress());
        assertThat(response.getReservationKey()).isEqualTo(UPPER_RESERVATION_KEY);
        assertThat(response.getTxHash()).isEqualTo("0xsubmitted");
        assertThat(response.getTimestamp()).isPositive();
        verify(onChainService).submitSignedCheckInAsync(
            eq(credentials.getAddress()), eq(UPPER_RESERVATION_KEY), eq(UPPER_PUC_HASH), anyLong(),
            org.mockito.ArgumentMatchers.argThat(signature -> signature.matches("0x[0-9a-f]{130}"))
        );
    }

    @Test
    void forwardsTheDurableNonceAndReplacementAttemptWhenRetrying() {
        BigInteger nonce = BigInteger.valueOf(17);
        when(onChainService.submitSignedCheckInAsync(
            eq(credentials.getAddress()), eq(RESERVATION_KEY), eq(PUC_HASH),
            anyLong(), anyString(), eq(nonce), eq(2)
        )).thenReturn("0xreplacement");

        CheckInResponse response = service.submit(RESERVATION_KEY, PUC_HASH, nonce, 2);

        assertThat(response.getTxHash()).isEqualTo("0xreplacement");
        verify(onChainService).submitSignedCheckInAsync(
            eq(credentials.getAddress()), eq(RESERVATION_KEY), eq(PUC_HASH),
            anyLong(), anyString(), eq(nonce), eq(2)
        );
    }

    @Test
    void preparesA_signedTransactionWithTheSameCanonicalPayload() {
        var transaction = new InstitutionalWalletTransactionDispatcher.PreparedTransaction(
            "0x01", "0x" + "ef".repeat(32), BigInteger.valueOf(2_000_000_000L)
        );
        when(onChainService.prepareSignedCheckIn(
            eq(credentials.getAddress()), eq(UPPER_RESERVATION_KEY), eq(UPPER_PUC_HASH),
            anyLong(), anyString(),
            eq(BigInteger.TEN), eq(BigInteger.valueOf(1_000_000_000L)),
            eq(BigInteger.valueOf(2_000_000_000L)), eq(1)
        )).thenReturn(transaction);

        var prepared = service.prepare(
            UPPER_RESERVATION_KEY, UPPER_PUC_HASH, BigInteger.TEN,
            BigInteger.valueOf(1_000_000_000L), BigInteger.valueOf(2_000_000_000L), 1
        );

        assertThat(prepared.response().isValid()).isTrue();
        assertThat(prepared.response().getTxHash()).isEqualTo(transaction.transactionHash());
        assertThat(prepared.transaction()).isSameAs(transaction);
        verify(onChainService).prepareSignedCheckIn(
            eq(credentials.getAddress()), eq(UPPER_RESERVATION_KEY), eq(UPPER_PUC_HASH),
            anyLong(), anyString(),
            eq(BigInteger.TEN), eq(BigInteger.valueOf(1_000_000_000L)),
            eq(BigInteger.valueOf(2_000_000_000L)), eq(1)
        );
    }

    @Test
    void leftPadsShortBytes32ValuesBeforeSigningAndSubmitting() {
        String paddedReservationKey = "0x" + "0".repeat(60) + "1234";
        when(onChainService.submitSignedCheckInAsync(
            eq(credentials.getAddress()), eq(paddedReservationKey), eq(PUC_HASH), anyLong(), anyString()
        )).thenReturn("0xpadded");

        CheckInResponse response = service.submit("0x1234", PUC_HASH);

        assertThat(response.getReservationKey()).isEqualTo(paddedReservationKey);
        assertThat(response.getTxHash()).isEqualTo("0xpadded");
        verify(verifier).buildDigest(eq(credentials.getAddress()), eq(paddedReservationKey), eq(PUC_HASH), anyLong());
    }
}
