package decentralabs.blockchain.service.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import decentralabs.blockchain.dto.auth.CheckInResponse;
import decentralabs.blockchain.dto.auth.InstitutionalCheckInStatusRequest;
import java.net.InetAddress;
import java.net.URI;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class RemoteInstitutionalCheckInClientTest {
    @Mock private RemoteInstitutionalCheckInClient.HostResolver hostResolver;
    @Mock private RemoteInstitutionalCheckInClient.PinnedTransport transport;
    private RemoteInstitutionalCheckInClient client;
    private InetAddress publicAddress;

    @BeforeEach
    void setUp() throws Exception {
        publicAddress = InetAddress.getByAddress("institution.example", new byte[] {93, (byte) 184, (byte) 216, 34});
        client = new RemoteInstitutionalCheckInClient(new ObjectMapper(), hostResolver, transport);
        lenient().when(hostResolver.resolve("institution.example")).thenReturn(List.of(publicAddress));
    }

    @Test
    void infersRetryabilityFromTransientStatusOnlyWhenBodyDoesNotSpecifyIt() {
        CheckInResponse explicitFalse = new CheckInResponse();
        explicitFalse.setRetryable(false);

        assertThat(new RemoteInstitutionalCheckInClient.RemoteCheckInResult(503, explicitFalse, "9")
            .isRetryable()).isFalse();
        assertThat(new RemoteInstitutionalCheckInClient.RemoteCheckInResult(429, null, "9")
            .isRetryable()).isTrue();
        assertThat(new RemoteInstitutionalCheckInClient.RemoteCheckInResult(500, null, "9")
            .isRetryable()).isFalse();
    }

    @Test
    void queriesDelegatedCheckInStatusThroughTheAuthenticatedStatusEndpoint() throws Exception {
        InstitutionalCheckInStatusRequest request = new InstitutionalCheckInStatusRequest();
        request.setMarketplaceToken("market-token");
        request.setReservationKey("0xabc");
        request.setLabId("42");
        CheckInResponse body = new CheckInResponse();
        body.setReason("CHECKIN_MANUAL_INTERVENTION");
        body.setRetryable(false);
        URI endpoint = URI.create("https://institution.example/auth/checkin-institutional/status");
        when(transport.post(endpoint, request, List.of(publicAddress)))
            .thenReturn(new RemoteInstitutionalCheckInClient.RemoteCheckInResult(409, body, null));

        RemoteInstitutionalCheckInClient.RemoteCheckInResult result = client.queryStatus(
            "https://institution.example", request
        );

        assertThat(result.status()).isEqualTo(409);
        assertThat(result.body()).isSameAs(body);
    }

    @Test
    void endpointConstructionRequiresHttpsAndRejectsCredentialsQueriesAndFragments() {
        InstitutionalCheckInStatusRequest request = new InstitutionalCheckInStatusRequest();

        assertThatThrownBy(() -> client.queryStatus("http://institution.example", request))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("must use HTTPS");
        assertThatThrownBy(() -> client.queryStatus("https://user:secret@institution.example", request))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("forbidden components");
        assertThatThrownBy(() -> client.queryStatus("https://institution.example?token=x", request))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("forbidden components");
        assertThatThrownBy(() -> client.queryStatus("https://institution.example/#callback", request))
            .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("forbidden components");
    }

    @Test
    void normalizedSelfDelegationReturnsLocalDenialWithoutResolvingOrCallingRemoteHost() throws Exception {
        ReflectionTestUtils.setField(client, "configuredPublicBaseUrl", "https://institution.example/");

        var result = client.queryStatus("https://institution.example:443", new InstitutionalCheckInStatusRequest());

        assertThat(result.status()).isEqualTo(409);
        assertThat(result.body().isValid()).isFalse();
        assertThat(result.body().getReason()).isEqualTo("CHECKIN_SIGNER_NOT_AUTHORIZED");
        verify(hostResolver, never()).resolve("institution.example");
        verify(transport, never()).post(any(), any(), any());
    }

    @Test
    void rejectsPrivateDnsResultsButAllowsThemOnlyWhenExplicitlyConfigured() throws Exception {
        InetAddress loopback = InetAddress.getByAddress("institution.example", new byte[] {127, 0, 0, 1});
        when(hostResolver.resolve("institution.example")).thenReturn(List.of(loopback));
        InstitutionalCheckInStatusRequest request = new InstitutionalCheckInStatusRequest();

        assertThatThrownBy(() -> client.queryStatus("https://institution.example", request))
            .isInstanceOf(SecurityException.class).hasMessageContaining("non-public");

        ReflectionTestUtils.setField(client, "allowPrivateNetworks", true);
        when(transport.post(any(), any(), any()))
            .thenReturn(new RemoteInstitutionalCheckInClient.RemoteCheckInResult(200, null, null));
        assertThat(client.queryStatus("https://institution.example", request).status()).isEqualTo(200);
    }

    @Test
    void statusTransportFailuresAreWrappedAndEmptyResponsesAreRejected() throws Exception {
        InstitutionalCheckInStatusRequest request = new InstitutionalCheckInStatusRequest();
        URI endpoint = URI.create("https://institution.example/auth/checkin-institutional/status");
        when(transport.post(endpoint, request, List.of(publicAddress))).thenThrow(new IOException("socket closed"));

        assertThatThrownBy(() -> client.queryStatus("https://institution.example", request))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("Remote institutional check-in status failed")
            .hasCauseInstanceOf(IOException.class);

        doReturn(null).when(transport).post(endpoint, request, List.of(publicAddress));
        assertThatThrownBy(() -> client.queryStatus("https://institution.example", request))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("Remote institutional check-in status failed")
            .hasCauseInstanceOf(IllegalStateException.class)
            .cause()
            .hasMessage("Remote institutional check-in status returned an empty response");
    }

}
