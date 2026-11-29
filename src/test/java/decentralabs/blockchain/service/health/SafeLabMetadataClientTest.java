package decentralabs.blockchain.service.health;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import okhttp3.ResponseBody;
import org.springframework.test.util.ReflectionTestUtils;

class SafeLabMetadataClientTest {

    private SafeLabMetadataClient client;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        client = new SafeLabMetadataClient();
        ReflectionTestUtils.setField(client, "maxBytes", 1024L);
        ReflectionTestUtils.setField(client, "connectTimeoutMs", 500L);
        ReflectionTestUtils.setField(client, "readTimeoutMs", 500L);
        ReflectionTestUtils.setField(client, "callTimeoutMs", 1000L);
        ReflectionTestUtils.setField(client, "maxConcurrentFetches", 2);
        ReflectionTestUtils.setField(client, "localMetadataEnabled", true);
        ReflectionTestUtils.setField(client, "localMetadataRoot", tempDir.toString());
        ReflectionTestUtils.invokeMethod(client, "initialize");
    }

    @Test
    void rejectsNonHttpsRemoteMetadata() {
        assertThatThrownBy(() -> client.fetch("http://example.com/lab.json", List.of("https://example.com")))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("HTTPS");
    }

    @Test
    void rejectsRemoteOriginThatIsNotRegistered() {
        assertThatThrownBy(() -> client.fetch("https://example.com/lab.json", List.of("https://other.example")))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("not registered");
    }

    @Test
    void rejectsPrivateAddressEvenWhenOriginIsRegistered() {
        assertThatThrownBy(() -> client.fetch("https://127.0.0.1/lab.json", List.of("https://127.0.0.1")))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("private or reserved");
    }

    @Test
    void rejectsPrivateAddressForAuthoritativeOnChainUri() {
        assertThatThrownBy(() -> client.fetchFromAuthoritativeUri("https://127.0.0.1/lab.json"))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("private or reserved");
    }

    @Test
    void readsOnlyFilesBelowExplicitFixtureRoot() throws Exception {
        Path metadata = tempDir.resolve("Lab-demo.json");
        Files.writeString(metadata, "{\"name\":\"Fixture\"}");

        assertThat(client.fetch("Lab-demo.json", List.of()))
            .isEqualTo(Files.readAllBytes(metadata));

        assertThatThrownBy(() -> client.fetch("../outside.json", List.of()))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("escapes");
    }

    @Test
    void localFixturesAreDisabledByDefault() {
        ReflectionTestUtils.setField(client, "localMetadataEnabled", false);

        assertThatThrownBy(() -> client.fetch("Lab-demo.json", List.of()))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("disabled");
    }

    @Test
    void rejectsMetadataUrisWithCredentialsFragmentsOrQueryParameters() {
        assertThatThrownBy(() -> client.fetch("https://user:secret@example.com/lab.json", List.of("https://example.com")))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("credentials or fragments");
        assertThatThrownBy(() -> client.fetch("https://example.com/lab.json#section", List.of("https://example.com")))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("credentials or fragments");
        assertThatThrownBy(() -> client.fetch("fixture.json?version=1", List.of()))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("without query parameters");
    }

    @Test
    void rejectsAbsolutePathsDirectoriesAndFilesAboveTheFixtureSizeLimit() throws Exception {
        assertThatThrownBy(() -> client.fetch("/metadata-outside-root.json", List.of()))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("escapes");

        Files.createDirectory(tempDir.resolve("directory"));
        assertThatThrownBy(() -> client.fetch("directory", List.of()))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("not a regular file");

        Files.write(tempDir.resolve("too-large.json"), new byte[1025]);
        assertThatThrownBy(() -> client.fetch("too-large.json", List.of()))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("maximum size");
    }

    @Test
    void initializationFailsWhenConfiguredFetchLimitsAreNotPositive() {
        ReflectionTestUtils.setField(client, "maxConcurrentFetches", 0);

        assertThatThrownBy(client::initialize)
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("max-concurrent-fetches must be positive");
    }

    @Test
    void addressPolicyBlocksSpecialUseIpv4AndIpv6RangesButAllowsPublicAddresses() throws Exception {
        List<String> blockedIpv4 = List.of(
            "0.1.2.3", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.1.2", "172.16.0.1",
            "192.0.0.1", "192.0.2.1", "192.168.1.1", "192.31.196.1", "192.52.193.1", "192.88.99.1",
            "192.175.48.1", "198.18.0.1", "198.19.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1"
        );
        for (String address : blockedIpv4) {
            assertThat(isBlocked(InetAddress.getByName(address))).as(address).isTrue();
        }
        assertThat(isBlocked(InetAddress.getByName("8.8.8.8"))).isFalse();
        assertThat(isBlocked(InetAddress.getByName("fc00::1"))).isTrue();
        assertThat(isBlocked(InetAddress.getByName("2001:db8::1"))).isTrue();
        byte[] mappedBytes = new byte[16];
        Arrays.fill(mappedBytes, 10, 12, (byte) 0xff);
        mappedBytes[12] = 8;
        mappedBytes[13] = 8;
        mappedBytes[14] = 8;
        mappedBytes[15] = 8;
        assertThat(isBlocked(Inet6Address.getByAddress(null, mappedBytes, -1))).isTrue();
    }

    @Test
    void jsonResponsesMustUseJsonMediaTypesAndBodyReadsRemainBounded() {
        ReflectionTestUtils.invokeMethod(client, "requireJsonContentType", "application/json; charset=utf-8");
        ReflectionTestUtils.invokeMethod(client, "requireJsonContentType", "application/problem+json");
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(client, "requireJsonContentType", "text/html"))
            .hasRootCauseMessage("Metadata response must use a JSON content type");
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(client, "requireJsonContentType", (Object) null))
            .hasRootCauseMessage("Metadata response must declare a JSON content type");

        ReflectionTestUtils.setField(client, "maxBytes", 4L);
        ResponseBody body = mock(ResponseBody.class);
        when(body.contentLength()).thenReturn(4L);
        when(body.byteStream()).thenReturn(new ByteArrayInputStream(new byte[] {1, 2, 3, 4}));
        assertThat((byte[]) ReflectionTestUtils.invokeMethod(client, "readBounded", body))
            .containsExactly(1, 2, 3, 4);

        ResponseBody unknownLength = mock(ResponseBody.class);
        when(unknownLength.contentLength()).thenReturn(-1L);
        when(unknownLength.byteStream()).thenReturn(new ByteArrayInputStream(new byte[] {1, 2, 3, 4, 5}));
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(client, "readBounded", unknownLength))
            .hasRootCauseMessage("Metadata response exceeds the maximum size");
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(client, "readBounded", (ResponseBody) null))
            .hasRootCauseMessage("Metadata response body is empty");
    }

    private boolean isBlocked(InetAddress address) {
        return Boolean.TRUE.equals(ReflectionTestUtils.invokeMethod(client, "isBlockedAddress", address));
    }
}
